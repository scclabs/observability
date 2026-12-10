/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package k8sstore watches MetricsTenant and MetricsView CRDs in read-only mode (zero Secret RBAC)
// and implements optional Kubernetes TokenReview verification for observability-gateway.
package k8sstore

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	authv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"

	obs "github.com/scclabs/observability/api/v1alpha1"
	"github.com/scclabs/observability/internal/gateway"
)

const singletonName = "default"

// compactTenant wraps a pre-parsed TenantRecord with minimal metav1.ObjectMeta so
// the Informer cache never retains duplicate full unstructured.Unstructured maps.
type compactTenant struct {
	metav1.ObjectMeta
	rec gateway.TenantRecord
}

// Store caches non-sensitive credential SHA-256 digests and effective limits from MetricsTenant/default objects.
type Store struct {
	informer cache.SharedIndexInformer

	mu      sync.RWMutex
	records map[string]gateway.TenantRecord
}

// New constructs a Store watching obs.scclabs.dev/v1alpha1 metricstenants named "default".
func New(dyn dynamic.Interface, resync time.Duration) *Store {
	gvr := schema.GroupVersionResource{
		Group:    obs.GroupVersion.Group,
		Version:  obs.GroupVersion.Version,
		Resource: "metricstenants",
	}
	factory := dynamicinformer.NewFilteredDynamicSharedInformerFactory(
		dyn,
		resync,
		metav1.NamespaceAll,
		func(opts *metav1.ListOptions) {
			opts.FieldSelector = fields.OneTermEqualSelector("metadata.name", singletonName).String()
		},
	)
	inf := factory.ForResource(gvr).Informer()
	_ = inf.SetTransform(compactTenantTransform)
	s := &Store{
		informer: inf,
		records:  map[string]gateway.TenantRecord{},
	}
	_, _ = inf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    s.upsert,
		UpdateFunc: func(_, newObj any) { s.upsert(newObj) },
		DeleteFunc: s.remove,
	})
	return s
}

func compactTenantTransform(obj any) (any, error) {
	u, ok := obj.(*unstructured.Unstructured)
	if !ok {
		return obj, nil
	}
	return &compactTenant{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       u.GetNamespace(),
			Name:            u.GetName(),
			ResourceVersion: u.GetResourceVersion(),
		},
		rec: parseUnstructuredTenant(u),
	}, nil
}

// Start runs the informer until ctx is cancelled.
func (s *Store) Start(ctx context.Context) {
	s.informer.Run(ctx.Done())
}

// HasSynced reports whether the initial list/watch of MetricsTenants has completed.
func (s *Store) HasSynced() bool {
	return s.informer.HasSynced()
}

// TenantCount returns the number of cached MetricsTenant entries.
func (s *Store) TenantCount() int {
	s.mu.RLock()
	n := len(s.records)
	s.mu.RUnlock()
	return n
}

// LookupTenant returns the cached immutable TenantRecord for namespace with zero allocations.
func (s *Store) LookupTenant(namespace string) (gateway.TenantRecord, bool) {
	s.mu.RLock()
	rec, ok := s.records[namespace]
	s.mu.RUnlock()
	return rec, ok
}

func (s *Store) upsert(obj any) {
	switch t := obj.(type) {
	case *compactTenant:
		if t.Name != singletonName || t.Namespace == "" {
			return
		}
		s.mu.Lock()
		s.records[t.Namespace] = t.rec
		s.mu.Unlock()
	case *unstructured.Unstructured:
		if t.GetName() != singletonName || t.GetNamespace() == "" {
			return
		}
		rec := parseUnstructuredTenant(t)
		s.mu.Lock()
		s.records[t.GetNamespace()] = rec
		s.mu.Unlock()
	}
}

func (s *Store) remove(obj any) {
	if d, isTomb := obj.(cache.DeletedFinalStateUnknown); isTomb {
		obj = d.Obj
	}
	var ns string
	switch t := obj.(type) {
	case *compactTenant:
		ns = t.Namespace
	case *unstructured.Unstructured:
		ns = t.GetNamespace()
	}
	if ns == "" {
		return
	}
	s.mu.Lock()
	delete(s.records, ns)
	s.mu.Unlock()
}

func parseUnstructuredTenant(u *unstructured.Unstructured) gateway.TenantRecord {
	suspended, _, _ := unstructured.NestedBool(u.Object, "spec", "suspend")
	grafHash, _, _ := unstructured.NestedString(u.Object, "status", "grafanaCredentialHash")
	rawItems, _, _ := unstructured.NestedSlice(u.Object, "status", "userCredentialHashes")

	entries := parseHashEntries(rawItems)
	grafDigest, hasGrafDigest := gateway.ParseHashDigest(grafHash)
	return gateway.TenantRecord{
		Suspended:               suspended,
		UserCredentialHashes:    entries,
		GrafanaCredentialHash:   grafHash,
		GrafanaCredentialDigest: grafDigest,
		HasGrafanaDigest:        hasGrafDigest,
		Limits:                  parseEffectiveLimits(u.Object),
	}
}

type compactView struct {
	metav1.ObjectMeta
	rec gateway.ViewRecord
}

// ViewStore caches non-sensitive MetricsView records from the platform config namespace.
type ViewStore struct {
	informer cache.SharedIndexInformer

	mu      sync.RWMutex
	records map[string]gateway.ViewRecord
}

// NewViewStore constructs a ViewStore watching obs.scclabs.dev/v1alpha1 metricsviews in viewNamespace.
func NewViewStore(dyn dynamic.Interface, viewNamespace string, resync time.Duration) *ViewStore {
	if strings.TrimSpace(viewNamespace) == "" {
		viewNamespace = "observability-system"
	}
	gvr := schema.GroupVersionResource{
		Group:    obs.GroupVersion.Group,
		Version:  obs.GroupVersion.Version,
		Resource: "metricsviews",
	}
	factory := dynamicinformer.NewFilteredDynamicSharedInformerFactory(
		dyn,
		resync,
		viewNamespace,
		nil,
	)
	inf := factory.ForResource(gvr).Informer()
	_ = inf.SetTransform(compactViewTransform)
	s := &ViewStore{
		informer: inf,
		records:  map[string]gateway.ViewRecord{},
	}
	_, _ = inf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    s.upsert,
		UpdateFunc: func(_, newObj any) { s.upsert(newObj) },
		DeleteFunc: s.remove,
	})
	return s
}

func compactViewTransform(obj any) (any, error) {
	u, ok := obj.(*unstructured.Unstructured)
	if !ok {
		return obj, nil
	}
	return &compactView{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       u.GetNamespace(),
			Name:            u.GetName(),
			ResourceVersion: u.GetResourceVersion(),
		},
		rec: parseUnstructuredView(u),
	}, nil
}

// Start runs the MetricsView informer until ctx is cancelled.
func (s *ViewStore) Start(ctx context.Context) {
	s.informer.Run(ctx.Done())
}

// HasSynced reports whether the initial list/watch of MetricsViews has completed.
func (s *ViewStore) HasSynced() bool {
	return s.informer.HasSynced()
}

// ViewCount returns the number of cached MetricsView entries.
func (s *ViewStore) ViewCount() int {
	s.mu.RLock()
	n := len(s.records)
	s.mu.RUnlock()
	return n
}

// LookupView returns the cached ViewRecord for view name.
func (s *ViewStore) LookupView(name string) (gateway.ViewRecord, bool) {
	s.mu.RLock()
	rec, ok := s.records[name]
	s.mu.RUnlock()
	return rec, ok
}

func (s *ViewStore) upsert(obj any) {
	switch v := obj.(type) {
	case *compactView:
		if v.Name == "" {
			return
		}
		s.mu.Lock()
		s.records[v.Name] = v.rec
		s.mu.Unlock()
	case *unstructured.Unstructured:
		if v.GetName() == "" {
			return
		}
		rec := parseUnstructuredView(v)
		s.mu.Lock()
		s.records[v.GetName()] = rec
		s.mu.Unlock()
	}
}

func (s *ViewStore) remove(obj any) {
	if d, isTomb := obj.(cache.DeletedFinalStateUnknown); isTomb {
		obj = d.Obj
	}
	var name string
	switch v := obj.(type) {
	case *compactView:
		name = v.Name
	case *unstructured.Unstructured:
		name = v.GetName()
	}
	if name == "" {
		return
	}
	s.mu.Lock()
	delete(s.records, name)
	s.mu.Unlock()
}

func parseUnstructuredView(u *unstructured.Unstructured) gateway.ViewRecord {
	suspended, _, _ := unstructured.NestedBool(u.Object, "spec", "suspend")
	grafHash, _, _ := unstructured.NestedString(u.Object, "status", "grafanaCredentialHash")
	rawItems, _, _ := unstructured.NestedSlice(u.Object, "status", "userCredentialHashes")
	rawNS, _, _ := unstructured.NestedStringSlice(u.Object, "status", "resolvedNamespaces")

	grafDigest, hasGrafDigest := gateway.ParseHashDigest(grafHash)
	return gateway.ViewRecord{
		Suspended:               suspended,
		Namespaces:              rawNS,
		UserCredentialHashes:    parseHashEntries(rawItems),
		GrafanaCredentialHash:   grafHash,
		GrafanaCredentialDigest: grafDigest,
		HasGrafanaDigest:        hasGrafDigest,
		Limits:                  parseEffectiveLimits(u.Object),
	}
}

func parseHashEntries(rawItems []any) []gateway.HashEntry {
	entries := make([]gateway.HashEntry, 0, len(rawItems))
	for _, raw := range rawItems {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		h, _ := m["hash"].(string)
		if h == "" {
			continue
		}
		keyID, _ := m["keyID"].(string)
		var exp time.Time
		if expStr, ok := m["expiresAt"].(string); ok && expStr != "" {
			if parsed, err := time.Parse(time.RFC3339, expStr); err == nil {
				exp = parsed
			}
		}
		digest, hasDigest := gateway.ParseHashDigest(h)
		entries = append(entries, gateway.HashEntry{
			KeyID:     keyID,
			Hash:      h,
			ExpiresAt: exp,
			Digest:    digest,
			HasDigest: hasDigest,
		})
	}
	return entries
}

func parseEffectiveLimits(obj map[string]any) gateway.TenantLimits {
	limMap, found, err := unstructured.NestedMap(obj, "status", "effectiveLimits")
	if err != nil || !found || len(limMap) == 0 {
		return gateway.TenantLimits{}
	}
	var out gateway.TenantLimits
	if v, ok, _ := unstructured.NestedInt64(limMap, "qps"); ok && v > 0 {
		out.QPS = int(v)
	}
	if v, ok, _ := unstructured.NestedInt64(limMap, "burst"); ok && v > 0 {
		out.Burst = int(v)
	}
	if v, ok, _ := unstructured.NestedInt64(limMap, "maxConcurrent"); ok && v > 0 {
		out.MaxConcurrent = int(v)
	}
	if v, ok, _ := unstructured.NestedInt64(limMap, "maxPoints"); ok && v > 0 {
		out.MaxPoints = int(v)
	}
	if s, ok, _ := unstructured.NestedString(limMap, "maxRange"); ok && s != "" {
		if d, dErr := time.ParseDuration(s); dErr == nil && d > 0 {
			out.MaxRange = d
		}
	}
	return out
}

// ServiceAccountReviewer validates Kubernetes ServiceAccount JWTs via TokenReview.
type ServiceAccountReviewer struct {
	Client kubernetes.Interface
}

// ReviewServiceAccount verifies token via authentication.k8s.io/v1 TokenReview
// and extracts (namespace, serviceAccountName) when the caller is a ServiceAccount.
func (r *ServiceAccountReviewer) ReviewServiceAccount(ctx context.Context, token string) (string, string, error) {
	tr, err := r.Client.AuthenticationV1().TokenReviews().Create(ctx, &authv1.TokenReview{
		Spec: authv1.TokenReviewSpec{Token: token},
	}, metav1.CreateOptions{})
	if err != nil {
		return "", "", fmt.Errorf("create TokenReview: %w", err)
	}
	if !tr.Status.Authenticated {
		return "", "", nil
	}
	const prefix = "system:serviceaccount:"
	if !strings.HasPrefix(tr.Status.User.Username, prefix) {
		return "", "", &gateway.AuthError{
			Status:  403,
			Message: "only Kubernetes ServiceAccount tokens are permitted via TokenReview",
		}
	}
	rest := strings.TrimPrefix(tr.Status.User.Username, prefix)
	ns, sa, ok := strings.Cut(rest, ":")
	if !ok || ns == "" || sa == "" {
		return "", "", nil
	}
	return ns, sa, nil
}
