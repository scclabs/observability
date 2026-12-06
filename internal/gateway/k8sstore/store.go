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

// Package k8sstore watches MetricsTenant CRDs in read-only mode (zero Secret RBAC)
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

// Store caches non-sensitive credential SHA-256 digests from MetricsTenant/default objects.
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
	_ = inf.SetTransform(stripTenantTransform)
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

func stripTenantTransform(obj any) (any, error) {
	u, ok := obj.(*unstructured.Unstructured)
	if !ok {
		return obj, nil
	}
	u.SetManagedFields(nil)
	u.SetAnnotations(nil)
	u.SetLabels(nil)
	u.SetFinalizers(nil)
	u.SetOwnerReferences(nil)
	if status, ok := u.Object["status"].(map[string]any); ok {
		delete(status, "conditions")
		delete(status, "grafana")
		delete(status, "metricsURL")
		delete(status, "credentialsSecret")
		delete(status, "activeRotateID")
		delete(status, "observedGeneration")
	}
	return u, nil
}

// Start runs the informer until ctx is cancelled.
func (s *Store) Start(ctx context.Context) {
	s.informer.Run(ctx.Done())
}

// HasSynced reports whether the initial list/watch of MetricsTenants has completed.
func (s *Store) HasSynced() bool {
	return s.informer.HasSynced()
}

// LookupTenant returns the cached immutable TenantRecord for namespace with zero allocations.
func (s *Store) LookupTenant(namespace string) (gateway.TenantRecord, bool) {
	s.mu.RLock()
	rec, ok := s.records[namespace]
	s.mu.RUnlock()
	return rec, ok
}

func (s *Store) upsert(obj any) {
	u, ok := obj.(*unstructured.Unstructured)
	if !ok || u.GetName() != singletonName || u.GetNamespace() == "" {
		return
	}
	rec := parseUnstructuredTenant(u)
	s.mu.Lock()
	s.records[u.GetNamespace()] = rec
	s.mu.Unlock()
}

func (s *Store) remove(obj any) {
	if d, isTomb := obj.(cache.DeletedFinalStateUnknown); isTomb {
		obj = d.Obj
	}
	u, ok := obj.(*unstructured.Unstructured)
	if !ok || u.GetNamespace() == "" {
		return
	}
	s.mu.Lock()
	delete(s.records, u.GetNamespace())
	s.mu.Unlock()
}

func parseUnstructuredTenant(u *unstructured.Unstructured) gateway.TenantRecord {
	suspended, _, _ := unstructured.NestedBool(u.Object, "spec", "suspend")
	grafHash, _, _ := unstructured.NestedString(u.Object, "status", "grafanaCredentialHash")
	rawItems, _, _ := unstructured.NestedSlice(u.Object, "status", "userCredentialHashes")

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
		var exp time.Time
		if expStr, ok := m["expiresAt"].(string); ok && expStr != "" {
			if parsed, err := time.Parse(time.RFC3339, expStr); err == nil {
				exp = parsed
			}
		}
		digest, hasDigest := gateway.ParseHashDigest(h)
		entries = append(entries, gateway.HashEntry{
			Hash:      h,
			ExpiresAt: exp,
			Digest:    digest,
			HasDigest: hasDigest,
		})
	}
	grafDigest, hasGrafDigest := gateway.ParseHashDigest(grafHash)
	return gateway.TenantRecord{
		Suspended:               suspended,
		UserCredentialHashes:    entries,
		GrafanaCredentialHash:   grafHash,
		GrafanaCredentialDigest: grafDigest,
		HasGrafanaDigest:        hasGrafDigest,
	}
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
