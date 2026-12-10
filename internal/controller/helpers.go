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

package controller

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	obs "github.com/scclabs/observability/api/v1alpha1"
	"github.com/scclabs/observability/internal/config"
	"github.com/scclabs/observability/internal/gateway"
	"github.com/scclabs/observability/internal/grafana"
)

const keyIDPrimary = "primary"

// phaseTracker maintains O(1) incremental Prometheus phase counts without full-cluster List().
type phaseTracker struct {
	mu     sync.Mutex
	phases map[types.NamespacedName]string
	counts map[string]int64
}

func newPhaseTracker() *phaseTracker {
	return &phaseTracker{
		phases: make(map[types.NamespacedName]string, 64),
		counts: map[string]int64{
			obs.PhaseReady:        0,
			obs.PhaseProvisioning: 0,
			obs.PhaseSuspended:    0,
			obs.PhaseFailed:       0,
		},
	}
}

func (p *phaseTracker) Set(key types.NamespacedName, newPhase string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	oldPhase, existed := p.phases[key]
	if existed && oldPhase == newPhase {
		p.mu.Unlock()
		return
	}
	if existed && oldPhase != "" {
		p.counts[oldPhase]--
		metricTenantsByPhase.WithLabelValues(oldPhase).Set(float64(p.counts[oldPhase]))
	}
	if newPhase != "" {
		p.phases[key] = newPhase
		p.counts[newPhase]++
		metricTenantsByPhase.WithLabelValues(newPhase).Set(float64(p.counts[newPhase]))
	} else {
		delete(p.phases, key)
	}
	p.mu.Unlock()
}

func (p *phaseTracker) Delete(key types.NamespacedName) {
	p.Set(key, "")
}

// ensureHMACMasterKey fetches or lazily creates the cluster-scoped HMAC key Secret
// in configNamespace. Shared by both MetricsTenant and MetricsView reconcilers.
func ensureHMACMasterKey(ctx context.Context, c client.Client, apiReader client.Reader, configNamespace string) ([]byte, error) {
	sec := &corev1.Secret{}
	key := types.NamespacedName{Namespace: configNamespace, Name: MasterHMACSecretName}
	err := c.Get(ctx, key, sec)
	if apierrors.IsNotFound(err) {
		rawKey := make([]byte, 32)
		if _, randErr := rand.Read(rawKey); randErr != nil {
			return nil, randErr
		}
		sec = &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: configNamespace,
				Name:      MasterHMACSecretName,
				Labels:    map[string]string{labelManagedBy: managedByValue},
			},
			Type: corev1.SecretTypeOpaque,
			Data: map[string][]byte{"hmac-key": rawKey},
		}
		if createErr := c.Create(ctx, sec); createErr != nil && !apierrors.IsAlreadyExists(createErr) {
			return nil, createErr
		}
		if err := apiReader.Get(ctx, key, sec); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}

	master := sec.Data["hmac-key"]
	if len(master) < 16 {
		return nil, fmt.Errorf("secret %s/%s has invalid hmac-key length", configNamespace, MasterHMACSecretName)
	}
	return master, nil
}

func deriveScopedGrafanaToken(
	ctx context.Context, c client.Client, apiReader client.Reader, configNamespace, domain, name, uid string,
) (string, error) {
	master, err := ensureHMACMasterKey(ctx, c, apiReader, configNamespace)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, master)
	_, _ = mac.Write([]byte(domain + ":" + name + ":" + uid))
	sum := mac.Sum(nil)
	return gateway.GrafanaTokenPrefix + hex.EncodeToString(sum[:24]), nil
}

func newGrafanaClientFromSecret(
	ctx context.Context, apiReader client.Reader, configNamespace string, cfg *config.Config, httpClient *http.Client,
) (*grafana.Client, error) {
	sec := &corev1.Secret{}
	if err := apiReader.Get(ctx, types.NamespacedName{Namespace: configNamespace, Name: cfg.Grafana.AdminSecretName}, sec); err != nil {
		return nil, fmt.Errorf("get Grafana admin Secret %s/%s: %w", configNamespace, cfg.Grafana.AdminSecretName, err)
	}
	user := strings.TrimSpace(string(sec.Data["admin-user"]))
	if user == "" {
		user = strings.TrimSpace(string(sec.Data["username"]))
	}
	pass := string(sec.Data["admin-password"])
	if pass == "" {
		pass = string(sec.Data["password"])
	}
	return grafana.NewClient(cfg.Grafana.AdminURL, user, pass, httpClient)
}

func reconcileOwnedSecret(
	ctx context.Context,
	c client.Client,
	scheme *runtime.Scheme,
	owner metav1.Object,
	namespace, name string,
	secretType corev1.SecretType,
	existing *corev1.Secret,
	exists bool,
	desired map[string][]byte,
	annotations, lbls map[string]string,
) error {
	if lbls == nil {
		lbls = map[string]string{labelManagedBy: managedByValue}
	}
	if !exists {
		sec := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:   namespace,
				Name:        name,
				Annotations: annotations,
				Labels:      lbls,
			},
			Type: secretType,
			Data: desired,
		}
		if err := controllerutil.SetControllerReference(owner, sec, scheme); err != nil {
			return err
		}
		return c.Create(ctx, sec)
	}
	if secretDataContains(existing.Data, desired) &&
		annotationsMatch(existing.Annotations, annotations) &&
		annotationsMatch(existing.Labels, lbls) {
		return nil
	}
	orig := existing.DeepCopy()
	if existing.Labels == nil {
		existing.Labels = map[string]string{}
	}
	maps.Copy(existing.Labels, lbls)
	if len(annotations) > 0 {
		if existing.Annotations == nil {
			existing.Annotations = map[string]string{}
		}
		maps.Copy(existing.Annotations, annotations)
	}
	if existing.Data == nil {
		existing.Data = map[string][]byte{}
	}
	maps.Copy(existing.Data, desired)
	return c.Patch(ctx, existing, client.MergeFrom(orig))
}

// computeKeyedHashes computes the active hash entry and optional grace-period rotated-out
// hash for a single logical keyID ("primary" or "extra:<name>"), preventing primary and
// extra credentials from clobbering each other's rotation windows.
func computeKeyedHashes(
	prev []obs.CredentialHashEntry,
	keyID, activeHash string,
	activeExpiresAt *metav1.Time,
	rotated bool,
	now time.Time,
	grace time.Duration,
) ([]obs.CredentialHashEntry, time.Time) {
	var out []obs.CredentialHashEntry
	var earliestExpiry time.Time

	if activeExpiresAt == nil || now.Before(activeExpiresAt.Time) {
		out = append(out, obs.CredentialHashEntry{
			KeyID:     keyID,
			Hash:      activeHash,
			ExpiresAt: activeExpiresAt,
		})
		if activeExpiresAt != nil {
			earliestExpiry = activeExpiresAt.Time
		}
	}

	for _, entry := range prev {
		entryKey := entry.KeyID
		if entryKey == "" {
			entryKey = keyIDPrimary
		}
		if entryKey != keyID || entry.Hash == "" || entry.Hash == activeHash {
			continue
		}
		if entry.ExpiresAt == nil {
			if !rotated || grace <= 0 {
				continue
			}
			exp := metav1.NewTime(now.Add(grace))
			out = append(out, obs.CredentialHashEntry{KeyID: keyID, Hash: entry.Hash, ExpiresAt: &exp})
			if earliestExpiry.IsZero() || exp.Time.Before(earliestExpiry) {
				earliestExpiry = exp.Time
			}
			break
		}
		if now.Before(entry.ExpiresAt.Time) {
			out = append(out, obs.CredentialHashEntry{KeyID: keyID, Hash: entry.Hash, ExpiresAt: entry.ExpiresAt})
			if earliestExpiry.IsZero() || entry.ExpiresAt.Time.Before(earliestExpiry) {
				earliestExpiry = entry.ExpiresAt.Time
			}
			break
		}
	}
	return out, earliestExpiry
}
