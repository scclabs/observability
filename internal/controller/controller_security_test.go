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
	"errors"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/event"

	obs "github.com/scclabs/observability/api/v1alpha1"
	"github.com/scclabs/observability/internal/gateway"
)

func TestSanitizeErrorMessageRedactsSecrets(t *testing.T) {
	t.Parallel()

	raw := errors.New("call failed with Bearer super_secret_jwt and obs_u_1234567890abcdef and obs_g_abcdef123456 and https://admin:topsecret@grafana.mon.svc:3000/api")
	got := sanitizeErrorMessage(raw)
	for _, leaked := range []string{"super_secret_jwt", "obs_u_1234567890abcdef", "obs_g_abcdef123456", "topsecret"} {
		if strings.Contains(got, leaked) {
			t.Fatalf("sanitized message leaked %q: %s", leaked, got)
		}
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] marker in %q", got)
	}
}

func TestCacheTransformsStripHeavyFields(t *testing.T) {
	t.Parallel()

	ns := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name: "team-a",
			ManagedFields: []metav1.ManagedFieldsEntry{
				{Manager: "kubectl", Operation: metav1.ManagedFieldsOperationApply},
			},
			Annotations: map[string]string{
				lastAppliedAnnotation: `{"big":"json"}`,
				AnnotationGrafanaRole: "Editor",
			},
		},
		Spec: corev1.NamespaceSpec{Finalizers: []corev1.FinalizerName{"kubernetes"}},
		Status: corev1.NamespaceStatus{
			Phase: corev1.NamespaceActive,
			Conditions: []corev1.NamespaceCondition{
				{Type: corev1.NamespaceDeletionDiscoveryFailure, Message: "ok"},
			},
		},
	}

	outAny, err := StripNamespaceTransform(ns)
	if err != nil {
		t.Fatal(err)
	}
	out := outAny.(*corev1.Namespace)
	if len(out.ManagedFields) != 0 {
		t.Fatalf("ManagedFields not stripped: %v", out.ManagedFields)
	}
	if _, hasLastApplied := out.Annotations[lastAppliedAnnotation]; hasLastApplied {
		t.Fatal("last-applied-configuration annotation not stripped")
	}
	if out.Annotations[AnnotationGrafanaRole] != "Editor" {
		t.Fatal("grafana-role annotation unexpectedly stripped")
	}
	if len(out.Spec.Finalizers) != 0 || len(out.Status.Conditions) != 0 {
		t.Fatal("Namespace Spec/Status not stripped")
	}
}

func TestPredicatesSuppressNoOpUpdates(t *testing.T) {
	t.Parallel()

	mtPred := metricsTenantPredicate()
	oldMT := &obs.MetricsTenant{
		ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: "team-a", Generation: 1},
		Status:     obs.MetricsTenantStatus{Phase: obs.PhaseProvisioning},
	}
	newMTStatusOnly := oldMT.DeepCopy()
	newMTStatusOnly.Status.Phase = obs.PhaseReady
	if mtPred.Update(event.UpdateEvent{ObjectOld: oldMT, ObjectNew: newMTStatusOnly}) {
		t.Fatal("expected pure MetricsTenant status update to be suppressed")
	}

	newMTAdopt := oldMT.DeepCopy()
	newMTAdopt.Annotations = map[string]string{AnnotationAdoptRetainedOrg: "true"}
	if !mtPred.Update(event.UpdateEvent{ObjectOld: oldMT, ObjectNew: newMTAdopt}) {
		t.Fatal("expected adopt-retained-grafana-org annotation change to trigger reconcile")
	}

	nsReconciler := &NamespaceReconciler{SystemNamespace: testSystemNamespace}
	nsPred := nsReconciler.namespacePredicate()
	oldNS := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: "team-a", Labels: map[string]string{LabelEnabled: "true"}},
	}
	newNSUnrelated := oldNS.DeepCopy()
	newNSUnrelated.Labels["unrelated"] = "1"
	if nsPred.Update(event.UpdateEvent{ObjectOld: oldNS, ObjectNew: newNSUnrelated}) {
		t.Fatal("expected unrelated Namespace label update to be suppressed")
	}
}

func TestRotationGracePreservedAcrossStatusConflictRetry(t *testing.T) {
	t.Parallel()

	sch := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(sch); err != nil {
		t.Fatal(err)
	}
	if err := obs.AddToScheme(sch); err != nil {
		t.Fatal(err)
	}

	oldTok := "obs_u_old_token_00000000000000000000000000000001"
	newTok := "obs_u_new_token_00000000000000000000000000000002"
	oldHash := gateway.HashToken(oldTok)
	newHash := gateway.HashToken(newTok)
	now := time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)

	// Simulate state after Secret was already updated to rot-1/newTok,
	// but Status().Patch failed with 409 Conflict so ActiveRotateID is still "".
	fc := fake.NewClientBuilder().
		WithScheme(sch).
		WithObjects(
			&corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Namespace: testSystemNamespace, Name: testConfigMapName},
				Data: map[string]string{
					"config.yaml": "gateway:\n  externalURL: https://metrics.example.com\n  rotationGracePeriod: 5m\ngrafana:\n  enabled: false\n",
				},
			},
			&corev1.Namespace{
				ObjectMeta: metav1.ObjectMeta{Name: "team-retry", UID: "uid-retry"},
			},
			&obs.MetricsTenant{
				ObjectMeta: metav1.ObjectMeta{
					Name:       SingletonName,
					Namespace:  "team-retry",
					Generation: 2,
					Finalizers: []string{FinalizerName},
				},
				Spec: obs.MetricsTenantSpec{RotateID: "rot-1"},
				Status: obs.MetricsTenantStatus{
					ActiveRotateID:       "",
					UserCredentialHashes: []obs.CredentialHashEntry{{Hash: oldHash}},
				},
			},
			&corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Namespace:   "team-retry",
					Name:        CredentialsSecretName,
					Annotations: map[string]string{annotationSecretRotateID: "rot-1"},
					Labels:      map[string]string{labelManagedBy: managedByValue},
				},
				Data: map[string][]byte{
					corev1.BasicAuthUsernameKey: []byte("team-retry"),
					corev1.BasicAuthPasswordKey: []byte(newTok),
					"token":                     []byte(newTok),
					"metricsURL":                []byte("https://metrics.example.com/ns/team-retry/prometheus"),
				},
			},
		).
		WithStatusSubresource(&obs.MetricsTenant{}).
		Build()

	r := &MetricsTenantReconciler{
		Client:          fc,
		Scheme:          sch,
		ConfigNamespace: testSystemNamespace,
		ConfigName:      testConfigMapName,
		Now:             func() time.Time { return now },
	}
	res, err := r.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: types.NamespacedName{Namespace: "team-retry", Name: SingletonName},
	})
	if err != nil {
		t.Fatalf("Reconcile failed: %v", err)
	}
	if res.RequeueAfter <= 0 {
		t.Fatalf("expected RequeueAfter for grace expiry, got %+v", res)
	}

	var updated obs.MetricsTenant
	if err := fc.Get(context.Background(), types.NamespacedName{Namespace: "team-retry", Name: SingletonName}, &updated); err != nil {
		t.Fatal(err)
	}
	if updated.Status.ActiveRotateID != "rot-1" {
		t.Fatalf("ActiveRotateID = %q, want rot-1", updated.Status.ActiveRotateID)
	}
	if len(updated.Status.UserCredentialHashes) != 2 {
		t.Fatalf("expected 2 hashes (active + grace), got %+v", updated.Status.UserCredentialHashes)
	}
	if updated.Status.UserCredentialHashes[0].Hash != newHash || updated.Status.UserCredentialHashes[0].ExpiresAt != nil {
		t.Fatalf("unexpected primary hash entry: %+v", updated.Status.UserCredentialHashes[0])
	}
	if updated.Status.UserCredentialHashes[1].Hash != oldHash || updated.Status.UserCredentialHashes[1].ExpiresAt == nil {
		t.Fatalf("expected old hash preserved with grace expiry, got %+v", updated.Status.UserCredentialHashes[1])
	}
}
