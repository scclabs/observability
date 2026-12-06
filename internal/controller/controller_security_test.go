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
	"errors"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/event"

	obs "github.com/scclabs/observability/api/v1alpha1"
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
