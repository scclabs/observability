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
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/event"

	obs "github.com/scclabs/observability/api/v1alpha1"
)

func newNamespaceTestScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	if err := obs.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestIsReservedNamespace(t *testing.T) {
	t.Parallel()

	reserved := []string{
		"",
		"default",
		"observability-system",
		"custom-obs-sys",
		"kube-system",
		"kube-public",
		"kube-node-lease",
		"team-a-build",
		"ws-demo-build",
		"-build",
	}
	for _, ns := range reserved {
		if !isReservedNamespace(ns, "custom-obs-sys") {
			t.Errorf("expected namespace %q to be reserved", ns)
		}
	}

	allowed := []string{
		"team-a",
		"ws-demo",
		"build",
		"my-builder",
		"build-team",
	}
	for _, ns := range allowed {
		if isReservedNamespace(ns, "custom-obs-sys") {
			t.Errorf("expected namespace %q not to be reserved", ns)
		}
	}
}

func TestNamespaceReconcilerBuildNamespaceExcluded(t *testing.T) {
	t.Parallel()

	sel, err := labels.Parse("workspace.scclabs.dev/name")
	if err != nil {
		t.Fatal(err)
	}

	buildNS := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name: "ws-demo-build",
			Labels: map[string]string{
				LabelEnabled:                 valueTrue,
				"workspace.scclabs.dev/name": "ws-demo",
			},
		},
	}

	c := fake.NewClientBuilder().WithScheme(newNamespaceTestScheme(t)).WithObjects(buildNS).Build()
	r := &NamespaceReconciler{
		Client:             c,
		SystemNamespace:    testSystemNamespace,
		AutoEnableSelector: sel,
	}

	pred := r.namespacePredicate()
	if pred.Create(event.CreateEvent{Object: buildNS}) {
		t.Fatal("expected *-build namespace create event to be ignored by predicate")
	}
	oldNS := buildNS.DeepCopy()
	oldNS.Labels = nil
	if pred.Update(event.UpdateEvent{ObjectOld: oldNS, ObjectNew: buildNS}) {
		t.Fatal("expected *-build namespace update event to be ignored by predicate")
	}

	if _, err := r.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: types.NamespacedName{Name: buildNS.Name},
	}); err != nil {
		t.Fatalf("unexpected reconcile error: %v", err)
	}

	mt := &obs.MetricsTenant{}
	err = c.Get(context.Background(), types.NamespacedName{Namespace: buildNS.Name, Name: SingletonName}, mt)
	if !apierrors.IsNotFound(err) {
		t.Fatalf("expected no MetricsTenant in *-build namespace, got err=%v", err)
	}
}

func TestNamespaceReconcilerAutoEnableSelectorAndOptOut(t *testing.T) {
	t.Parallel()

	sel, err := labels.Parse("workspace.scclabs.dev/name")
	if err != nil {
		t.Fatal(err)
	}

	wsNS := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name: "ws-demo",
			Labels: map[string]string{
				"workspace.scclabs.dev/name": "ws-demo",
			},
		},
	}
	optOutNS := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name: "ws-optout",
			Labels: map[string]string{
				"workspace.scclabs.dev/name": "ws-optout",
				LabelEnabled:                 valueFalse,
			},
		},
	}

	c := fake.NewClientBuilder().WithScheme(newNamespaceTestScheme(t)).WithObjects(wsNS, optOutNS).Build()

	// Without AutoEnableSelector, workspace label alone must not enable MetricsTenant (backward compatible).
	noSelReconciler := &NamespaceReconciler{
		Client:          c,
		SystemNamespace: testSystemNamespace,
	}
	if _, err := noSelReconciler.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: types.NamespacedName{Name: wsNS.Name},
	}); err != nil {
		t.Fatalf("reconcile without selector failed: %v", err)
	}
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: wsNS.Name, Name: SingletonName}, &obs.MetricsTenant{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected no MetricsTenant when AutoEnableSelector is nil, got err=%v", err)
	}

	// With AutoEnableSelector, matching namespace auto-creates MetricsTenant/default.
	r := &NamespaceReconciler{
		Client:             c,
		SystemNamespace:    testSystemNamespace,
		AutoEnableSelector: sel,
	}
	if _, err := r.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: types.NamespacedName{Name: wsNS.Name},
	}); err != nil {
		t.Fatalf("reconcile with selector failed: %v", err)
	}

	mt := &obs.MetricsTenant{}
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: wsNS.Name, Name: SingletonName}, mt); err != nil {
		t.Fatalf("expected auto-created MetricsTenant/default, got err=%v", err)
	}
	if mt.Labels[LabelAutoCreated] != valueTrue {
		t.Fatalf("expected label %s=true, got %v", LabelAutoCreated, mt.Labels)
	}

	// Explicit opt-out on an already-enabled namespace deletes the auto-created MetricsTenant/default.
	if err := c.Get(context.Background(), types.NamespacedName{Name: wsNS.Name}, wsNS); err != nil {
		t.Fatal(err)
	}
	wsNS.Labels[LabelEnabled] = valueFalse
	if err := c.Update(context.Background(), wsNS); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: types.NamespacedName{Name: wsNS.Name},
	}); err != nil {
		t.Fatalf("reconcile opt-out failed: %v", err)
	}
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: wsNS.Name, Name: SingletonName}, &obs.MetricsTenant{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected auto-created MetricsTenant/default to be deleted on opt-out, got err=%v", err)
	}

	// Manually created MetricsTenant/default (without auto-created label) must not be deleted on opt-out.
	manualMT := &obs.MetricsTenant{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: wsNS.Name,
			Name:      SingletonName,
		},
	}
	if err := c.Create(context.Background(), manualMT); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: types.NamespacedName{Name: wsNS.Name},
	}); err != nil {
		t.Fatalf("reconcile with manual tenant failed: %v", err)
	}
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: wsNS.Name, Name: SingletonName}, &obs.MetricsTenant{}); err != nil {
		t.Fatalf("expected manual MetricsTenant/default to remain, got err=%v", err)
	}

	// Namespace created with both matching selector and obs.scclabs.dev/enabled=false is never auto-provisioned.
	if _, err := r.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: types.NamespacedName{Name: optOutNS.Name},
	}); err != nil {
		t.Fatalf("reconcile initial opt-out namespace failed: %v", err)
	}
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: optOutNS.Name, Name: SingletonName}, &obs.MetricsTenant{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected no MetricsTenant for opted-out namespace, got err=%v", err)
	}
}

func TestNamespacePredicateWithAutoEnableSelector(t *testing.T) {
	t.Parallel()

	sel, err := labels.Parse("workspace.scclabs.dev/name")
	if err != nil {
		t.Fatal(err)
	}
	r := &NamespaceReconciler{
		SystemNamespace:    testSystemNamespace,
		AutoEnableSelector: sel,
	}
	pred := r.namespacePredicate()

	plainNS := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team-a"}}
	wsNS := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "team-a",
			Labels: map[string]string{"workspace.scclabs.dev/name": "team-a"},
		},
	}
	optOutNS := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name: "team-a",
			Labels: map[string]string{
				"workspace.scclabs.dev/name": "team-a",
				LabelEnabled:                 valueFalse,
			},
		},
	}

	if pred.Create(event.CreateEvent{Object: plainNS}) {
		t.Fatal("expected non-matching Create to be suppressed")
	}
	if !pred.Create(event.CreateEvent{Object: wsNS}) {
		t.Fatal("expected selector-matching Create to trigger reconcile")
	}
	if pred.Create(event.CreateEvent{Object: optOutNS}) {
		t.Fatal("expected opted-out Create to be suppressed")
	}

	if !pred.Update(event.UpdateEvent{ObjectOld: plainNS, ObjectNew: wsNS}) {
		t.Fatal("expected Update gaining selector match to trigger reconcile")
	}
	if !pred.Update(event.UpdateEvent{ObjectOld: wsNS, ObjectNew: plainNS}) {
		t.Fatal("expected Update losing selector match to trigger reconcile")
	}
	if !pred.Update(event.UpdateEvent{ObjectOld: wsNS, ObjectNew: optOutNS}) {
		t.Fatal("expected Update setting enabled=false to trigger reconcile")
	}
	if !pred.Update(event.UpdateEvent{ObjectOld: optOutNS, ObjectNew: wsNS}) {
		t.Fatal("expected Update clearing enabled=false to trigger reconcile")
	}

	wsUnrelated := wsNS.DeepCopy()
	wsUnrelated.Labels["other"] = "val"
	if pred.Update(event.UpdateEvent{ObjectOld: wsNS, ObjectNew: wsUnrelated}) {
		t.Fatal("expected unrelated label change on already-matching namespace to be suppressed")
	}

	wsRoleChanged := wsNS.DeepCopy()
	wsRoleChanged.Annotations = map[string]string{AnnotationGrafanaRole: "Editor"}
	if !pred.Update(event.UpdateEvent{ObjectOld: wsNS, ObjectNew: wsRoleChanged}) {
		t.Fatal("expected grafana-role annotation change on selector-enabled namespace to trigger reconcile")
	}
}

func TestHelmTemplateNoTenantMemberRolesAndAutoEnableSelector(t *testing.T) {
	t.Parallel()

	helmBin, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm binary not found in PATH")
	}

	chartDir := filepath.Join("..", "..", "charts", "observability")

	runTemplate := func(extraArgs ...string) string {
		t.Helper()
		args := append([]string{"template", "observability", chartDir, "--namespace", "observability-system"}, extraArgs...)
		out, cmdErr := exec.Command(helmBin, args...).CombinedOutput()
		if cmdErr != nil {
			t.Fatalf("helm template %v failed: %v\n%s", args, cmdErr, string(out))
		}
		return string(out)
	}

	assertNoTenantMemberRoles := func(name, rendered string, allowedClusterRoles []string) {
		t.Helper()
		for _, forbidden := range []string{
			"observability-member-",
			"workspace.scclabs.dev/aggregate-to-",
			"rbac.authorization.k8s.io/aggregate-to-",
		} {
			if strings.Contains(rendered, forbidden) {
				t.Errorf("%s: helm template must not contain %q", name, forbidden)
			}
		}

		type renderedDoc struct {
			Kind     string              `json:"kind"`
			Metadata metav1.ObjectMeta   `json:"metadata"`
			Rules    []rbacv1.PolicyRule `json:"rules"`
		}

		dec := utilyaml.NewYAMLOrJSONDecoder(bytes.NewReader([]byte(rendered)), 4096)
		var seenClusterRoles []string
		for {
			var doc renderedDoc
			decodeErr := dec.Decode(&doc)
			if errors.Is(decodeErr, io.EOF) {
				break
			}
			if decodeErr != nil {
				t.Fatalf("%s: decode rendered manifest: %v", name, decodeErr)
			}
			if doc.Kind == "" {
				continue
			}

			for k := range doc.Metadata.Labels {
				if strings.HasPrefix(k, "workspace.scclabs.dev/aggregate-to-") ||
					strings.HasPrefix(k, "rbac.authorization.k8s.io/aggregate-to-") {
					t.Errorf("%s: %s/%s carries forbidden aggregation label %q", name, doc.Kind, doc.Metadata.Name, k)
				}
			}

			switch doc.Kind {
			case "ClusterRole":
				seenClusterRoles = append(seenClusterRoles, doc.Metadata.Name)
				if !slices.Contains(allowedClusterRoles, doc.Metadata.Name) {
					t.Errorf("%s: unexpected ClusterRole %q (allowed: %v)", name, doc.Metadata.Name, allowedClusterRoles)
				}
			case "Role":
				for _, rule := range doc.Rules {
					if slices.Contains(rule.Resources, "metricsviews") {
						t.Errorf("%s: Role/%s must not grant metricsviews rules", name, doc.Metadata.Name)
					}
				}
			}
		}

		for _, want := range allowedClusterRoles {
			if !slices.Contains(seenClusterRoles, want) {
				t.Errorf("%s: expected operator ClusterRole %q to be rendered, got %v", name, want, seenClusterRoles)
			}
		}
	}

	// Default values: only operator manager ClusterRole, zero tenant member roles, no --auto-enable-selector.
	defaultOut := runTemplate()
	assertNoTenantMemberRoles("default", defaultOut, []string{"observability-manager"})
	if strings.Contains(defaultOut, "--auto-enable-selector") {
		t.Error("default helm template should not render --auto-enable-selector when empty")
	}

	// Gateway + Grafana enabled: only operator manager and gateway ClusterRoles, zero tenant member roles.
	fullOut := runTemplate(
		"--set", "gateway.upstreamURL=http://vmsingle.mon.svc:8428",
		"--set", "gateway.externalURL=https://metrics.example.com",
		"--set", "grafana.enabled=true",
		"--set", "grafana.adminURL=http://grafana.mon.svc:3000",
		"--set", "grafana.externalURL=https://grafana.example.com",
		"--set", "grafana.adminSecretName=grafana-admin",
	)
	assertNoTenantMemberRoles("gateway-grafana", fullOut, []string{"observability-manager", "observability-gateway"})

	// Enabled autoEnableSelector: passes flag to manager while still rendering zero tenant member roles.
	selectorOut := runTemplate("--set", "manager.autoEnableSelector=workspace.scclabs.dev/name")
	assertNoTenantMemberRoles("auto-enable-selector", selectorOut, []string{"observability-manager"})
	if !strings.Contains(selectorOut, "--auto-enable-selector=workspace.scclabs.dev/name") {
		t.Error("helm template with manager.autoEnableSelector set missing --auto-enable-selector arg")
	}
}
