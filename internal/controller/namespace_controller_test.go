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
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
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

func TestHelmTemplateWorkspaceRolesAndAutoEnableSelector(t *testing.T) {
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

	// Default: aggregateToWorkspaceRoles=true, autoEnableSelector=""
	defaultOut := runTemplate()
	for _, want := range []string{
		`workspace.scclabs.dev/aggregate-to-admin: "true"`,
		`workspace.scclabs.dev/aggregate-to-edit: "true"`,
		`workspace.scclabs.dev/aggregate-to-view: "true"`,
	} {
		if !strings.Contains(defaultOut, want) {
			t.Errorf("default helm template missing %q", want)
		}
	}
	if strings.Contains(defaultOut, "--auto-enable-selector") {
		t.Error("default helm template should not render --auto-enable-selector when empty")
	}

	// Disabled: aggregateToWorkspaceRoles=false
	disabledOut := runTemplate("--set", "memberRoles.aggregateToWorkspaceRoles=false")
	for _, forbidden := range []string{
		"workspace.scclabs.dev/aggregate-to-admin",
		"workspace.scclabs.dev/aggregate-to-edit",
		"workspace.scclabs.dev/aggregate-to-view",
	} {
		if strings.Contains(disabledOut, forbidden) {
			t.Errorf("helm template with aggregateToWorkspaceRoles=false must not contain %q", forbidden)
		}
	}
	for _, kept := range []string{
		`rbac.authorization.k8s.io/aggregate-to-admin: "true"`,
		`rbac.authorization.k8s.io/aggregate-to-edit: "true"`,
		`rbac.authorization.k8s.io/aggregate-to-view: "true"`,
	} {
		if !strings.Contains(disabledOut, kept) {
			t.Errorf("helm template with aggregateToWorkspaceRoles=false missing standard label %q", kept)
		}
	}

	// Enabled autoEnableSelector
	selectorOut := runTemplate("--set", "manager.autoEnableSelector=workspace.scclabs.dev/name")
	if !strings.Contains(selectorOut, "--auto-enable-selector=workspace.scclabs.dev/name") {
		t.Error("helm template with manager.autoEnableSelector set missing --auto-enable-selector arg")
	}
}
