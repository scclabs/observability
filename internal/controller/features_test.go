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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	obs "github.com/scclabs/observability/api/v1alpha1"
	"github.com/scclabs/observability/internal/config"
	"github.com/scclabs/observability/internal/gateway"
)

func newTestScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	if err := corev1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	if err := obs.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestComputeEffectiveLimitsClamping(t *testing.T) {
	req := &obs.MetricsTenantLimitsSpec{
		QPS:             100,
		Burst:           200,
		MaxConcurrent:   32,
		MaxRange:        "720h",
		MaxPoints:       50000,
		MaxActiveSeries: 999999,
	}
	maxLim := &obs.MetricsTenantLimitsSpec{
		QPS:             20,
		Burst:           40,
		MaxConcurrent:   10,
		MaxRange:        "336h",
		MaxPoints:       11000,
		MaxActiveSeries: 200000,
	}
	got, err := computeEffectiveLimits(req, maxLim)
	if err != nil {
		t.Fatalf("computeEffectiveLimits failed: %v", err)
	}
	if got.QPS != 20 || got.Burst != 40 || got.MaxConcurrent != 10 || got.MaxRange != "336h" || got.MaxPoints != 11000 || got.MaxActiveSeries != 200000 {
		t.Fatalf("unexpected clamped limits: %+v", got)
	}
}

func TestCompileTenantAlertGroupsSecurityAndValidation(t *testing.T) {
	tar := &obs.TenantAlertRule{
		ObjectMeta: metav1.ObjectMeta{Name: "app-alerts", Namespace: "team-a"},
		Spec: obs.TenantAlertRuleSpec{
			Interval: "30s",
			Notification: &obs.AlertNotificationSpec{
				ReceiverRef: "slack-team-a",
			},
			Groups: []obs.AlertRuleGroup{
				{
					Name: "slo",
					Rules: []obs.AlertRuleSpec{
						{
							Alert: "HighErrors",
							Expr:  `sum(rate(http_requests_total[5m])) > 1`,
							For:   "5m",
							Labels: map[string]string{
								"severity":   "warning",
								"namespace":  "kube-system", // spoof attempt must be overwritten
								"obs_tenant": "other",       // spoof attempt must be overwritten
							},
						},
					},
				},
			},
		},
	}

	groups, count, err := compileTenantAlertGroups(tar, 15*time.Second)
	if err != nil || count != 1 || len(groups) != 1 {
		t.Fatalf("compileTenantAlertGroups = (%v, %d, %v)", groups, count, err)
	}
	g := groups[0].(map[string]any)
	rules := g["rules"].([]any)
	r0 := rules[0].(map[string]any)
	if r0["expr"] != `sum(rate(http_requests_total{namespace="team-a"}[5m])) > 1` {
		t.Fatalf("rewritten expr = %q", r0["expr"])
	}
	lbls := r0["labels"].(map[string]any)
	if lbls["namespace"] != "team-a" || lbls["obs_tenant"] != "team-a" || lbls["obs_receiver"] != "slack-team-a" {
		t.Fatalf("labels not properly enforced: %+v", lbls)
	}

	// Reject cross-namespace expr.
	bad := tar.DeepCopy()
	bad.Spec.Groups[0].Rules[0].Expr = `up{namespace="kube-system"} == 0`
	if _, _, err := compileTenantAlertGroups(bad, 15*time.Second); err == nil {
		t.Fatal("expected cross-namespace alert expr to fail")
	}

	// Reject interval below minInterval.
	fast := tar.DeepCopy()
	fast.Spec.Interval = "5s"
	if _, _, err := compileTenantAlertGroups(fast, 15*time.Second); err == nil {
		t.Fatal("expected interval below minInterval to fail")
	}
}

func TestExtraCredentialsAutoRotationAndConditionalDashboards(t *testing.T) {
	s := newTestScheme(t)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	ns := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "team-a",
			UID:    "uid-team-a",
			Labels: map[string]string{"gpu": "false"},
		},
	}
	cfgCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "observability-config", Namespace: "observability-system"},
		Data: map[string]string{
			"config.yaml": "gateway:\n  externalURL: https://metrics.example.com\n  logsEnabled: true\n  tracesEnabled: true\n",
		},
	}
	gpuDashCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "gpu-dash",
			Namespace:   "observability-system",
			Labels:      map[string]string{LabelDashboardConfigMap: valueTrue},
			Annotations: map[string]string{annotationDashboardNSSelector: "gpu=true"},
		},
		Data: map[string]string{"gpu.json": `{"uid":"gpu"}`},
	}
	genDashCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "general-dash",
			Namespace: "observability-system",
			Labels:    map[string]string{LabelDashboardConfigMap: valueTrue},
		},
		Data: map[string]string{"general.json": `{"uid":"general"}`},
	}
	mt := &obs.MetricsTenant{
		ObjectMeta: metav1.ObjectMeta{
			Name:       SingletonName,
			Namespace:  "team-a",
			Finalizers: []string{FinalizerName},
		},
		Spec: obs.MetricsTenantSpec{
			CredentialRotation: &obs.CredentialRotationSpec{AutoRotateInterval: "24h"},
			ExtraCredentials: []obs.ExtraCredentialSpec{
				{Name: "ci-bot", RotateID: "v1"},
			},
			Limits: &obs.MetricsTenantLimitsSpec{QPS: 15, Burst: 30},
		},
	}

	cl := fake.NewClientBuilder().
		WithScheme(s).
		WithObjects(ns, cfgCM, gpuDashCM, genDashCM, mt).
		WithStatusSubresource(mt).
		Build()
	rec := events.NewFakeRecorder(16)
	r := &MetricsTenantReconciler{
		Client:          cl,
		APIReader:       cl,
		Scheme:          s,
		Recorder:        rec,
		ConfigNamespace: "observability-system",
		ConfigName:      "observability-config",
		Now:             func() time.Time { return now },
	}

	// Conditional dashboard filter should include general.json but exclude gpu.json.
	dashes, err := r.loadBuiltinDashboards(t.Context(), ns)
	if err != nil {
		t.Fatalf("loadBuiltinDashboards failed: %v", err)
	}
	if len(dashes) != 1 || dashes[0].UID != "general" {
		t.Fatalf("unexpected filtered builtin dashboards: %+v", dashes)
	}

	// Reconcile initial state.
	if _, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "team-a", Name: SingletonName}}); err != nil {
		t.Fatalf("Reconcile failed: %v", err)
	}

	gotMT := &obs.MetricsTenant{}
	if err := cl.Get(t.Context(), types.NamespacedName{Namespace: "team-a", Name: SingletonName}, gotMT); err != nil {
		t.Fatal(err)
	}
	if gotMT.Status.Phase != obs.PhaseReady || gotMT.Status.LogsURL == "" || gotMT.Status.TracesURL == "" {
		t.Fatalf("unexpected status: %+v", gotMT.Status)
	}
	if len(gotMT.Status.UserCredentialHashes) != 2 || len(gotMT.Status.ExtraCredentials) != 1 {
		t.Fatalf("expected primary + 1 extra credential hash, got hashes=%d extra=%d",
			len(gotMT.Status.UserCredentialHashes), len(gotMT.Status.ExtraCredentials))
	}
	if gotMT.Status.LastRotatedAt == nil || gotMT.Status.NextRotationAt == nil {
		t.Fatalf("expected LastRotatedAt and NextRotationAt to be populated")
	}

	extraSec := &corev1.Secret{}
	if err := cl.Get(t.Context(), types.NamespacedName{Namespace: "team-a", Name: CredentialsSecretName + "-ci-bot"}, extraSec); err != nil {
		t.Fatalf("expected extra credential Secret to exist: %v", err)
	}
	primarySecBefore := &corev1.Secret{}
	if err := cl.Get(t.Context(), types.NamespacedName{Namespace: "team-a", Name: CredentialsSecretName}, primarySecBefore); err != nil {
		t.Fatal(err)
	}
	oldPrimaryTok := string(primarySecBefore.Data["token"])

	// Advance clock by 25h -> automatic rotation triggers with grace period.
	now = now.Add(25 * time.Hour)
	if _, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "team-a", Name: SingletonName}}); err != nil {
		t.Fatalf("Reconcile after autoRotateInterval failed: %v", err)
	}
	primarySecAfter := &corev1.Secret{}
	if err := cl.Get(t.Context(), types.NamespacedName{Namespace: "team-a", Name: CredentialsSecretName}, primarySecAfter); err != nil {
		t.Fatal(err)
	}
	if string(primarySecAfter.Data["token"]) == oldPrimaryTok {
		t.Fatal("expected primary token to rotate automatically after autoRotateInterval")
	}
}

func TestMetricsViewNamespaceRestrictionAndResolution(t *testing.T) {
	s := newTestScheme(t)
	nsA := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team-a", Labels: map[string]string{"org": "alpha"}}}
	nsB := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team-b", Labels: map[string]string{"org": "alpha"}}}
	nsSys := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", Labels: map[string]string{"org": "alpha"}}}
	cfgCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "observability-config", Namespace: "observability-system"},
		Data:       map[string]string{"config.yaml": "gateway:\n  externalURL: https://metrics.example.com\n"},
	}

	mvBadNS := &obs.MetricsView{
		ObjectMeta: metav1.ObjectMeta{Name: "evil-view", Namespace: "team-a"},
		Spec:       obs.MetricsViewSpec{Namespaces: []string{"team-a", "team-b"}},
	}
	mvGood := &obs.MetricsView{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "alpha-view",
			Namespace:  "observability-system",
			Finalizers: []string{viewFinalizerName},
		},
		Spec: obs.MetricsViewSpec{
			NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"org": "alpha"}},
		},
	}

	cl := fake.NewClientBuilder().
		WithScheme(s).
		WithObjects(nsA, nsB, nsSys, cfgCM, mvBadNS, mvGood).
		WithStatusSubresource(mvBadNS, mvGood).
		Build()
	r := &MetricsViewReconciler{
		Client:          cl,
		APIReader:       cl,
		Scheme:          s,
		ConfigNamespace: "observability-system",
		ConfigName:      "observability-config",
	}

	// Non-platform namespace MetricsView must fail.
	if _, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "team-a", Name: "evil-view"}}); err != nil {
		t.Fatal(err)
	}
	gotBad := &obs.MetricsView{}
	_ = cl.Get(t.Context(), types.NamespacedName{Namespace: "team-a", Name: "evil-view"}, gotBad)
	if gotBad.Status.Phase != obs.PhaseFailed {
		t.Fatalf("expected non-platform MetricsView phase Failed, got %q", gotBad.Status.Phase)
	}

	// Platform namespace MetricsView resolves team-a, team-b (excluding kube-system) and issues obs_v_* Secret.
	if _, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "observability-system", Name: "alpha-view"}}); err != nil {
		t.Fatal(err)
	}
	gotGood := &obs.MetricsView{}
	_ = cl.Get(t.Context(), types.NamespacedName{Namespace: "observability-system", Name: "alpha-view"}, gotGood)
	if gotGood.Status.Phase != obs.PhaseReady {
		t.Fatalf("expected Ready, got %+v", gotGood.Status)
	}
	if strings.Join(gotGood.Status.ResolvedNamespaces, ",") != "team-a,team-b" {
		t.Fatalf("resolvedNamespaces = %v, want [team-a team-b]", gotGood.Status.ResolvedNamespaces)
	}
	sec := &corev1.Secret{}
	if err := cl.Get(t.Context(), types.NamespacedName{Namespace: "observability-system", Name: "observability-view-alpha-view"}, sec); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(sec.Data["token"]), gateway.ViewTokenPrefix) {
		t.Fatalf("expected obs_v_ token, got %q", string(sec.Data["token"]))
	}
}

func TestCardinalityMonitorPollOnce(t *testing.T) {
	vmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"success","data":{"seriesCountByLabelValuePair":[{"name":"namespace=team-a","value":250000},{"name":"namespace=team-b","value":1200}]}}`))
	}))
	defer vmSrv.Close()

	s := newTestScheme(t)
	mtA := &obs.MetricsTenant{
		ObjectMeta: metav1.ObjectMeta{Name: SingletonName, Namespace: "team-a"},
		Status:     obs.MetricsTenantStatus{EffectiveLimits: &obs.MetricsTenantLimitsSpec{MaxActiveSeries: 100000}},
	}
	mtB := &obs.MetricsTenant{
		ObjectMeta: metav1.ObjectMeta{Name: SingletonName, Namespace: "team-b"},
	}
	cl := fake.NewClientBuilder().WithScheme(s).WithObjects(mtA, mtB).WithStatusSubresource(mtA, mtB).Build()
	rec := events.NewFakeRecorder(8)
	mon := &CardinalityMonitor{Client: cl, Recorder: rec, HTTPClient: vmSrv.Client()}

	cfg, err := config.Parse([]byte("cardinalityMonitor:\n  enabled: true\n  upstreamURL: " + vmSrv.URL + "\n  defaultMaxActiveSeries: 100000\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := mon.PollOnce(t.Context(), cfg); err != nil {
		t.Fatalf("PollOnce failed: %v", err)
	}

	gotA := &obs.MetricsTenant{}
	_ = cl.Get(t.Context(), types.NamespacedName{Namespace: "team-a", Name: SingletonName}, gotA)
	if gotA.Status.ActiveSeries != 250000 {
		t.Fatalf("team-a activeSeries = %d, want 250000", gotA.Status.ActiveSeries)
	}
	condA := meta.FindStatusCondition(gotA.Status.Conditions, condCardinalityWarning)
	if condA == nil || condA.Status != metav1.ConditionTrue {
		t.Fatalf("expected team-a CardinalityWarning=True, got %+v", condA)
	}

	gotB := &obs.MetricsTenant{}
	_ = cl.Get(t.Context(), types.NamespacedName{Namespace: "team-b", Name: SingletonName}, gotB)
	condB := meta.FindStatusCondition(gotB.Status.Conditions, condCardinalityWarning)
	if condB == nil || condB.Status != metav1.ConditionFalse {
		t.Fatalf("expected team-b CardinalityWarning=False, got %+v", condB)
	}
}

func TestKeyedHashIndependentGraceAndTerminatingNamespace(t *testing.T) {
	now := time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)
	prev := []obs.CredentialHashEntry{
		{KeyID: keyIDPrimary, Hash: "sha256:old_primary"},
		{KeyID: "extra:ci", Hash: "sha256:old_ci"},
	}

	// Rotating primary preserves old_primary with grace period and does not touch extra:ci.
	pHashes, pExp := computeKeyedHashes(prev, keyIDPrimary, "sha256:new_primary", nil, true, now, 5*time.Minute)
	if len(pHashes) != 2 || pExp.IsZero() {
		t.Fatalf("expected 2 primary hashes with grace expiry, got %+v exp=%v", pHashes, pExp)
	}

	// Extra credential keeps its own active hash independently.
	eHashes, _ := computeKeyedHashes(prev, "extra:ci", "sha256:old_ci", nil, false, now, 5*time.Minute)
	if len(eHashes) != 1 || eHashes[0].Hash != "sha256:old_ci" || eHashes[0].ExpiresAt != nil {
		t.Fatalf("expected extra:ci active hash untouched, got %+v", eHashes)
	}

	// Terminating namespace must be skipped cleanly without creating Secrets.
	s := newTestScheme(t)
	delTime := metav1.NewTime(now)
	termNS := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: "dying-ns", DeletionTimestamp: &delTime, Finalizers: []string{"kubernetes"}},
	}
	mt := &obs.MetricsTenant{
		ObjectMeta: metav1.ObjectMeta{Name: SingletonName, Namespace: "dying-ns", Finalizers: []string{FinalizerName}},
	}
	cl := fake.NewClientBuilder().WithScheme(s).WithObjects(termNS, mt).WithStatusSubresource(mt).Build()
	r := &MetricsTenantReconciler{Client: cl, APIReader: cl, Scheme: s, ConfigNamespace: "observability-system"}
	if _, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "dying-ns", Name: SingletonName}}); err != nil {
		t.Fatalf("Reconcile on terminating namespace returned error: %v", err)
	}
	sec := &corev1.Secret{}
	if err := cl.Get(t.Context(), types.NamespacedName{Namespace: "dying-ns", Name: CredentialsSecretName}, sec); err == nil {
		t.Fatal("expected no Secret to be created in terminating namespace")
	}

	// MetricsView auto-creates MasterHMACSecretName even when no MetricsTenant exists (BUG-1).
	cfgCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "observability-config", Namespace: "observability-system"},
		Data:       map[string]string{"config.yaml": "gateway:\n  externalURL: https://metrics.example.com\n"},
	}
	cl2 := fake.NewClientBuilder().WithScheme(s).WithObjects(cfgCM).Build()
	tok, err := deriveScopedGrafanaToken(t.Context(), cl2, cl2, "observability-system", "grafana-view", "v1", "uid-1")
	if err != nil || !strings.HasPrefix(tok, gateway.GrafanaTokenPrefix) {
		t.Fatalf("deriveScopedGrafanaToken failed: tok=%q err=%v", tok, err)
	}
}
