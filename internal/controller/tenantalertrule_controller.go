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
	"fmt"
	"maps"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlcontroller "sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	obs "github.com/scclabs/observability/api/v1alpha1"
	"github.com/scclabs/observability/internal/config"
	"github.com/scclabs/observability/internal/promqlguard"
)

const (
	labelManagedAlert       = "obs.scclabs.dev/managed-alert"
	compiledAlertNamePrefix = "obs-tar-"
)

var (
	vmRuleGVK = schema.GroupVersionKind{
		Group:   "operator.victoriametrics.com",
		Version: "v1beta1",
		Kind:    "VMRule",
	}
	prometheusRuleGVK = schema.GroupVersionKind{
		Group:   "monitoring.coreos.com",
		Version: "v1",
		Kind:    "PrometheusRule",
	}
)

// TenantAlertRuleReconciler validates, AST-rewrites, and compiles TenantAlertRule
// objects into namespace-isolated VMRule or PrometheusRule resources.
type TenantAlertRuleReconciler struct {
	client.Client
	Scheme          *runtime.Scheme
	Recorder        events.EventRecorder
	ConfigNamespace string
	ConfigName      string
}

// +kubebuilder:rbac:groups=obs.scclabs.dev,resources=tenantalertrules,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=obs.scclabs.dev,resources=tenantalertrules/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=operator.victoriametrics.com,resources=vmrules,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=monitoring.coreos.com,resources=prometheusrules,verbs=get;list;watch;create;update;patch;delete

func (r *TenantAlertRuleReconciler) recordEvent(obj runtime.Object, eventType, reason, msg string) {
	if r.Recorder != nil {
		r.Recorder.Eventf(obj, nil, eventType, reason, reason, "%s", msg)
	}
}

func (r *TenantAlertRuleReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	tar := &obs.TenantAlertRule{}
	if err := r.Get(ctx, req.NamespacedName, tar); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !tar.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}

	cfg, err := config.Load(ctx, r.Client, r.ConfigNamespace, r.ConfigName)
	if err != nil {
		return r.failRule(ctx, tar, "InvalidPlatformConfig", err)
	}

	orig := tar.DeepCopy()
	tar.Status.ObservedGeneration = tar.Generation

	if cfg.Alerting.Backend == config.AlertBackendNone {
		tar.Status.Phase = obs.PhaseDisabled
		tar.Status.RuleCount = 0
		tar.Status.CompiledResource = ""
		meta.SetStatusCondition(&tar.Status.Conditions, metav1.Condition{
			Type:               condReady,
			Status:             metav1.ConditionFalse,
			Reason:             obs.PhaseDisabled,
			Message:            "tenant alerting backend is disabled in platform config",
			ObservedGeneration: tar.Generation,
		})
		return r.patchStatus(ctx, orig, tar)
	}

	gvk := targetRuleGVK(cfg.Alerting.Backend)
	compiledName := compiledAlertNamePrefix + tar.Name

	// Respect parent MetricsTenant suspension.
	mt := &obs.MetricsTenant{}
	if mtErr := r.Get(ctx, types.NamespacedName{Namespace: tar.Namespace, Name: SingletonName}, mt); mtErr == nil && mt.Spec.Suspend {
		_ = r.deleteCompiledRule(ctx, gvk, tar.Namespace, compiledName)
		tar.Status.Phase = obs.PhaseSuspended
		tar.Status.RuleCount = 0
		tar.Status.CompiledResource = ""
		meta.SetStatusCondition(&tar.Status.Conditions, metav1.Condition{
			Type:               condReady,
			Status:             metav1.ConditionFalse,
			Reason:             obs.PhaseSuspended,
			Message:            "tenant alerting is suspended while MetricsTenant.spec.suspend=true",
			ObservedGeneration: tar.Generation,
		})
		return r.patchStatus(ctx, orig, tar)
	}

	// Enforce per-namespace rule quota across all TenantAlertRules in this namespace.
	existingList := &obs.TenantAlertRuleList{}
	if err := r.List(ctx, existingList, client.InNamespace(tar.Namespace)); err != nil {
		return ctrl.Result{}, err
	}
	totalRules := 0
	for i := range existingList.Items {
		item := &existingList.Items[i]
		for _, g := range item.Spec.Groups {
			totalRules += len(g.Rules)
		}
	}
	if totalRules > cfg.Alerting.MaxRulesPerNamespace {
		_ = r.deleteCompiledRule(ctx, gvk, tar.Namespace, compiledName)
		return r.failRule(ctx, tar, "QuotaExceeded",
			fmt.Errorf("namespace %q has %d alert rules, exceeding limit %d", tar.Namespace, totalRules, cfg.Alerting.MaxRulesPerNamespace))
	}

	compiledGroups, ruleCount, compErr := compileTenantAlertGroups(tar, cfg.AlertMinInterval())
	if compErr != nil {
		_ = r.deleteCompiledRule(ctx, gvk, tar.Namespace, compiledName)
		return r.failRule(ctx, tar, "ValidationFailed", compErr)
	}

	if err := r.reconcileCompiledRule(ctx, tar, gvk, compiledName, compiledGroups, cfg.Alerting.RuleLabels); err != nil {
		return r.failRule(ctx, tar, "CompileSyncFailed", err)
	}

	tar.Status.Phase = obs.PhaseReady
	tar.Status.RuleCount = int32(ruleCount)
	tar.Status.CompiledResource = fmt.Sprintf("%s/%s/%s", gvk.Kind, tar.Namespace, compiledName)
	meta.SetStatusCondition(&tar.Status.Conditions, metav1.Condition{
		Type:               condReady,
		Status:             metav1.ConditionTrue,
		Reason:             obs.PhaseReady,
		Message:            fmt.Sprintf("compiled %d isolated alert rules into %s", ruleCount, tar.Status.CompiledResource),
		ObservedGeneration: tar.Generation,
	})
	if orig.Status.Phase != obs.PhaseReady || orig.Status.RuleCount != tar.Status.RuleCount {
		r.recordEvent(tar, corev1.EventTypeNormal, "AlertRulesCompiled", tar.Status.CompiledResource)
	}
	metricAlertRulesCompiled.WithLabelValues(tar.Namespace).Set(float64(totalRules))
	return r.patchStatus(ctx, orig, tar)
}

func targetRuleGVK(backend string) schema.GroupVersionKind {
	if backend == config.AlertBackendPrometheusRule {
		return prometheusRuleGVK
	}
	return vmRuleGVK
}

func compileTenantAlertGroups(tar *obs.TenantAlertRule, minInterval time.Duration) ([]any, int, error) {
	defaultInt := strings.TrimSpace(tar.Spec.Interval)
	if defaultInt != "" {
		if err := validateMinInterval(defaultInt, minInterval); err != nil {
			return nil, 0, err
		}
	}

	var (
		groups    = make([]any, 0, len(tar.Spec.Groups))
		ruleCount int
	)
	for _, g := range tar.Spec.Groups {
		gInterval := strings.TrimSpace(g.Interval)
		if gInterval == "" {
			gInterval = defaultInt
		}
		if gInterval != "" {
			if err := validateMinInterval(gInterval, minInterval); err != nil {
				return nil, 0, fmt.Errorf("group %q: %w", g.Name, err)
			}
		}

		rules := make([]any, 0, len(g.Rules))
		for _, rule := range g.Rules {
			rewritten, err := promqlguard.EnforceTenant(rule.Expr, tar.Namespace)
			if err != nil {
				return nil, 0, fmt.Errorf("group %q alert %q: %w", g.Name, rule.Alert, err)
			}
			lbls := map[string]any{}
			for k, v := range rule.Labels {
				lbls[k] = v
			}
			// Always overwrite tenant routing labels to prevent spoofing.
			lbls["namespace"] = tar.Namespace
			lbls["obs_tenant"] = tar.Namespace
			if tar.Spec.Notification != nil && strings.TrimSpace(tar.Spec.Notification.ReceiverRef) != "" {
				lbls["obs_receiver"] = strings.TrimSpace(tar.Spec.Notification.ReceiverRef)
			}

			rObj := map[string]any{
				"alert":  rule.Alert,
				"expr":   rewritten,
				"labels": lbls,
			}
			if f := strings.TrimSpace(rule.For); f != "" {
				rObj["for"] = f
			}
			if kf := strings.TrimSpace(rule.KeepFiringFor); kf != "" {
				rObj["keep_firing_for"] = kf
			}
			if len(rule.Annotations) > 0 {
				anns := map[string]any{}
				for k, v := range rule.Annotations {
					anns[k] = v
				}
				rObj["annotations"] = anns
			}
			rules = append(rules, rObj)
			ruleCount++
		}

		gObj := map[string]any{
			"name":  tar.Namespace + "/" + tar.Name + "/" + g.Name,
			"rules": rules,
		}
		if gInterval != "" {
			gObj["interval"] = gInterval
		}
		groups = append(groups, gObj)
	}
	return groups, ruleCount, nil
}

func validateMinInterval(raw string, minInterval time.Duration) error {
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return fmt.Errorf("invalid interval %q", raw)
	}
	if d < minInterval {
		return fmt.Errorf("interval %s is below minimum allowed %s", d, minInterval)
	}
	return nil
}

func (r *TenantAlertRuleReconciler) reconcileCompiledRule(
	ctx context.Context,
	tar *obs.TenantAlertRule,
	gvk schema.GroupVersionKind,
	compiledName string,
	groups []any,
	extraLabels map[string]string,
) error {
	lbls := map[string]string{
		labelManagedBy:    managedByValue,
		labelManagedAlert: valueTrue,
	}
	maps.Copy(lbls, extraLabels)

	existing := &unstructured.Unstructured{}
	existing.SetGroupVersionKind(gvk)
	key := types.NamespacedName{Namespace: tar.Namespace, Name: compiledName}
	err := r.Get(ctx, key, existing)
	if apierrors.IsNotFound(err) {
		obj := &unstructured.Unstructured{
			Object: map[string]any{
				"spec": map[string]any{
					"groups": groups,
				},
			},
		}
		obj.SetGroupVersionKind(gvk)
		obj.SetNamespace(tar.Namespace)
		obj.SetName(compiledName)
		obj.SetLabels(lbls)
		if err := controllerutil.SetControllerReference(tar, obj, r.Scheme); err != nil {
			return err
		}
		return r.Create(ctx, obj)
	}
	if err != nil {
		return err
	}

	orig := existing.DeepCopy()
	existing.SetLabels(lbls)
	if err := unstructured.SetNestedSlice(existing.Object, groups, "spec", "groups"); err != nil {
		return err
	}
	if equality.Semantic.DeepEqual(orig.GetLabels(), existing.GetLabels()) &&
		equality.Semantic.DeepEqual(orig.Object["spec"], existing.Object["spec"]) {
		return nil
	}
	return r.Patch(ctx, existing, client.MergeFrom(orig))
}

func (r *TenantAlertRuleReconciler) deleteCompiledRule(ctx context.Context, gvk schema.GroupVersionKind, ns, name string) error {
	obj := &unstructured.Unstructured{}
	obj.SetGroupVersionKind(gvk)
	obj.SetNamespace(ns)
	obj.SetName(name)
	return client.IgnoreNotFound(r.Delete(ctx, obj))
}

func (r *TenantAlertRuleReconciler) failRule(ctx context.Context, tar *obs.TenantAlertRule, reason string, err error) (ctrl.Result, error) {
	safeMsg := sanitizeErrorMessage(err)
	r.recordEvent(tar, corev1.EventTypeWarning, reason, safeMsg)
	orig := tar.DeepCopy()
	tar.Status.ObservedGeneration = tar.Generation
	tar.Status.Phase = obs.PhaseFailed
	tar.Status.RuleCount = 0
	tar.Status.CompiledResource = ""
	meta.SetStatusCondition(&tar.Status.Conditions, metav1.Condition{
		Type:               condReady,
		Status:             metav1.ConditionFalse,
		Reason:             reason,
		Message:            safeMsg,
		ObservedGeneration: tar.Generation,
	})
	_, _ = r.patchStatus(ctx, orig, tar)
	return ctrl.Result{}, nil
}

func (r *TenantAlertRuleReconciler) patchStatus(ctx context.Context, orig, tar *obs.TenantAlertRule) (ctrl.Result, error) {
	if equality.Semantic.DeepEqual(orig.Status, tar.Status) {
		return ctrl.Result{}, nil
	}
	if err := r.Status().Patch(ctx, tar, client.MergeFromWithOptions(orig, client.MergeFromWithOptimisticLock{})); err != nil {
		if apierrors.IsConflict(err) {
			return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
		}
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

// SetupWithManager registers TenantAlertRuleReconciler with the manager.
func (r *TenantAlertRuleReconciler) SetupWithManager(mgr ctrl.Manager) error {
	enqueueNSRules := handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []reconcile.Request {
		list := &obs.TenantAlertRuleList{}
		if err := mgr.GetClient().List(ctx, list, client.InNamespace(obj.GetNamespace())); err != nil {
			return nil
		}
		reqs := make([]reconcile.Request, 0, len(list.Items))
		for i := range list.Items {
			reqs = append(reqs, reconcile.Request{NamespacedName: types.NamespacedName{
				Namespace: list.Items[i].Namespace,
				Name:      list.Items[i].Name,
			}})
		}
		return reqs
	})

	enqueueAllRules := handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, _ client.Object) []reconcile.Request {
		list := &obs.TenantAlertRuleList{}
		if err := mgr.GetClient().List(ctx, list); err != nil {
			return nil
		}
		reqs := make([]reconcile.Request, 0, len(list.Items))
		for i := range list.Items {
			reqs = append(reqs, reconcile.Request{NamespacedName: types.NamespacedName{
				Namespace: list.Items[i].Namespace,
				Name:      list.Items[i].Name,
			}})
		}
		return reqs
	})

	isConfigCM := func(o client.Object) bool {
		return o.GetNamespace() == r.ConfigNamespace && o.GetName() == r.ConfigName
	}
	cfgPred := predicate.Funcs{
		CreateFunc:  func(e event.CreateEvent) bool { return isConfigCM(e.Object) },
		DeleteFunc:  func(e event.DeleteEvent) bool { return isConfigCM(e.Object) },
		GenericFunc: func(e event.GenericEvent) bool { return isConfigCM(e.Object) },
		UpdateFunc: func(e event.UpdateEvent) bool {
			if !isConfigCM(e.ObjectNew) {
				return false
			}
			oldCM, ok1 := e.ObjectOld.(*corev1.ConfigMap)
			newCM, ok2 := e.ObjectNew.(*corev1.ConfigMap)
			if !ok1 || !ok2 {
				return true
			}
			return oldCM.Data[config.DefaultConfigMapKey] != newCM.Data[config.DefaultConfigMapKey]
		},
	}

	return ctrl.NewControllerManagedBy(mgr).
		For(&obs.TenantAlertRule{}).
		Watches(&obs.MetricsTenant{}, enqueueNSRules).
		Watches(&corev1.ConfigMap{}, enqueueAllRules, builder.WithPredicates(cfgPred)).
		WithOptions(ctrlcontroller.Options{MaxConcurrentReconciles: defaultMaxConcurrentRec}).
		Named("tenantalertrule").
		Complete(r)
}
