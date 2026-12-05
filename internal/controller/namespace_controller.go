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
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	obs "github.com/scclabs/observability/api/v1alpha1"
)

const (
	SingletonName              = "default"
	LabelEnabled               = "obs.scclabs.dev/enabled"
	LabelAutoCreated           = "obs.scclabs.dev/auto-created"
	LabelDashboardConfigMap    = "obs.scclabs.dev/grafana-dashboard"
	AnnotationGrafanaRole      = "obs.scclabs.dev/grafana-role"
	AnnotationAdoptRetainedOrg = "obs.scclabs.dev/adopt-retained-grafana-org"
	FinalizerName              = "obs.scclabs.dev/finalizer"

	CredentialsSecretName  = "observability-credentials"
	GrafanaLoginSecretName = "observability-grafana-login"
	MasterHMACSecretName   = "observability-master-hmac"

	labelManagedBy = "app.kubernetes.io/managed-by"
	managedByValue = "observability"
	valueTrue      = "true"
)

// NamespaceReconciler maintains MetricsTenant/default in Namespaces labelled obs.scclabs.dev/enabled=true.
type NamespaceReconciler struct {
	client.Client
	SystemNamespace string
}

// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch
// +kubebuilder:rbac:groups=obs.scclabs.dev,resources=metricstenants,verbs=get;list;watch;create;update;patch;delete

func (r *NamespaceReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	if isReservedNamespace(req.Name, r.SystemNamespace) {
		return ctrl.Result{}, nil
	}

	ns := &corev1.Namespace{}
	if err := r.Get(ctx, types.NamespacedName{Name: req.Name}, ns); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !ns.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}

	enabled := ns.Labels[LabelEnabled] == valueTrue
	existing := &obs.MetricsTenant{}
	err := r.Get(ctx, types.NamespacedName{Namespace: ns.Name, Name: SingletonName}, existing)
	exists := err == nil
	if err != nil && !apierrors.IsNotFound(err) {
		return ctrl.Result{}, err
	}

	if !enabled {
		if exists && existing.Labels[LabelAutoCreated] == valueTrue {
			return ctrl.Result{}, client.IgnoreNotFound(r.Delete(ctx, existing))
		}
		return ctrl.Result{}, nil
	}

	desiredRole := parseAnnotatedRole(ns.Annotations[AnnotationGrafanaRole])
	if !exists {
		mt := &obs.MetricsTenant{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: ns.Name,
				Name:      SingletonName,
				Labels: map[string]string{
					LabelAutoCreated: valueTrue,
				},
			},
			Spec: obs.MetricsTenantSpec{
				Grafana: obs.MetricsTenantGrafanaSpec{
					DefaultRole:    desiredRole,
					DeletionPolicy: obs.DeletionPolicyRetain,
				},
			},
		}
		err = r.Create(ctx, mt)
		if apierrors.IsAlreadyExists(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	if existing.Labels[LabelAutoCreated] != valueTrue {
		return ctrl.Result{}, nil
	}
	if desiredRole != "" && existing.Spec.Grafana.DefaultRole != desiredRole {
		orig := existing.DeepCopy()
		existing.Spec.Grafana.DefaultRole = desiredRole
		return ctrl.Result{}, r.Patch(ctx, existing, client.MergeFrom(orig))
	}
	return ctrl.Result{}, nil
}

func (r *NamespaceReconciler) SetupWithManager(mgr ctrl.Manager) error {
	mapTenantToNS := handler.EnqueueRequestsFromMapFunc(func(_ context.Context, o client.Object) []reconcile.Request {
		if o.GetNamespace() == "" {
			return nil
		}
		return []reconcile.Request{{NamespacedName: types.NamespacedName{Name: o.GetNamespace()}}}
	})
	return ctrl.NewControllerManagedBy(mgr).
		For(&corev1.Namespace{}).
		Watches(&obs.MetricsTenant{}, mapTenantToNS).
		Named("namespace").
		Complete(r)
}

func parseAnnotatedRole(raw string) obs.GrafanaRole {
	switch strings.TrimSpace(raw) {
	case string(obs.GrafanaRoleEditor):
		return obs.GrafanaRoleEditor
	case string(obs.GrafanaRoleViewer):
		return obs.GrafanaRoleViewer
	default:
		return obs.GrafanaRoleViewer
	}
}

func isReservedNamespace(ns, sysNS string) bool {
	if ns == "" || strings.HasPrefix(ns, "kube-") {
		return true
	}
	switch ns {
	case "default", "observability-system", "kubeport-system", "workspace-system", sysNS:
		return true
	}
	return false
}
