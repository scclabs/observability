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
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlcontroller "sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	obs "github.com/scclabs/observability/api/v1alpha1"
	"github.com/scclabs/observability/internal/config"
	"github.com/scclabs/observability/internal/gateway"
	"github.com/scclabs/observability/internal/grafana"
	"github.com/scclabs/observability/internal/promqlguard"
)

const (
	viewFinalizerName = "obs.scclabs.dev/metricsview-finalizer"
)

var protectedSystemNamespaces = map[string]struct{}{
	"kube-system":     {},
	"kube-public":     {},
	"kube-node-lease": {},
}

// MetricsViewReconciler reconciles platform-controlled MetricsView objects in ConfigNamespace,
// issuing obs_v_* read-only multi-namespace credentials and optional Grafana Orgs.
type MetricsViewReconciler struct {
	client.Client
	APIReader       client.Reader
	Scheme          *runtime.Scheme
	Recorder        events.EventRecorder
	ConfigNamespace string
	ConfigName      string
	HTTPClient      *http.Client
	Now             func() time.Time
}

// +kubebuilder:rbac:groups=obs.scclabs.dev,resources=metricsviews,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=obs.scclabs.dev,resources=metricsviews/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=obs.scclabs.dev,resources=metricsviews/finalizers,verbs=update

func (r *MetricsViewReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *MetricsViewReconciler) apiReader() client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return r.Client
}

func (r *MetricsViewReconciler) recordEvent(obj runtime.Object, eventType, reason, msg string) {
	if r.Recorder != nil {
		r.Recorder.Eventf(obj, nil, eventType, reason, reason, "%s", msg)
	}
}

func (r *MetricsViewReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	mv := &obs.MetricsView{}
	if err := r.Get(ctx, req.NamespacedName, mv); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	// Strictly enforce MetricsView may only live in the platform ConfigNamespace.
	if mv.Namespace != r.ConfigNamespace {
		return r.failView(ctx, mv, "InvalidNamespace",
			fmt.Errorf("MetricsView is only permitted in platform namespace %q (found in %q)", r.ConfigNamespace, mv.Namespace))
	}

	cfg, cfgErr := config.Load(ctx, r.Client, r.ConfigNamespace, r.ConfigName)
	if cfgErr != nil {
		return r.failView(ctx, mv, "InvalidPlatformConfig", cfgErr)
	}

	if !mv.DeletionTimestamp.IsZero() {
		return r.reconcileDelete(ctx, mv, cfg)
	}

	if controllerutil.AddFinalizer(mv, viewFinalizerName) {
		if err := r.Update(ctx, mv); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, nil
	}

	orig := mv.DeepCopy()
	mv.Status.ObservedGeneration = mv.Generation

	effLimits, limErr := computeEffectiveLimits(mv.Spec.Limits, cfg.Gateway.MaxAllowedLimits)
	if limErr != nil {
		return r.failView(ctx, mv, "InvalidLimits", limErr)
	}
	mv.Status.EffectiveLimits = effLimits

	resolvedNS, resErr := r.resolveNamespaces(ctx, mv)
	if resErr != nil {
		return r.failView(ctx, mv, "InvalidNamespaceSelector", resErr)
	}
	mv.Status.ResolvedNamespaces = resolvedNS

	metricsURL := buildViewMetricsURL(cfg.Gateway.ExternalURL, mv.Name)
	mv.Status.MetricsURL = metricsURL

	secName := "observability-view-" + mv.Name
	viewToken, rotated, secretExisted, err := r.ensureViewCredentialsSecret(ctx, mv, secName, metricsURL)
	if err != nil {
		return r.failView(ctx, mv, "CredentialsSecretError", err)
	}
	mv.Status.CredentialsSecret = secName

	now := r.now()
	rotatePending := rotated || (secretExisted && mv.Spec.RotateID != mv.Status.ActiveRotateID)
	hashes, nextExpiry := computeUserHashes(mv.Status.UserCredentialHashes, gateway.HashToken(viewToken), rotatePending, now, cfg.GracePeriod())
	mv.Status.ActiveRotateID = mv.Spec.RotateID

	if rotated {
		metricCredentialRotations.WithLabelValues("manual").Inc()
		r.recordEvent(mv, corev1.EventTypeNormal, "ViewCredentialRotated", "Rotated MetricsView credentials")
	}

	grafHash, grafStatus, grafErr := r.reconcileViewGrafana(ctx, mv, cfg)
	mv.Status.Grafana = grafStatus

	if mv.Spec.Suspend {
		mv.Status.Phase = obs.PhaseSuspended
		mv.Status.UserCredentialHashes = nil
		mv.Status.GrafanaCredentialHash = ""
		meta.SetStatusCondition(&mv.Status.Conditions, metav1.Condition{
			Type:               condReady,
			Status:             metav1.ConditionFalse,
			Reason:             obs.PhaseSuspended,
			Message:            "metrics view queries are suspended",
			ObservedGeneration: mv.Generation,
		})
	} else {
		mv.Status.UserCredentialHashes = hashes
		mv.Status.GrafanaCredentialHash = grafHash
		mv.Status.Phase = obs.PhaseReady
		msg := fmt.Sprintf("view ready across %d namespaces", len(resolvedNS))
		if grafErr != nil {
			log.FromContext(ctx).Error(grafErr, "Managed Grafana view sync failed", "view", mv.Name)
			msg = "view credentials ready; Managed Grafana degraded"
		}
		meta.SetStatusCondition(&mv.Status.Conditions, metav1.Condition{
			Type:               condReady,
			Status:             metav1.ConditionTrue,
			Reason:             obs.PhaseReady,
			Message:            msg,
			ObservedGeneration: mv.Generation,
		})
	}

	if !equality.Semantic.DeepEqual(orig.Status, mv.Status) {
		if err := r.Status().Patch(ctx, mv, client.MergeFromWithOptions(orig, client.MergeFromWithOptimisticLock{})); err != nil {
			if apierrors.IsConflict(err) {
				return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
			}
			return ctrl.Result{}, err
		}
	}
	if grafErr != nil {
		return ctrl.Result{RequeueAfter: 15 * time.Second}, nil
	}
	if !nextExpiry.IsZero() {
		return ctrl.Result{RequeueAfter: max(nextExpiry.Sub(now)+time.Second, time.Second)}, nil
	}
	return ctrl.Result{}, nil
}

func (r *MetricsViewReconciler) resolveNamespaces(ctx context.Context, mv *obs.MetricsView) ([]string, error) {
	exclude := make(map[string]struct{}, len(mv.Spec.ExcludeNamespaces))
	for _, ex := range mv.Spec.ExcludeNamespaces {
		exclude[strings.TrimSpace(ex)] = struct{}{}
	}
	set := map[string]struct{}{}
	for _, ns := range mv.Spec.Namespaces {
		trimmed := strings.TrimSpace(ns)
		if !promqlguard.IsValidNamespaceName(trimmed) {
			return nil, fmt.Errorf("invalid namespace name %q in spec.namespaces", ns)
		}
		if _, skip := exclude[trimmed]; !skip {
			set[trimmed] = struct{}{}
		}
	}
	if mv.Spec.NamespaceSelector != nil {
		sel, err := metav1.LabelSelectorAsSelector(mv.Spec.NamespaceSelector)
		if err != nil {
			return nil, fmt.Errorf("invalid spec.namespaceSelector: %w", err)
		}
		nsList := &corev1.NamespaceList{}
		if err := r.List(ctx, nsList); err != nil {
			return nil, err
		}
		for i := range nsList.Items {
			ns := &nsList.Items[i]
			if _, isSys := protectedSystemNamespaces[ns.Name]; isSys {
				continue
			}
			if _, skip := exclude[ns.Name]; skip {
				continue
			}
			if sel.Matches(labels.Set(ns.Labels)) {
				set[ns.Name] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(set))
	for ns := range set {
		out = append(out, ns)
	}
	slices.Sort(out)
	return out, nil
}

func (r *MetricsViewReconciler) ensureViewCredentialsSecret(
	ctx context.Context, mv *obs.MetricsView, secName, metricsURL string,
) (string, bool, bool, error) {
	sec := &corev1.Secret{}
	key := types.NamespacedName{Namespace: mv.Namespace, Name: secName}
	err := r.Get(ctx, key, sec)
	if err != nil && !apierrors.IsNotFound(err) {
		return "", false, false, err
	}
	exists := err == nil
	secretRotateID, hasRotateAnn := sec.Annotations[annotationSecretRotateID]
	rotateRequested := mv.Spec.RotateID != mv.Status.ActiveRotateID && (!exists || !hasRotateAnn || secretRotateID != mv.Spec.RotateID)

	var token string
	if exists && !rotateRequested {
		existingTok := string(sec.Data[secretKeyToken])
		if strings.HasPrefix(existingTok, gateway.ViewTokenPrefix) && len(existingTok) >= len(gateway.ViewTokenPrefix)+32 {
			token = existingTok
		}
	}
	rotated := false
	if token == "" {
		raw, randErr := randomHex(24)
		if randErr != nil {
			return "", false, exists, randErr
		}
		token = gateway.ViewTokenPrefix + raw
		rotated = exists && rotateRequested
	}

	desired := map[string][]byte{
		corev1.BasicAuthUsernameKey: []byte(mv.Name),
		corev1.BasicAuthPasswordKey: []byte(token),
		secretKeyToken:              []byte(token),
		secretKeyMetricsURL:         []byte(metricsURL),
	}
	anns := map[string]string{annotationSecretRotateID: mv.Spec.RotateID}
	if !exists {
		newSec := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:   mv.Namespace,
				Name:        secName,
				Annotations: anns,
				Labels:      map[string]string{labelManagedBy: managedByValue},
			},
			Type: corev1.SecretTypeBasicAuth,
			Data: desired,
		}
		if err := controllerutil.SetControllerReference(mv, newSec, r.Scheme); err != nil {
			return "", false, exists, err
		}
		return token, rotated, exists, r.Create(ctx, newSec)
	}
	if secretDataContains(sec.Data, desired) && sec.Labels[labelManagedBy] == managedByValue && annotationsMatch(sec.Annotations, anns) {
		return token, rotated, exists, nil
	}
	orig := sec.DeepCopy()
	if sec.Labels == nil {
		sec.Labels = map[string]string{}
	}
	sec.Labels[labelManagedBy] = managedByValue
	if sec.Annotations == nil {
		sec.Annotations = map[string]string{}
	}
	maps.Copy(sec.Annotations, anns)
	if sec.Data == nil {
		sec.Data = map[string][]byte{}
	}
	maps.Copy(sec.Data, desired)
	return token, rotated, exists, r.Patch(ctx, sec, client.MergeFrom(orig))
}

func (r *MetricsViewReconciler) reconcileViewGrafana(
	ctx context.Context, mv *obs.MetricsView, cfg *config.Config,
) (string, *obs.MetricsTenantGrafanaStatus, error) {
	enabled := cfg.Grafana.Enabled
	if mv.Spec.Grafana.Enabled != nil {
		enabled = *mv.Spec.Grafana.Enabled
	}
	if !enabled || !cfg.Grafana.Enabled {
		return "", &obs.MetricsTenantGrafanaStatus{Phase: obs.PhaseDisabled}, nil
	}

	derivedTok, err := r.deriveViewGrafanaToken(ctx, mv.Name, string(mv.UID))
	if err != nil {
		return "", &obs.MetricsTenantGrafanaStatus{Phase: obs.PhaseFailed, Message: sanitizeErrorMessage(err)}, err
	}
	grafHash := gateway.HashToken(derivedTok)

	cl, err := r.buildGrafanaClient(ctx, cfg)
	if err != nil {
		return grafHash, &obs.MetricsTenantGrafanaStatus{Phase: obs.PhaseFailed, Message: sanitizeErrorMessage(err)}, err
	}

	orgName := cfg.Grafana.ViewOrgPrefix + mv.Name
	allowAdopt := mv.Annotations[AnnotationAdoptRetainedOrg] == valueTrue
	orgID, err := cl.EnsureOrg(ctx, orgName, string(mv.UID), allowAdopt)
	if err != nil {
		if _, isConflict := errors.AsType[*grafana.OrgUIDConflictError](err); isConflict {
			r.recordEvent(mv, corev1.EventTypeWarning, "GrafanaOrgUIDConflict", sanitizeErrorMessage(err))
		}
		return grafHash, &obs.MetricsTenantGrafanaStatus{Phase: obs.PhaseFailed, Message: sanitizeErrorMessage(err)}, err
	}

	gwBase := cfg.Gateway.InternalURL
	if gwBase == "" {
		gwBase = cfg.Gateway.ExternalURL
	}
	if err := cl.EnsurePrometheusDataSource(ctx, orgID, buildViewMetricsURL(gwBase, mv.Name), derivedTok); err != nil {
		return grafHash, &obs.MetricsTenantGrafanaStatus{Phase: obs.PhaseFailed, OrgID: orgID, Message: sanitizeErrorMessage(err)}, err
	}
	if err := cl.EnsureOrgPreferences(ctx, orgID, mv.Spec.Grafana.HomeDashboardUID, mv.Spec.Grafana.Timezone); err != nil {
		return grafHash, &obs.MetricsTenantGrafanaStatus{Phase: obs.PhaseFailed, OrgID: orgID, Message: sanitizeErrorMessage(err)}, err
	}

	grafExtURL := buildGrafanaOrgURL(cfg.Grafana.ExternalURL, orgID)
	loginSecret, err := r.reconcileViewGrafanaLocalUser(ctx, cl, mv, cfg, orgID, grafExtURL)
	if err != nil {
		return grafHash, &obs.MetricsTenantGrafanaStatus{Phase: obs.PhaseFailed, OrgID: orgID, Message: sanitizeErrorMessage(err)}, err
	}

	return grafHash, &obs.MetricsTenantGrafanaStatus{
		Phase:         obs.PhaseReady,
		URL:           grafExtURL,
		OrgID:         orgID,
		DatasourceUID: grafana.DatasourceUID,
		LoginSecret:   loginSecret,
	}, nil
}

func (r *MetricsViewReconciler) reconcileViewGrafanaLocalUser(
	ctx context.Context, cl *grafana.Client, mv *obs.MetricsView, cfg *config.Config, orgID int64, grafURL string,
) (string, error) {
	localEnabled := cfg.Grafana.LocalUser.Enabled
	if mv.Spec.Grafana.LocalUser != nil {
		localEnabled = *mv.Spec.Grafana.LocalUser
	}
	login := "view-" + mv.Name
	secName := "observability-view-" + mv.Name + "-grafana-login"
	secKey := types.NamespacedName{Namespace: mv.Namespace, Name: secName}

	if !localEnabled {
		existing := &corev1.Secret{}
		if err := r.Get(ctx, secKey, existing); err == nil {
			_ = r.Delete(ctx, existing)
		}
		return "", cl.DeleteLocalUser(ctx, login)
	}
	role := string(mv.Spec.Grafana.DefaultRole)
	if role != string(obs.GrafanaRoleEditor) && role != string(obs.GrafanaRoleViewer) {
		role = cfg.Grafana.DefaultRole
	}
	sec := &corev1.Secret{}
	err := r.Get(ctx, secKey, sec)
	if err != nil && !apierrors.IsNotFound(err) {
		return "", err
	}
	exists := err == nil
	password := ""
	syncPassword := false
	if exists {
		password = string(sec.Data["password"])
	}
	if len(password) < 16 {
		password, err = randomHex(16)
		if err != nil {
			return "", err
		}
		syncPassword = true
	}
	if err := cl.EnsureLocalUser(ctx, orgID, login, password, role, syncPassword); err != nil {
		return "", err
	}
	desired := map[string][]byte{
		"username":   []byte(login),
		"password":   []byte(password),
		"grafanaURL": []byte(grafURL),
		"orgID":      []byte(strconv.FormatInt(orgID, 10)),
		"role":       []byte(role),
	}
	if !exists {
		newSec := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: mv.Namespace,
				Name:      secName,
				Labels:    map[string]string{labelManagedBy: managedByValue},
			},
			Type: corev1.SecretTypeOpaque,
			Data: desired,
		}
		if err := controllerutil.SetControllerReference(mv, newSec, r.Scheme); err != nil {
			return "", err
		}
		return secName, r.Create(ctx, newSec)
	}
	if secretDataContains(sec.Data, desired) {
		return secName, nil
	}
	orig := sec.DeepCopy()
	if sec.Data == nil {
		sec.Data = map[string][]byte{}
	}
	maps.Copy(sec.Data, desired)
	return secName, r.Patch(ctx, sec, client.MergeFrom(orig))
}

func (r *MetricsViewReconciler) deriveViewGrafanaToken(ctx context.Context, viewName, viewUID string) (string, error) {
	sec := &corev1.Secret{}
	key := types.NamespacedName{Namespace: r.ConfigNamespace, Name: MasterHMACSecretName}
	if err := r.apiReader().Get(ctx, key, sec); err != nil {
		return "", err
	}
	master := sec.Data["hmac-key"]
	if len(master) < 16 {
		return "", fmt.Errorf("secret %s/%s has invalid hmac-key length", r.ConfigNamespace, MasterHMACSecretName)
	}
	mac := hmac.New(sha256.New, master)
	_, _ = mac.Write([]byte("grafana-view:" + viewName + ":" + viewUID))
	sum := mac.Sum(nil)
	return gateway.GrafanaTokenPrefix + hex.EncodeToString(sum[:24]), nil
}

func (r *MetricsViewReconciler) buildGrafanaClient(ctx context.Context, cfg *config.Config) (*grafana.Client, error) {
	sec := &corev1.Secret{}
	if err := r.apiReader().Get(ctx, types.NamespacedName{Namespace: r.ConfigNamespace, Name: cfg.Grafana.AdminSecretName}, sec); err != nil {
		return nil, fmt.Errorf("get Grafana admin Secret %s/%s: %w", r.ConfigNamespace, cfg.Grafana.AdminSecretName, err)
	}
	user := strings.TrimSpace(string(sec.Data["admin-user"]))
	if user == "" {
		user = strings.TrimSpace(string(sec.Data["username"]))
	}
	pass := string(sec.Data["admin-password"])
	if pass == "" {
		pass = string(sec.Data["password"])
	}
	return grafana.NewClient(cfg.Grafana.AdminURL, user, pass, r.HTTPClient)
}

func (r *MetricsViewReconciler) reconcileDelete(ctx context.Context, mv *obs.MetricsView, cfg *config.Config) (ctrl.Result, error) {
	if !controllerutil.ContainsFinalizer(mv, viewFinalizerName) {
		return ctrl.Result{}, nil
	}
	if cfg.Grafana.Enabled && cfg.Grafana.AdminURL != "" && cfg.Grafana.AdminSecretName != "" {
		if cl, err := r.buildGrafanaClient(ctx, cfg); err == nil {
			orgName := cfg.Grafana.ViewOrgPrefix + mv.Name
			deleteOrg := mv.Spec.Grafana.DeletionPolicy == obs.DeletionPolicyDelete
			if cleanErr := cl.CleanupOrg(ctx, orgName, "view-"+mv.Name, deleteOrg); cleanErr != nil {
				return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
			}
		}
	}
	controllerutil.RemoveFinalizer(mv, viewFinalizerName)
	return ctrl.Result{}, r.Update(ctx, mv)
}

func (r *MetricsViewReconciler) failView(ctx context.Context, mv *obs.MetricsView, reason string, err error) (ctrl.Result, error) {
	safeMsg := sanitizeErrorMessage(err)
	r.recordEvent(mv, corev1.EventTypeWarning, reason, safeMsg)
	orig := mv.DeepCopy()
	mv.Status.ObservedGeneration = mv.Generation
	mv.Status.Phase = obs.PhaseFailed
	meta.SetStatusCondition(&mv.Status.Conditions, metav1.Condition{
		Type:               condReady,
		Status:             metav1.ConditionFalse,
		Reason:             reason,
		Message:            safeMsg,
		ObservedGeneration: mv.Generation,
	})
	if !equality.Semantic.DeepEqual(orig.Status, mv.Status) {
		_ = r.Status().Patch(ctx, mv, client.MergeFrom(orig))
	}
	return ctrl.Result{}, nil
}

func buildViewMetricsURL(externalBase, viewName string) string {
	base := strings.TrimRight(strings.TrimSpace(externalBase), "/")
	if base == "" {
		return ""
	}
	return base + "/view/" + url.PathEscape(viewName) + "/prometheus"
}

// SetupWithManager registers MetricsViewReconciler with the manager.
func (r *MetricsViewReconciler) SetupWithManager(mgr ctrl.Manager) error {
	enqueueViews := handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, _ client.Object) []reconcile.Request {
		list := &obs.MetricsViewList{}
		if err := mgr.GetClient().List(ctx, list, client.InNamespace(r.ConfigNamespace)); err != nil {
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

	return ctrl.NewControllerManagedBy(mgr).
		For(&obs.MetricsView{}).
		Watches(&corev1.Namespace{}, enqueueViews).
		WithOptions(ctrlcontroller.Options{MaxConcurrentReconciles: defaultMaxConcurrentRec}).
		Named("metricsview").
		Complete(r)
}
