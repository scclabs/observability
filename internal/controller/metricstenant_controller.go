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
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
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
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlcontroller "sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	obs "github.com/scclabs/observability/api/v1alpha1"
	"github.com/scclabs/observability/internal/config"
	"github.com/scclabs/observability/internal/gateway"
	"github.com/scclabs/observability/internal/grafana"
)

const (
	condReady                = "Ready"
	condGrafanaReady         = "GrafanaReady"
	terminatingForceUnlock   = 2 * time.Minute
	defaultMaxConcurrentRec  = 8
	annotationSecretRotateID = "obs.scclabs.dev/rotate-id"
)

// MetricsTenantReconciler reconciles MetricsTenant objects, issuing namespace-scoped
// Secrets and provisioning isolated Managed Grafana Organizations and DataSources.
type MetricsTenantReconciler struct {
	client.Client
	APIReader       client.Reader
	Scheme          *runtime.Scheme
	ConfigNamespace string
	ConfigName      string
	HTTPClient      *http.Client
	Now             func() time.Time
}

// +kubebuilder:rbac:groups=obs.scclabs.dev,resources=metricstenants,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=obs.scclabs.dev,resources=metricstenants/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=obs.scclabs.dev,resources=metricstenants/finalizers,verbs=update
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=get;list;watch

func (r *MetricsTenantReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *MetricsTenantReconciler) apiReader() client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return r.Client
}

func (r *MetricsTenantReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	mt := &obs.MetricsTenant{}
	if err := r.Get(ctx, req.NamespacedName, mt); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	cfg, cfgErr := config.Load(ctx, r.Client, r.ConfigNamespace, r.ConfigName)
	if cfgErr != nil {
		return r.failTenant(ctx, mt, "InvalidPlatformConfig", cfgErr)
	}

	if !mt.DeletionTimestamp.IsZero() {
		return r.reconcileDelete(ctx, mt, cfg)
	}

	if controllerutil.AddFinalizer(mt, FinalizerName) {
		if err := r.Update(ctx, mt); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, nil
	}

	ns := &corev1.Namespace{}
	if err := r.Get(ctx, types.NamespacedName{Name: mt.Namespace}, ns); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	orig := mt.DeepCopy()
	mt.Status.ObservedGeneration = mt.Generation

	metricsURL := buildMetricsURL(cfg.Gateway.ExternalURL, mt.Namespace)
	mt.Status.MetricsURL = metricsURL

	userToken, rotated, secretExisted, err := r.ensureUserCredentialsSecret(ctx, mt, metricsURL)
	if err != nil {
		return r.failTenant(ctx, mt, "CredentialsSecretError", err)
	}
	mt.Status.CredentialsSecret = CredentialsSecretName

	now := r.now()
	rotatePending := rotated || (secretExisted && mt.Spec.RotateID != mt.Status.ActiveRotateID)
	hashes, nextExpiry := computeUserHashes(mt.Status.UserCredentialHashes, gateway.HashToken(userToken), rotatePending, now, cfg.GracePeriod())
	mt.Status.ActiveRotateID = mt.Spec.RotateID

	grafHash, grafStatus, grafErr := r.reconcileGrafana(ctx, mt, ns, cfg)
	mt.Status.Grafana = grafStatus

	if mt.Spec.Suspend {
		mt.Status.Phase = obs.PhaseSuspended
		mt.Status.UserCredentialHashes = nil
		mt.Status.GrafanaCredentialHash = ""
		meta.SetStatusCondition(&mt.Status.Conditions, metav1.Condition{
			Type:               condReady,
			Status:             metav1.ConditionFalse,
			Reason:             obs.PhaseSuspended,
			Message:            "metric queries are suspended for this namespace",
			ObservedGeneration: mt.Generation,
		})
	} else {
		mt.Status.UserCredentialHashes = hashes
		mt.Status.GrafanaCredentialHash = grafHash
		msg := "tenant observability credentials and endpoints are ready"
		if grafErr != nil {
			logger.Error(grafErr, "Managed Grafana reconciliation failed", "namespace", mt.Namespace)
			msg = "VictoriaMetrics credentials ready; Managed Grafana degraded"
		}
		mt.Status.Phase = obs.PhaseReady
		meta.SetStatusCondition(&mt.Status.Conditions, metav1.Condition{
			Type:               condReady,
			Status:             metav1.ConditionTrue,
			Reason:             obs.PhaseReady,
			Message:            msg,
			ObservedGeneration: mt.Generation,
		})
	}

	if !equality.Semantic.DeepEqual(orig.Status, mt.Status) {
		if err := r.Status().Patch(ctx, mt, client.MergeFromWithOptions(orig, client.MergeFromWithOptimisticLock{})); err != nil {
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
		wait := max(nextExpiry.Sub(now)+time.Second, time.Second)
		return ctrl.Result{RequeueAfter: wait}, nil
	}
	return ctrl.Result{}, nil
}

func (r *MetricsTenantReconciler) reconcileDelete(ctx context.Context, mt *obs.MetricsTenant, cfg *config.Config) (ctrl.Result, error) {
	if !controllerutil.ContainsFinalizer(mt, FinalizerName) {
		return ctrl.Result{}, nil
	}

	if cfg.Grafana.Enabled && cfg.Grafana.AdminURL != "" && cfg.Grafana.AdminSecretName != "" {
		cl, err := r.buildGrafanaClient(ctx, cfg)
		if err == nil {
			orgName := cfg.Grafana.OrgPrefix + mt.Namespace
			localLogin := "ns-" + mt.Namespace
			deleteOrg := mt.Spec.Grafana.DeletionPolicy == obs.DeletionPolicyDelete
			err = cl.CleanupOrg(ctx, orgName, localLogin, deleteOrg)
		}
		if err != nil && !r.canForceUnlockTerminatingNS(ctx, mt.Namespace) {
			log.FromContext(ctx).Error(err, "Grafana cleanup failed; retrying", "namespace", mt.Namespace)
			return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
		}
	}

	controllerutil.RemoveFinalizer(mt, FinalizerName)
	return ctrl.Result{}, r.Update(ctx, mt)
}

func (r *MetricsTenantReconciler) canForceUnlockTerminatingNS(ctx context.Context, nsName string) bool {
	ns := &corev1.Namespace{}
	if err := r.Get(ctx, types.NamespacedName{Name: nsName}, ns); err != nil {
		return apierrors.IsNotFound(err)
	}
	if ns.DeletionTimestamp.IsZero() {
		return false
	}
	return r.now().Sub(ns.DeletionTimestamp.Time) > terminatingForceUnlock
}

func (r *MetricsTenantReconciler) ensureUserCredentialsSecret(
	ctx context.Context, mt *obs.MetricsTenant, metricsURL string,
) (string, bool, bool, error) {
	sec := &corev1.Secret{}
	key := types.NamespacedName{Namespace: mt.Namespace, Name: CredentialsSecretName}
	err := r.Get(ctx, key, sec)
	if err != nil && !apierrors.IsNotFound(err) {
		return "", false, false, err
	}

	exists := err == nil
	secretRotateID, hasRotateAnn := sec.Annotations[annotationSecretRotateID]
	rotateRequested := mt.Spec.RotateID != mt.Status.ActiveRotateID && (!exists || !hasRotateAnn || secretRotateID != mt.Spec.RotateID)
	var token string
	if exists && !rotateRequested {
		existingTok := string(sec.Data["token"])
		if strings.HasPrefix(existingTok, gateway.UserTokenPrefix) && len(existingTok) >= len(gateway.UserTokenPrefix)+32 {
			token = existingTok
		}
	}
	rotated := false
	if token == "" {
		raw, randErr := randomHex(24)
		if randErr != nil {
			return "", false, exists, randErr
		}
		token = gateway.UserTokenPrefix + raw
		rotated = exists && rotateRequested
	}

	desired := map[string][]byte{
		corev1.BasicAuthUsernameKey: []byte(mt.Namespace),
		corev1.BasicAuthPasswordKey: []byte(token),
		"token":                     []byte(token),
		"metricsURL":                []byte(metricsURL),
	}
	annotations := map[string]string{annotationSecretRotateID: mt.Spec.RotateID}
	return token, rotated, exists, r.reconcileOwnedSecret(ctx, mt, CredentialsSecretName, corev1.SecretTypeBasicAuth, sec, exists, desired, annotations)
}

func (r *MetricsTenantReconciler) reconcileOwnedSecret(
	ctx context.Context,
	mt *obs.MetricsTenant,
	name string,
	secretType corev1.SecretType,
	existing *corev1.Secret,
	exists bool,
	desired map[string][]byte,
	annotations map[string]string,
) error {
	if !exists {
		sec := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:   mt.Namespace,
				Name:        name,
				Annotations: annotations,
				Labels: map[string]string{
					labelManagedBy: managedByValue,
				},
			},
			Type: secretType,
			Data: desired,
		}
		if err := controllerutil.SetControllerReference(mt, sec, r.Scheme); err != nil {
			return err
		}
		return r.Create(ctx, sec)
	}

	if secretDataContains(existing.Data, desired) &&
		existing.Labels[labelManagedBy] == managedByValue &&
		annotationsMatch(existing.Annotations, annotations) {
		return nil
	}

	orig := existing.DeepCopy()
	if existing.Labels == nil {
		existing.Labels = map[string]string{}
	}
	existing.Labels[labelManagedBy] = managedByValue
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
	return r.Patch(ctx, existing, client.MergeFrom(orig))
}

func annotationsMatch(have, want map[string]string) bool {
	for k, wv := range want {
		if hv, ok := have[k]; !ok || hv != wv {
			return false
		}
	}
	return true
}

func secretDataContains(have, want map[string][]byte) bool {
	for k, wv := range want {
		if hv, ok := have[k]; !ok || !bytes.Equal(hv, wv) {
			return false
		}
	}
	return true
}

func computeUserHashes(
	prev []obs.CredentialHashEntry, primaryHash string, rotated bool, now time.Time, grace time.Duration,
) ([]obs.CredentialHashEntry, time.Time) {
	out := []obs.CredentialHashEntry{{Hash: primaryHash}}
	var earliestExpiry time.Time

	for _, entry := range prev {
		if entry.Hash == "" || entry.Hash == primaryHash {
			continue
		}
		if entry.ExpiresAt == nil {
			if !rotated || grace <= 0 {
				continue
			}
			exp := metav1.NewTime(now.Add(grace))
			out = append(out, obs.CredentialHashEntry{Hash: entry.Hash, ExpiresAt: &exp})
			earliestExpiry = exp.Time
			break
		}
		if now.Before(entry.ExpiresAt.Time) {
			out = append(out, entry)
			if earliestExpiry.IsZero() || entry.ExpiresAt.Time.Before(earliestExpiry) {
				earliestExpiry = entry.ExpiresAt.Time
			}
			break
		}
	}
	return out, earliestExpiry
}

func (r *MetricsTenantReconciler) reconcileGrafana(
	ctx context.Context, mt *obs.MetricsTenant, ns *corev1.Namespace, cfg *config.Config,
) (string, *obs.MetricsTenantGrafanaStatus, error) {
	enabled := cfg.Grafana.Enabled
	if mt.Spec.Grafana.Enabled != nil {
		enabled = *mt.Spec.Grafana.Enabled
	}
	if !enabled || !cfg.Grafana.Enabled {
		meta.SetStatusCondition(&mt.Status.Conditions, metav1.Condition{
			Type:               condGrafanaReady,
			Status:             metav1.ConditionFalse,
			Reason:             obs.PhaseDisabled,
			Message:            "managed Grafana provisioning is disabled",
			ObservedGeneration: mt.Generation,
		})
		return "", &obs.MetricsTenantGrafanaStatus{Phase: obs.PhaseDisabled}, nil
	}

	derivedTok, err := r.deriveGrafanaToken(ctx, ns.Name, string(ns.UID))
	if err != nil {
		return "", r.failGrafanaStatus(mt, "MasterKeyError", err), err
	}
	grafHash := gateway.HashToken(derivedTok)

	cl, err := r.buildGrafanaClient(ctx, cfg)
	if err != nil {
		return grafHash, r.failGrafanaStatus(mt, "ClientInitError", err), err
	}

	orgName := cfg.Grafana.OrgPrefix + mt.Namespace
	allowAdopt := mt.Annotations[AnnotationAdoptRetainedOrg] == valueTrue
	orgID, err := cl.EnsureOrg(ctx, orgName, string(ns.UID), allowAdopt)
	if err != nil {
		reason := "OrgSyncFailed"
		if _, isConflict := errors.AsType[*grafana.OrgUIDConflictError](err); isConflict {
			reason = "GrafanaOrgUIDConflict"
		}
		return grafHash, r.failGrafanaStatus(mt, reason, err), err
	}

	gwBase := cfg.Gateway.InternalURL
	if gwBase == "" {
		gwBase = cfg.Gateway.ExternalURL
	}
	internalMetricsURL := buildMetricsURL(gwBase, mt.Namespace)
	if err := cl.EnsurePrometheusDataSource(ctx, orgID, internalMetricsURL, derivedTok); err != nil {
		return grafHash, r.failGrafanaStatus(mt, "DataSourceSyncFailed", err), err
	}

	if cfg.Grafana.Dashboards.Builtin {
		dashboards, dashErr := r.loadBuiltinDashboards(ctx)
		if dashErr != nil {
			return grafHash, r.failGrafanaStatus(mt, "DashboardLoadFailed", dashErr), dashErr
		}
		if err := cl.EnsureDashboards(ctx, orgID, dashboards); err != nil {
			return grafHash, r.failGrafanaStatus(mt, "DashboardSyncFailed", err), err
		}
	}

	grafExtURL := buildGrafanaOrgURL(cfg.Grafana.ExternalURL, orgID)
	loginSecret, err := r.reconcileGrafanaLocalUser(ctx, cl, mt, cfg, orgID, grafExtURL)
	if err != nil {
		return grafHash, r.failGrafanaStatus(mt, "LocalUserSyncFailed", err), err
	}

	meta.SetStatusCondition(&mt.Status.Conditions, metav1.Condition{
		Type:               condGrafanaReady,
		Status:             metav1.ConditionTrue,
		Reason:             obs.PhaseReady,
		Message:            fmt.Sprintf("Grafana organization %s (id=%d) ready", orgName, orgID),
		ObservedGeneration: mt.Generation,
	})
	return grafHash, &obs.MetricsTenantGrafanaStatus{
		Phase:         obs.PhaseReady,
		URL:           grafExtURL,
		OrgID:         orgID,
		DatasourceUID: grafana.DatasourceUID,
		LoginSecret:   loginSecret,
	}, nil
}

func (r *MetricsTenantReconciler) reconcileGrafanaLocalUser(
	ctx context.Context, cl *grafana.Client, mt *obs.MetricsTenant, cfg *config.Config, orgID int64, grafURL string,
) (string, error) {
	localEnabled := cfg.Grafana.LocalUser.Enabled
	if mt.Spec.Grafana.LocalUser != nil {
		localEnabled = *mt.Spec.Grafana.LocalUser
	}
	login := "ns-" + mt.Namespace
	secKey := types.NamespacedName{Namespace: mt.Namespace, Name: GrafanaLoginSecretName}

	if !localEnabled {
		existing := &corev1.Secret{}
		if err := r.Get(ctx, secKey, existing); err == nil {
			_ = r.Delete(ctx, existing)
		}
		return "", cl.DeleteLocalUser(ctx, login)
	}

	role := string(mt.Spec.Grafana.DefaultRole)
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
	return GrafanaLoginSecretName, r.reconcileOwnedSecret(ctx, mt, GrafanaLoginSecretName, corev1.SecretTypeOpaque, sec, exists, desired, nil)
}

func (r *MetricsTenantReconciler) deriveGrafanaToken(ctx context.Context, namespace, nsUID string) (string, error) {
	sec := &corev1.Secret{}
	key := types.NamespacedName{Namespace: r.ConfigNamespace, Name: MasterHMACSecretName}
	err := r.Get(ctx, key, sec)
	if apierrors.IsNotFound(err) {
		rawKey := make([]byte, 32)
		if _, randErr := rand.Read(rawKey); randErr != nil {
			return "", randErr
		}
		sec = &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: r.ConfigNamespace,
				Name:      MasterHMACSecretName,
				Labels:    map[string]string{labelManagedBy: managedByValue},
			},
			Type: corev1.SecretTypeOpaque,
			Data: map[string][]byte{"hmac-key": rawKey},
		}
		if createErr := r.Create(ctx, sec); createErr != nil && !apierrors.IsAlreadyExists(createErr) {
			return "", createErr
		}
		if err := r.apiReader().Get(ctx, key, sec); err != nil {
			return "", err
		}
	} else if err != nil {
		return "", err
	}

	master := sec.Data["hmac-key"]
	if len(master) < 16 {
		return "", fmt.Errorf("secret %s/%s has invalid hmac-key length", r.ConfigNamespace, MasterHMACSecretName)
	}
	mac := hmac.New(sha256.New, master)
	_, _ = mac.Write([]byte("grafana-ds:" + namespace + ":" + nsUID))
	sum := mac.Sum(nil)
	return gateway.GrafanaTokenPrefix + hex.EncodeToString(sum[:24]), nil
}

func (r *MetricsTenantReconciler) buildGrafanaClient(ctx context.Context, cfg *config.Config) (*grafana.Client, error) {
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

func (r *MetricsTenantReconciler) loadBuiltinDashboards(ctx context.Context) ([]grafana.DashboardSpec, error) {
	list := &corev1.ConfigMapList{}
	if err := r.List(ctx, list, client.InNamespace(r.ConfigNamespace), client.MatchingLabels{
		LabelDashboardConfigMap: valueTrue,
	}); err != nil {
		return nil, err
	}
	var out []grafana.DashboardSpec
	for i := range list.Items {
		cm := &list.Items[i]
		keys := make([]string, 0, len(cm.Data))
		for k := range cm.Data {
			if strings.HasSuffix(k, ".json") {
				keys = append(keys, k)
			}
		}
		slices.SortFunc(keys, cmp.Compare[string])
		for _, k := range keys {
			uid := strings.TrimSuffix(k, ".json")
			out = append(out, grafana.DashboardSpec{
				UID:     uid,
				RawJSON: []byte(cm.Data[k]),
			})
		}
	}
	return out, nil
}

func (r *MetricsTenantReconciler) failGrafanaStatus(mt *obs.MetricsTenant, reason string, err error) *obs.MetricsTenantGrafanaStatus {
	safeMsg := sanitizeErrorMessage(err)
	meta.SetStatusCondition(&mt.Status.Conditions, metav1.Condition{
		Type:               condGrafanaReady,
		Status:             metav1.ConditionFalse,
		Reason:             reason,
		Message:            safeMsg,
		ObservedGeneration: mt.Generation,
	})
	st := &obs.MetricsTenantGrafanaStatus{
		Phase:   obs.PhaseFailed,
		Message: safeMsg,
	}
	if mt.Status.Grafana != nil {
		st.OrgID = mt.Status.Grafana.OrgID
		st.URL = mt.Status.Grafana.URL
	}
	return st
}

func (r *MetricsTenantReconciler) failTenant(ctx context.Context, mt *obs.MetricsTenant, reason string, err error) (ctrl.Result, error) {
	orig := mt.DeepCopy()
	mt.Status.ObservedGeneration = mt.Generation
	mt.Status.Phase = obs.PhaseFailed
	meta.SetStatusCondition(&mt.Status.Conditions, metav1.Condition{
		Type:               condReady,
		Status:             metav1.ConditionFalse,
		Reason:             reason,
		Message:            sanitizeErrorMessage(err),
		ObservedGeneration: mt.Generation,
	})
	if !equality.Semantic.DeepEqual(orig.Status, mt.Status) {
		_ = r.Status().Patch(ctx, mt, client.MergeFrom(orig))
	}
	return ctrl.Result{}, err
}

func (r *MetricsTenantReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if err := SetupFieldIndexers(context.Background(), mgr.GetFieldIndexer()); err != nil {
		return err
	}

	enqueueAll := handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, _ client.Object) []reconcile.Request {
		list := &obs.MetricsTenantList{}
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

	isSysConfigMap := func(o client.Object) bool {
		if o.GetNamespace() != r.ConfigNamespace {
			return false
		}
		return o.GetName() == r.ConfigName || o.GetLabels()[LabelDashboardConfigMap] == valueTrue
	}

	sysWatchPred := predicate.Funcs{
		CreateFunc:  func(e event.CreateEvent) bool { return isSysConfigMap(e.Object) },
		DeleteFunc:  func(e event.DeleteEvent) bool { return isSysConfigMap(e.Object) },
		GenericFunc: func(e event.GenericEvent) bool { return isSysConfigMap(e.Object) },
		UpdateFunc: func(e event.UpdateEvent) bool {
			if !isSysConfigMap(e.ObjectNew) {
				return false
			}
			oldCM, ok1 := e.ObjectOld.(*corev1.ConfigMap)
			newCM, ok2 := e.ObjectNew.(*corev1.ConfigMap)
			if !ok1 || !ok2 {
				return true
			}
			return !maps.Equal(oldCM.Data, newCM.Data)
		},
	}

	return ctrl.NewControllerManagedBy(mgr).
		For(&obs.MetricsTenant{}, builder.WithPredicates(metricsTenantPredicate())).
		Owns(&corev1.Secret{}, builder.WithPredicates(managedSecretPredicate())).
		Watches(&corev1.ConfigMap{}, enqueueAll, builder.WithPredicates(sysWatchPred)).
		WithOptions(ctrlcontroller.Options{MaxConcurrentReconciles: defaultMaxConcurrentRec}).
		Named("metricstenant").
		Complete(r)
}

func metricsTenantPredicate() predicate.Predicate {
	return predicate.Funcs{
		CreateFunc:  func(_ event.CreateEvent) bool { return true },
		DeleteFunc:  func(_ event.DeleteEvent) bool { return true },
		GenericFunc: func(_ event.GenericEvent) bool { return true },
		UpdateFunc: func(e event.UpdateEvent) bool {
			if e.ObjectOld == nil || e.ObjectNew == nil {
				return true
			}
			if e.ObjectOld.GetGeneration() != e.ObjectNew.GetGeneration() {
				return true
			}
			if !e.ObjectOld.GetDeletionTimestamp().Equal(e.ObjectNew.GetDeletionTimestamp()) {
				return true
			}
			if e.ObjectOld.GetAnnotations()[AnnotationAdoptRetainedOrg] != e.ObjectNew.GetAnnotations()[AnnotationAdoptRetainedOrg] {
				return true
			}
			return !slices.Equal(e.ObjectOld.GetFinalizers(), e.ObjectNew.GetFinalizers())
		},
	}
}

func managedSecretPredicate() predicate.Predicate {
	return predicate.Funcs{
		CreateFunc:  func(_ event.CreateEvent) bool { return false },
		DeleteFunc:  func(_ event.DeleteEvent) bool { return true },
		GenericFunc: func(_ event.GenericEvent) bool { return false },
		UpdateFunc: func(e event.UpdateEvent) bool {
			oldSec, ok1 := e.ObjectOld.(*corev1.Secret)
			newSec, ok2 := e.ObjectNew.(*corev1.Secret)
			if !ok1 || !ok2 {
				return true
			}
			if !oldSec.DeletionTimestamp.Equal(newSec.DeletionTimestamp) {
				return true
			}
			return !mapsEqualBytes(oldSec.Data, newSec.Data)
		},
	}
}

func mapsEqualBytes(a, b map[string][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		vb, ok := b[k]
		if !ok || !bytes.Equal(va, vb) {
			return false
		}
	}
	return true
}

func buildMetricsURL(baseURL, namespace string) string {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		return ""
	}
	return base + "/ns/" + url.PathEscape(namespace) + "/prometheus"
}

func buildGrafanaOrgURL(externalURL string, orgID int64) string {
	base := strings.TrimRight(strings.TrimSpace(externalURL), "/")
	if base == "" {
		return ""
	}
	if orgID <= 1 {
		return base
	}
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	return base + sep + "orgId=" + strconv.FormatInt(orgID, 10)
}

func randomHex(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
