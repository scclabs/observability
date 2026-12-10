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

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// GrafanaRole restricts tenant privileges inside a managed Grafana Organization.
// Admin is intentionally excluded to prevent datasource tampering and SSRF.
// +kubebuilder:validation:Enum=Viewer;Editor
type GrafanaRole string

const (
	GrafanaRoleViewer GrafanaRole = "Viewer"
	GrafanaRoleEditor GrafanaRole = "Editor"
)

// DeletionPolicy controls whether managed Grafana Organization resources are
// retained (with datasource access revoked) or deleted when MetricsTenant is deleted.
// +kubebuilder:validation:Enum=Retain;Delete
type DeletionPolicy string

const (
	DeletionPolicyRetain DeletionPolicy = "Retain"
	DeletionPolicyDelete DeletionPolicy = "Delete"
)

const (
	PhaseProvisioning = "Provisioning"
	PhaseReady        = "Ready"
	PhaseSuspended    = "Suspended"
	PhaseDisabled     = "Disabled"
	PhaseFailed       = "Failed"
)

// MetricsTenantLimitsSpec configures per-tenant or per-view gateway and cardinality quotas.
type MetricsTenantLimitsSpec struct {
	// qps caps sustained queries per second per tenant (0 inherits gateway default).
	// +kubebuilder:validation:Minimum=0
	// +optional
	QPS int32 `json:"qps,omitempty"`
	// burst sets the token bucket burst capacity (0 inherits gateway default).
	// +kubebuilder:validation:Minimum=0
	// +optional
	Burst int32 `json:"burst,omitempty"`
	// maxConcurrent caps concurrent in-flight queries (0 inherits gateway default).
	// +kubebuilder:validation:Minimum=0
	// +optional
	MaxConcurrent int32 `json:"maxConcurrent,omitempty"`
	// maxRange bounds (end - start) query span (e.g. "336h"; empty inherits gateway default).
	// +optional
	MaxRange string `json:"maxRange,omitempty"`
	// maxPoints bounds (end - start)/step points on query_range (0 inherits gateway default).
	// +kubebuilder:validation:Minimum=0
	// +optional
	MaxPoints int32 `json:"maxPoints,omitempty"`
	// maxActiveSeries sets the cardinality warning threshold for this tenant (0 inherits platform default).
	// +kubebuilder:validation:Minimum=0
	// +optional
	MaxActiveSeries int64 `json:"maxActiveSeries,omitempty"`
}

// CredentialRotationSpec configures automatic periodic rotation of observability-credentials.
type CredentialRotationSpec struct {
	// autoRotateInterval triggers automatic rotation after this duration (e.g. "2160h" for 90 days).
	// Empty disables automatic rotation.
	// +optional
	AutoRotateInterval string `json:"autoRotateInterval,omitempty"`
}

// ExtraCredentialSpec defines an additional independently revocable read-only credential Secret.
type ExtraCredentialSpec struct {
	// name uniquely identifies this extra credential (generates Secret observability-credentials-<name>).
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=32
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Name string `json:"name"`
	// rotateID triggers rotation of this specific extra credential when changed.
	// +kubebuilder:validation:MaxLength=128
	// +optional
	RotateID string `json:"rotateID,omitempty"`
	// expiresAt optionally sets an expiration time after which this credential is rejected.
	// +optional
	ExpiresAt *metav1.Time `json:"expiresAt,omitempty"`
}

// ExtraCredentialStatus reports the provisioned state of an extra credential.
type ExtraCredentialStatus struct {
	Name           string       `json:"name"`
	SecretName     string       `json:"secretName"`
	ActiveRotateID string       `json:"activeRotateID,omitempty"`
	LastRotatedAt  *metav1.Time `json:"lastRotatedAt,omitempty"`
	ExpiresAt      *metav1.Time `json:"expiresAt,omitempty"`
}

// MetricsTenantGrafanaSpec configures managed Grafana Organization provisioning
// for the Namespace containing this singleton resource.
type MetricsTenantGrafanaSpec struct {
	// enabled overrides the platform default for provisioning a managed Grafana Org.
	// +optional
	Enabled *bool `json:"enabled,omitempty"`
	// defaultRole sets the role granted to provisioned local users and OIDC hints.
	// Never allows Admin. Defaults to Viewer.
	// +kubebuilder:default=Viewer
	// +optional
	DefaultRole GrafanaRole `json:"defaultRole,omitempty"`
	// localUser controls whether a per-namespace local Grafana account Secret is created.
	// Defaults to platform config grafana.localUser.enabled.
	// +optional
	LocalUser *bool `json:"localUser,omitempty"`
	// deletionPolicy controls whether deleting MetricsTenant retains custom dashboards
	// while revoking its datasource (Retain, default) or deletes the Grafana Org (Delete).
	// +kubebuilder:default=Retain
	// +optional
	DeletionPolicy DeletionPolicy `json:"deletionPolicy,omitempty"`
	// homeDashboardUID optionally sets the default home dashboard UID for this Org.
	// +kubebuilder:validation:MaxLength=64
	// +optional
	HomeDashboardUID string `json:"homeDashboardUID,omitempty"`
	// timezone optionally sets the default timezone for this Org (e.g. "utc", "browser", "Asia/Shanghai").
	// +kubebuilder:validation:MaxLength=64
	// +optional
	Timezone string `json:"timezone,omitempty"`
}

// MetricsTenantSpec defines the desired state of MetricsTenant.
type MetricsTenantSpec struct {
	// suspend temporarily disables metric queries for this namespace at the gateway
	// without deleting Secrets or Grafana dashboards.
	// +optional
	Suspend bool `json:"suspend,omitempty"`
	// rotateID triggers an immediate rotation of observability-credentials when changed.
	// During rotation, the previous token hash remains valid for rotationGracePeriod (default 5m).
	// +kubebuilder:validation:MaxLength=128
	// +optional
	RotateID string `json:"rotateID,omitempty"`
	// credentialRotation configures automatic periodic rotation of observability-credentials.
	// +optional
	CredentialRotation *CredentialRotationSpec `json:"credentialRotation,omitempty"`
	// extraCredentials provisions up to 5 additional independently revocable read-only Secrets.
	// +kubebuilder:validation:MaxItems=5
	// +listType=map
	// +listMapKey=name
	// +optional
	ExtraCredentials []ExtraCredentialSpec `json:"extraCredentials,omitempty"`
	// limits optionally overrides per-tenant gateway query and cardinality quotas (clamped by platform maxAllowedLimits).
	// +optional
	Limits *MetricsTenantLimitsSpec `json:"limits,omitempty"`
	// grafana configures managed Grafana Organization provisioning for this namespace.
	// +optional
	Grafana MetricsTenantGrafanaSpec `json:"grafana,omitzero"`
}

// CredentialHashEntry stores a single SHA-256 credential digest verified by observability-gateway.
type CredentialHashEntry struct {
	// keyID identifies the logical credential slot ("primary" or "extra:<name>") so each
	// credential maintains its own independent rotation grace period.
	// +optional
	KeyID string `json:"keyID,omitempty"`
	// hash is the hex-encoded SHA-256 digest prefixed with "sha256:".
	Hash string `json:"hash"`
	// expiresAt bounds grace-period validity for rotated-out keys; nil means the active key.
	// +optional
	ExpiresAt *metav1.Time `json:"expiresAt,omitempty"`
}

// MetricsTenantGrafanaStatus reports managed Grafana Organization state.
type MetricsTenantGrafanaStatus struct {
	// phase is Disabled, Provisioning, Ready, or Failed.
	// +optional
	Phase string `json:"phase,omitempty"`
	// url is the direct URL to this namespace's Grafana Organization (with ?orgId=).
	// +optional
	URL string `json:"url,omitempty"`
	// orgID is the numeric Grafana Organization ID dedicated to this namespace.
	// +optional
	OrgID int64 `json:"orgID,omitempty"`
	// datasourceUID is fixed to "prometheus" within the dedicated Org.
	// +optional
	DatasourceUID string `json:"datasourceUID,omitempty"`
	// loginSecret is the Secret name holding local Grafana login credentials when localUser is enabled.
	// +optional
	LoginSecret string `json:"loginSecret,omitempty"`
	// message carries diagnostic details when phase is Failed.
	// +optional
	Message string `json:"message,omitempty"`
}

// MetricsTenantStatus defines the observed state of MetricsTenant.
type MetricsTenantStatus struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// phase is Provisioning, Ready, Suspended, or Failed.
	// +optional
	Phase string `json:"phase,omitempty"`
	// metricsURL is the namespace-scoped Prometheus-compatible query endpoint.
	// +optional
	MetricsURL string `json:"metricsURL,omitempty"`
	// logsURL is the optional namespace-scoped VictoriaLogs query endpoint when multi-signal logs are enabled.
	// +optional
	LogsURL string `json:"logsURL,omitempty"`
	// tracesURL is the optional namespace-scoped traces query endpoint when multi-signal traces are enabled.
	// +optional
	TracesURL string `json:"tracesURL,omitempty"`
	// credentialsSecret is the Secret name in this namespace holding Basic/Bearer credentials.
	// +optional
	CredentialsSecret string `json:"credentialsSecret,omitempty"`
	// activeRotateID records the last processed spec.rotateID.
	// +optional
	ActiveRotateID string `json:"activeRotateID,omitempty"`
	// lastRotatedAt records when the primary credential was last created or rotated.
	// +optional
	LastRotatedAt *metav1.Time `json:"lastRotatedAt,omitempty"`
	// nextRotationAt records when the next automatic rotation is scheduled (when autoRotateInterval is set).
	// +optional
	NextRotationAt *metav1.Time `json:"nextRotationAt,omitempty"`
	// extraCredentials reports the status of provisioned extra read-only credentials.
	// +optional
	ExtraCredentials []ExtraCredentialStatus `json:"extraCredentials,omitempty"`
	// effectiveLimits reports the platform-clamped limits enforced by observability-gateway.
	// +optional
	EffectiveLimits *MetricsTenantLimitsSpec `json:"effectiveLimits,omitempty"`
	// activeSeries reports the latest observed active time series count for this namespace.
	// +optional
	ActiveSeries int64 `json:"activeSeries,omitempty"`
	// userCredentialHashes holds active and grace-period SHA-256 digests verified by observability-gateway.
	// +optional
	UserCredentialHashes []CredentialHashEntry `json:"userCredentialHashes,omitempty"`
	// grafanaCredentialHash holds the SHA-256 digest of the internal Managed Grafana datasource token.
	// +optional
	GrafanaCredentialHash string `json:"grafanaCredentialHash,omitempty"`
	// grafana reports managed Grafana Organization state.
	// +optional
	Grafana *MetricsTenantGrafanaStatus `json:"grafana,omitempty"`
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,shortName=mt,categories=observability
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="MetricsURL",type=string,JSONPath=`.status.metricsURL`
// +kubebuilder:printcolumn:name="Secret",type=string,JSONPath=`.status.credentialsSecret`
// +kubebuilder:printcolumn:name="GrafanaOrg",type=integer,JSONPath=`.status.grafana.orgID`
// +kubebuilder:printcolumn:name="GrafanaPhase",type=string,JSONPath=`.status.grafana.phase`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
// +kubebuilder:validation:XValidation:rule="self.metadata.name == 'default'",message="MetricsTenant is a per-namespace singleton whose metadata.name must be 'default'"

// MetricsTenant provisions namespace-scoped VictoriaMetrics credentials and
// optional isolated Managed Grafana Organization resources for a tenant Namespace.
type MetricsTenant struct {
	metav1.TypeMeta `json:",inline"`

	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// +optional
	Spec MetricsTenantSpec `json:"spec"`

	// +optional
	Status MetricsTenantStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// MetricsTenantList contains a list of MetricsTenant.
type MetricsTenantList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []MetricsTenant `json:"items"`
}
