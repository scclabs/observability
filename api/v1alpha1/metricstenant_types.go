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
	// grafana configures managed Grafana Organization provisioning for this namespace.
	// +optional
	Grafana MetricsTenantGrafanaSpec `json:"grafana,omitzero"`
}

// CredentialHashEntry stores a single SHA-256 credential digest verified by observability-gateway.
type CredentialHashEntry struct {
	// hash is the hex-encoded SHA-256 digest prefixed with "sha256:".
	Hash string `json:"hash"`
	// expiresAt bounds grace-period validity for rotated-out keys; nil means the active primary key.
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
	// credentialsSecret is the Secret name in this namespace holding Basic/Bearer credentials.
	// +optional
	CredentialsSecret string `json:"credentialsSecret,omitempty"`
	// activeRotateID records the last processed spec.rotateID.
	// +optional
	ActiveRotateID string `json:"activeRotateID,omitempty"`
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
