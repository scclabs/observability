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

// MetricsViewSpec defines a platform-managed read-only aggregated metrics view across
// an explicit allowlist and/or label-selected set of Namespaces.
// MetricsView objects are only reconciled in the platform config namespace (e.g. observability-system).
type MetricsViewSpec struct {
	// namespaces lists explicit Namespace names included in this view.
	// +kubebuilder:validation:MaxItems=128
	// +optional
	Namespaces []string `json:"namespaces,omitempty"`
	// namespaceSelector selects additional Namespaces by label (excluding system namespaces unless explicitly listed).
	// +optional
	NamespaceSelector *metav1.LabelSelector `json:"namespaceSelector,omitempty"`
	// excludeNamespaces removes specific Namespaces from the resolved set.
	// +kubebuilder:validation:MaxItems=128
	// +optional
	ExcludeNamespaces []string `json:"excludeNamespaces,omitempty"`
	// suspend temporarily disables queries for this view at observability-gateway (HTTP 403).
	// +optional
	Suspend bool `json:"suspend,omitempty"`
	// rotateID triggers an immediate rotation of this view's credential Secret when changed.
	// +kubebuilder:validation:MaxLength=128
	// +optional
	RotateID string `json:"rotateID,omitempty"`
	// limits optionally overrides gateway query quotas for this view (clamped by platform maxAllowedLimits).
	// +optional
	Limits *MetricsTenantLimitsSpec `json:"limits,omitempty"`
	// grafana configures optional Managed Grafana Organization provisioning for this view.
	// +optional
	Grafana MetricsTenantGrafanaSpec `json:"grafana,omitzero"`
}

// MetricsViewStatus reports the observed state of a MetricsView.
type MetricsViewStatus struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// phase is Provisioning, Ready, Suspended, or Failed.
	// +optional
	Phase string `json:"phase,omitempty"`
	// metricsURL is the view-scoped Prometheus-compatible query endpoint (/view/<name>/prometheus).
	// +optional
	MetricsURL string `json:"metricsURL,omitempty"`
	// resolvedNamespaces is the sorted allowlist of Namespace names enforced by observability-gateway.
	// +optional
	ResolvedNamespaces []string `json:"resolvedNamespaces,omitempty"`
	// credentialsSecret is the Secret name in the platform namespace holding obs_v_* credentials.
	// +optional
	CredentialsSecret string `json:"credentialsSecret,omitempty"`
	// activeRotateID records the last processed spec.rotateID.
	// +optional
	ActiveRotateID string `json:"activeRotateID,omitempty"`
	// effectiveLimits reports the platform-clamped limits enforced by observability-gateway.
	// +optional
	EffectiveLimits *MetricsTenantLimitsSpec `json:"effectiveLimits,omitempty"`
	// userCredentialHashes holds active and grace-period SHA-256 digests verified by observability-gateway.
	// +optional
	UserCredentialHashes []CredentialHashEntry `json:"userCredentialHashes,omitempty"`
	// grafanaCredentialHash holds the SHA-256 digest of the internal Managed Grafana datasource token.
	// +optional
	GrafanaCredentialHash string `json:"grafanaCredentialHash,omitempty"`
	// grafana reports managed Grafana Organization state for this view.
	// +optional
	Grafana *MetricsTenantGrafanaStatus `json:"grafana,omitempty"`
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,shortName=mv,categories=observability
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="MetricsURL",type=string,JSONPath=`.status.metricsURL`
// +kubebuilder:printcolumn:name="Secret",type=string,JSONPath=`.status.credentialsSecret`
// +kubebuilder:printcolumn:name="GrafanaOrg",type=integer,JSONPath=`.status.grafana.orgID`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// MetricsView provisions a platform-controlled multi-namespace read-only metrics endpoint
// and optional isolated Managed Grafana Organization.
type MetricsView struct {
	metav1.TypeMeta `json:",inline"`

	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// +optional
	Spec MetricsViewSpec `json:"spec"`

	// +optional
	Status MetricsViewStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// MetricsViewList contains a list of MetricsView.
type MetricsViewList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []MetricsView `json:"items"`
}
