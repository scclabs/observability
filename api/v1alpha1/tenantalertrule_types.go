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

// AlertRuleSpec defines a single Prometheus/VictoriaMetrics alerting rule inside a tenant group.
type AlertRuleSpec struct {
	// alert is the alert name.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	Alert string `json:"alert"`
	// expr is the PromQL/MetricsQL alerting expression. The controller enforces tenant namespace isolation on it.
	// +kubebuilder:validation:MinLength=1
	Expr string `json:"expr"`
	// for is the duration the condition must hold before firing (e.g. "5m").
	// +optional
	For string `json:"for,omitempty"`
	// keepFiringFor keeps an alert firing for this duration after the condition clears.
	// +optional
	KeepFiringFor string `json:"keepFiringFor,omitempty"`
	// labels are extra labels attached to the alert. The controller always overwrites namespace and obs_tenant.
	// +optional
	Labels map[string]string `json:"labels,omitempty"`
	// annotations are informational annotations attached to the alert.
	// +optional
	Annotations map[string]string `json:"annotations,omitempty"`
}

// AlertRuleGroup defines a named group of alerting rules.
type AlertRuleGroup struct {
	// name is the group name (prefixed with tenant namespace when compiled).
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	Name string `json:"name"`
	// interval optionally overrides the evaluation interval for this group.
	// +optional
	Interval string `json:"interval,omitempty"`
	// rules are the alerting rules in this group.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=50
	Rules []AlertRuleSpec `json:"rules"`
}

// AlertNotificationSpec optionally binds a receiver reference label for Alertmanager routing.
type AlertNotificationSpec struct {
	// receiverRef attaches an obs_receiver label used by platform AlertmanagerConfig routing.
	// +kubebuilder:validation:MaxLength=64
	// +optional
	ReceiverRef string `json:"receiverRef,omitempty"`
}

// TenantAlertRuleSpec defines tenant-scoped alerting rules validated and compiled by observability-manager.
type TenantAlertRuleSpec struct {
	// interval sets the default evaluation interval for groups in this resource (e.g. "30s").
	// +optional
	Interval string `json:"interval,omitempty"`
	// groups defines alerting rule groups for this namespace.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=20
	Groups []AlertRuleGroup `json:"groups"`
	// notification optionally configures alert routing metadata.
	// +optional
	Notification *AlertNotificationSpec `json:"notification,omitempty"`
}

// TenantAlertRuleStatus reports validation and compilation state of a TenantAlertRule.
type TenantAlertRuleStatus struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// phase is Ready, Suspended, Disabled, or Failed.
	// +optional
	Phase string `json:"phase,omitempty"`
	// ruleCount is the total number of compiled alerting rules.
	// +optional
	RuleCount int32 `json:"ruleCount,omitempty"`
	// compiledResource identifies the generated VMRule or PrometheusRule (e.g. "VMRule/team-a/obs-tar-app").
	// +optional
	CompiledResource string `json:"compiledResource,omitempty"`
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,shortName=tar,categories=observability
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Rules",type=integer,JSONPath=`.status.ruleCount`
// +kubebuilder:printcolumn:name="Compiled",type=string,JSONPath=`.status.compiledResource`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// TenantAlertRule declares namespace-isolated Prometheus/VictoriaMetrics alerting rules.
// Every expression is AST-rewritten to enforce namespace="<metadata.namespace>" before compilation.
type TenantAlertRule struct {
	metav1.TypeMeta `json:",inline"`

	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// +optional
	Spec TenantAlertRuleSpec `json:"spec"`

	// +optional
	Status TenantAlertRuleStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// TenantAlertRuleList contains a list of TenantAlertRule.
type TenantAlertRuleList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []TenantAlertRule `json:"items"`
}
