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

package gateway

import "github.com/scclabs/observability/internal/promqlguard"

// QueryError represents a client-facing validation or isolation error (400 or 403).
type QueryError = promqlguard.QueryError

// EnforcePromQLTenant validates a PromQL/MetricsQL query or match[] selector and
// unconditionally injects namespace="<ns>" into every series selector. Any explicit
// negative, wildcard, or cross-namespace matcher is rejected with 403 Forbidden.
func EnforcePromQLTenant(expr, ns string) (string, error) {
	return promqlguard.EnforceTenant(expr, ns)
}

// EnforcePromQLNamespaces validates a PromQL/MetricsQL query or match[] selector
// for a multi-namespace view.
func EnforcePromQLNamespaces(expr string, namespaces []string) (string, error) {
	return promqlguard.EnforceNamespaces(expr, namespaces)
}
