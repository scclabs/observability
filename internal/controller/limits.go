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
	"fmt"
	"time"

	obs "github.com/scclabs/observability/api/v1alpha1"
)

// computeEffectiveLimits validates and clamps requested tenant/view limits against
// platform maxAllowedLimits. Returns nil when no per-tenant overrides are requested.
func computeEffectiveLimits(requested, maxAllowed *obs.MetricsTenantLimitsSpec) (*obs.MetricsTenantLimitsSpec, error) {
	if requested == nil {
		return nil, nil
	}
	out := &obs.MetricsTenantLimitsSpec{
		QPS:             requested.QPS,
		Burst:           requested.Burst,
		MaxConcurrent:   requested.MaxConcurrent,
		MaxRange:        requested.MaxRange,
		MaxPoints:       requested.MaxPoints,
		MaxActiveSeries: requested.MaxActiveSeries,
	}

	var reqRange time.Duration
	if out.MaxRange != "" {
		d, err := time.ParseDuration(out.MaxRange)
		if err != nil || d <= 0 {
			return nil, fmt.Errorf("invalid spec.limits.maxRange %q", out.MaxRange)
		}
		reqRange = d
	}

	if maxAllowed != nil {
		if maxAllowed.QPS > 0 && out.QPS > maxAllowed.QPS {
			out.QPS = maxAllowed.QPS
		}
		if maxAllowed.Burst > 0 && out.Burst > maxAllowed.Burst {
			out.Burst = maxAllowed.Burst
		}
		if maxAllowed.MaxConcurrent > 0 && out.MaxConcurrent > maxAllowed.MaxConcurrent {
			out.MaxConcurrent = maxAllowed.MaxConcurrent
		}
		if maxAllowed.MaxPoints > 0 && out.MaxPoints > maxAllowed.MaxPoints {
			out.MaxPoints = maxAllowed.MaxPoints
		}
		if maxAllowed.MaxActiveSeries > 0 && out.MaxActiveSeries > maxAllowed.MaxActiveSeries {
			out.MaxActiveSeries = maxAllowed.MaxActiveSeries
		}
		if maxAllowed.MaxRange != "" && reqRange > 0 {
			if maxD, err := time.ParseDuration(maxAllowed.MaxRange); err == nil && maxD > 0 && reqRange > maxD {
				out.MaxRange = maxAllowed.MaxRange
			}
		}
	}

	if out.QPS == 0 && out.Burst == 0 && out.MaxConcurrent == 0 && out.MaxRange == "" && out.MaxPoints == 0 && out.MaxActiveSeries == 0 {
		return nil, nil
	}
	return out, nil
}
