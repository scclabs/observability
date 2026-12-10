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
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	obs "github.com/scclabs/observability/api/v1alpha1"
	"github.com/scclabs/observability/internal/config"
)

// CardinalityMonitor periodically queries VictoriaMetrics /api/v1/status/tsdb to
// track active time series per tenant namespace and warn on high cardinality.
type CardinalityMonitor struct {
	Client          client.Client
	Recorder        events.EventRecorder
	ConfigNamespace string
	ConfigName      string
	HTTPClient      *http.Client
}

// Start runs the periodic cardinality polling loop until ctx is cancelled.
func (m *CardinalityMonitor) Start(ctx context.Context) error {
	logger := log.FromContext(ctx).WithName("cardinality-monitor")
	for {
		interval := config.DefaultCardinalityInterval
		cfg, err := config.Load(ctx, m.Client, m.ConfigNamespace, m.ConfigName)
		if err == nil {
			interval = cfg.CardinalityInterval()
			if cfg.CardinalityMonitor.Enabled && cfg.CardinalityMonitor.UpstreamURL != "" {
				if runErr := m.PollOnce(ctx, cfg); runErr != nil {
					logger.Error(runErr, "cardinality monitor poll failed")
				}
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(interval):
		}
	}
}

// PollOnce queries VictoriaMetrics TSDB status and updates tenant activeSeries metrics/conditions.
func (m *CardinalityMonitor) PollOnce(ctx context.Context, cfg *config.Config) error {
	counts, err := m.fetchNamespaceSeriesCounts(ctx, cfg.CardinalityMonitor.UpstreamURL)
	if err != nil {
		return err
	}
	mtList := &obs.MetricsTenantList{}
	if err := m.Client.List(ctx, mtList); err != nil {
		return err
	}

	defaultMax := cfg.CardinalityMonitor.DefaultMaxActiveSeries
	for i := range mtList.Items {
		mt := &mtList.Items[i]
		series := counts[mt.Namespace]
		metricTenantActiveSeries.WithLabelValues(mt.Namespace).Set(float64(series))

		limit := defaultMax
		if mt.Status.EffectiveLimits != nil && mt.Status.EffectiveLimits.MaxActiveSeries > 0 {
			limit = mt.Status.EffectiveLimits.MaxActiveSeries
		}

		orig := mt.DeepCopy()
		mt.Status.ActiveSeries = series
		if limit > 0 && series > limit {
			msg := fmt.Sprintf("namespace %q active time series (%d) exceeds threshold (%d)", mt.Namespace, series, limit)
			meta.SetStatusCondition(&mt.Status.Conditions, metav1.Condition{
				Type:               condCardinalityWarning,
				Status:             metav1.ConditionTrue,
				Reason:             "HighCardinality",
				Message:            msg,
				ObservedGeneration: mt.Generation,
			})
			if m.Recorder != nil {
				m.Recorder.Eventf(mt, nil, corev1.EventTypeWarning, "HighCardinality", "CheckCardinality", "%s", msg)
			}
		} else {
			meta.SetStatusCondition(&mt.Status.Conditions, metav1.Condition{
				Type:               condCardinalityWarning,
				Status:             metav1.ConditionFalse,
				Reason:             "WithinThreshold",
				Message:            fmt.Sprintf("active time series (%d) within threshold (%d)", series, limit),
				ObservedGeneration: mt.Generation,
			})
		}

		if !equality.Semantic.DeepEqual(orig.Status, mt.Status) {
			_ = m.Client.Status().Patch(ctx, mt, client.MergeFrom(orig))
		}
	}
	return nil
}

func (m *CardinalityMonitor) fetchNamespaceSeriesCounts(ctx context.Context, upstreamURL string) (map[string]int64, error) {
	cl := m.HTTPClient
	if cl == nil {
		cl = &http.Client{Timeout: 10 * time.Second}
	}
	endpoint := strings.TrimRight(upstreamURL, "/") + "/api/v1/status/tsdb?topN=1000"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, http.NoBody)
	if err != nil {
		return nil, err
	}
	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("tsdb status returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Data struct {
			SeriesCountByLabelValuePair []struct {
				Name  string `json:"name"`
				Value int64  `json:"value"`
			} `json:"seriesCountByLabelValuePair"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, err
	}
	out := make(map[string]int64)
	const prefix = "namespace="
	for _, pair := range parsed.Data.SeriesCountByLabelValuePair {
		if ns, ok := strings.CutPrefix(pair.Name, prefix); ok && ns != "" {
			out[ns] = pair.Value
		}
	}
	return out, nil
}
