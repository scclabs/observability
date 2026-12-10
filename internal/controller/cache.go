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
	"net/url"
	"regexp"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	obs "github.com/scclabs/observability/api/v1alpha1"
)

const (
	lastAppliedAnnotation = "kubectl.kubernetes.io/last-applied-configuration"

	// IndexNamespaceEnabled indexes Namespaces by obs.scclabs.dev/enabled.
	IndexNamespaceEnabled = ".metadata.labels.obs_enabled"
	// IndexMetricsTenantPhase indexes MetricsTenants by status.phase.
	IndexMetricsTenantPhase = ".status.phase"
)

var secretRedactionPattern = regexp.MustCompile(`(?i)(obs_u_[a-zA-Z0-9_]+|obs_g_[a-zA-Z0-9_]+|obs_v_[a-zA-Z0-9_]+|kp_[a-zA-Z0-9_]+|Bearer\s+[^\s,;]+|Basic\s+[^\s,;]+)`)

// ManagerCacheOptions builds memory-bounded controller-runtime cache options that
// strip ManagedFields/last-applied-configuration and restrict Secret/ConfigMap watches.
func ManagerCacheOptions(configNamespace string) cache.Options {
	cmNamespaces := map[string]cache.Config{}
	if configNamespace != "" {
		cmNamespaces[configNamespace] = cache.Config{}
	}
	return cache.Options{
		DefaultTransform: StripObjectMetadataTransform,
		ByObject: map[client.Object]cache.ByObject{
			&corev1.ConfigMap{}: {
				Namespaces: cmNamespaces,
				Transform:  StripObjectMetadataTransform,
			},
			&corev1.Secret{}: {
				Label:     labels.SelectorFromSet(labels.Set{labelManagedBy: managedByValue}),
				Transform: StripObjectMetadataTransform,
			},
			&corev1.Namespace{}: {
				Transform: StripNamespaceTransform,
			},
		},
	}
}

// StripObjectMetadataTransform removes server-side apply ManagedFields and
// kubectl last-applied-configuration annotations from cached objects to cut RSS.
func StripObjectMetadataTransform(obj any) (any, error) {
	acc, err := meta.Accessor(obj)
	if err != nil {
		return obj, nil
	}
	acc.SetManagedFields(nil)
	if anns := acc.GetAnnotations(); anns != nil {
		delete(anns, lastAppliedAnnotation)
	}
	return obj, nil
}

// StripNamespaceTransform keeps only metadata needed by observability controllers.
func StripNamespaceTransform(obj any) (any, error) {
	if _, err := StripObjectMetadataTransform(obj); err != nil {
		return obj, err
	}
	if ns, ok := obj.(*corev1.Namespace); ok {
		ns.Spec = corev1.NamespaceSpec{}
		ns.Status = corev1.NamespaceStatus{}
	}
	return obj, nil
}

// SetupFieldIndexers registers field indexes for O(1) filtered cache queries.
func SetupFieldIndexers(ctx context.Context, indexer client.FieldIndexer) error {
	if err := indexer.IndexField(ctx, &corev1.Namespace{}, IndexNamespaceEnabled, func(o client.Object) []string {
		if o.GetLabels()[LabelEnabled] == valueTrue {
			return []string{valueTrue}
		}
		return nil
	}); err != nil {
		return err
	}
	return indexer.IndexField(ctx, &obs.MetricsTenant{}, IndexMetricsTenantPhase, func(o client.Object) []string {
		mt, ok := o.(*obs.MetricsTenant)
		if !ok || mt.Status.Phase == "" {
			return nil
		}
		return []string{mt.Status.Phase}
	})
}

// sanitizeErrorMessage redacts tokens, auth headers, and URL userinfo before
// surfacing diagnostic messages into MetricsTenant.status fields.
func sanitizeErrorMessage(err error) string {
	if err == nil {
		return ""
	}
	msg := secretRedactionPattern.ReplaceAllString(err.Error(), "[REDACTED]")
	if strings.Contains(msg, "://") && strings.Contains(msg, "@") {
		words := strings.Fields(msg)
		for i, w := range words {
			if strings.Contains(w, "://") && strings.Contains(w, "@") {
				if u, parseErr := url.Parse(strings.TrimRight(w, ":,;.)\"'")); parseErr == nil && u.User != nil {
					u.User = url.User("[REDACTED]")
					words[i] = u.String()
				}
			}
		}
		msg = strings.Join(words, " ")
	}
	const maxStatusMsgLen = 1024
	if len(msg) > maxStatusMsgLen {
		return msg[:maxStatusMsgLen]
	}
	return msg
}
