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
	"fmt"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	obs "github.com/scclabs/observability/api/v1alpha1"
	"github.com/scclabs/observability/internal/gateway"
)

func buildControllerBenchReconciler(b *testing.B, numTenants int) (*MetricsTenantReconciler, []ctrl.Request) {
	b.Helper()
	sch := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(sch); err != nil {
		b.Fatal(err)
	}
	if err := obs.AddToScheme(sch); err != nil {
		b.Fatal(err)
	}

	objs := make([]client.Object, 0, numTenants*3+2)
	objs = append(objs, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: testSystemNamespace, Name: testConfigMapName},
		Data: map[string]string{
			"config.yaml": "gateway:\n  externalURL: https://metrics.example.com\ngrafana:\n  enabled: false\n",
		},
	})
	reqs := make([]ctrl.Request, numTenants)
	for i := range numTenants {
		nsName := fmt.Sprintf("tenant-%d", i)
		tok := fmt.Sprintf("obs_u_0123456789abcdef0123456789abcdef_%04d", i)
		metricsURL := fmt.Sprintf("https://metrics.example.com/ns/%s/prometheus", nsName)
		objs = append(objs,
			&corev1.Namespace{
				ObjectMeta: metav1.ObjectMeta{
					Name:   nsName,
					UID:    types.UID(fmt.Sprintf("uid-%d", i)),
					Labels: map[string]string{LabelEnabled: "true"},
				},
			},
			&obs.MetricsTenant{
				ObjectMeta: metav1.ObjectMeta{
					Name:       SingletonName,
					Namespace:  nsName,
					Generation: 1,
					Finalizers: []string{FinalizerName},
				},
				Status: obs.MetricsTenantStatus{
					ObservedGeneration:   1,
					Phase:                obs.PhaseReady,
					MetricsURL:           metricsURL,
					CredentialsSecret:    CredentialsSecretName,
					UserCredentialHashes: []obs.CredentialHashEntry{{Hash: gateway.HashToken(tok)}},
					Grafana:              &obs.MetricsTenantGrafanaStatus{Phase: obs.PhaseDisabled},
					Conditions: []metav1.Condition{
						{
							Type:               condReady,
							Status:             metav1.ConditionTrue,
							Reason:             obs.PhaseReady,
							Message:            "tenant observability credentials and endpoints are ready",
							ObservedGeneration: 1,
						},
						{
							Type:               condGrafanaReady,
							Status:             metav1.ConditionFalse,
							Reason:             obs.PhaseDisabled,
							Message:            "managed Grafana provisioning is disabled",
							ObservedGeneration: 1,
						},
					},
				},
			},
			&corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Namespace:   nsName,
					Name:        CredentialsSecretName,
					Annotations: map[string]string{annotationSecretRotateID: ""},
					Labels:      map[string]string{labelManagedBy: managedByValue},
				},
				Data: map[string][]byte{
					corev1.BasicAuthUsernameKey: []byte(nsName),
					corev1.BasicAuthPasswordKey: []byte(tok),
					"token":                     []byte(tok),
					"metricsURL":                []byte(metricsURL),
				},
			},
		)
		reqs[i] = ctrl.Request{NamespacedName: types.NamespacedName{Namespace: nsName, Name: SingletonName}}
	}

	fc := fake.NewClientBuilder().
		WithScheme(sch).
		WithObjects(objs...).
		WithStatusSubresource(&obs.MetricsTenant{}).
		Build()

	return &MetricsTenantReconciler{
		Client:          fc,
		Scheme:          sch,
		ConfigNamespace: testSystemNamespace,
		ConfigName:      testConfigMapName,
	}, reqs
}

func BenchmarkMetricsTenantReconcile_NoOp_100Tenants(b *testing.B) {
	r, reqs := buildControllerBenchReconciler(b, 100)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := r.Reconcile(context.Background(), reqs[i%100]); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMetricsTenantReconcile_NoOp_10000Tenants(b *testing.B) {
	r, reqs := buildControllerBenchReconciler(b, 10000)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := r.Reconcile(context.Background(), reqs[i%10000]); err != nil {
			b.Fatal(err)
		}
	}
}
