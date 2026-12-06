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

package k8sstore

import (
	"fmt"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/scclabs/observability/internal/gateway"
)

func makeBenchStore(numTenants int) *Store {
	s := &Store{records: make(map[string]gateway.TenantRecord, numTenants)}
	for i := range numTenants {
		ns := fmt.Sprintf("ns-%d", i)
		s.upsert(makeUnstructuredTenant(ns, i))
	}
	return s
}

func makeUnstructuredTenant(ns string, i int) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "obs.scclabs.dev/v1alpha1",
			"kind":       "MetricsTenant",
			"metadata": map[string]any{
				"name":      singletonName,
				"namespace": ns,
			},
			"spec": map[string]any{
				"suspend": false,
			},
			"status": map[string]any{
				"grafanaCredentialHash": gateway.HashToken(fmt.Sprintf("obs_g_bench_%d", i)),
				"userCredentialHashes": []any{
					map[string]any{
						"hash": gateway.HashToken(fmt.Sprintf("obs_u_bench_%d", i)),
					},
					map[string]any{
						"hash":      gateway.HashToken(fmt.Sprintf("obs_u_grace_%d", i)),
						"expiresAt": time.Now().Add(5 * time.Minute).UTC().Format(time.RFC3339),
					},
				},
			},
		},
	}
}

func BenchmarkStoreLookupTenant_100(b *testing.B) {
	s := makeBenchStore(100)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec, ok := s.LookupTenant(fmt.Sprintf("ns-%d", i%100))
		if !ok || len(rec.UserCredentialHashes) == 0 {
			b.Fatal("expected tenant")
		}
	}
}

func BenchmarkStoreLookupTenant_10000(b *testing.B) {
	s := makeBenchStore(10000)
	keys := make([]string, 10000)
	for i := range keys {
		keys[i] = fmt.Sprintf("ns-%d", i)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec, ok := s.LookupTenant(keys[i%10000])
		if !ok || len(rec.UserCredentialHashes) == 0 {
			b.Fatal("expected tenant")
		}
	}
}

func BenchmarkStoreUpsert_10000(b *testing.B) {
	objs := make([]*unstructured.Unstructured, 10000)
	for i := range objs {
		objs[i] = makeUnstructuredTenant(fmt.Sprintf("ns-%d", i), i)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s := &Store{records: make(map[string]gateway.TenantRecord, 10000)}
		for j := range objs {
			s.upsert(objs[j])
		}
	}
}
