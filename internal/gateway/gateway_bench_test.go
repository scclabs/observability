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

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type benchRoundTripper struct {
	body []byte
}

func (b *benchRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		_, _ = io.Copy(io.Discard, req.Body)
		_ = req.Body.Close()
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(b.body)),
		Request:    req,
	}, nil
}

type slowBenchReviewer struct {
	delay time.Duration
}

func (s *slowBenchReviewer) ReviewServiceAccount(_ context.Context, _ string) (string, string, error) {
	if s.delay > 0 {
		time.Sleep(s.delay)
	}
	return "ns-0", "default", nil
}

func newBenchGateway(b *testing.B, numTenants int, respBody []byte) (*Gateway, []string) {
	b.Helper()
	records := make(map[string]TenantRecord, numTenants)
	tokens := make([]string, numTenants)
	for i := range numTenants {
		ns := fmt.Sprintf("ns-%d", i)
		tok := fmt.Sprintf("obs_u_benchtoken_%016d", i)
		tokens[i] = tok
		records[ns] = TenantRecord{
			UserCredentialHashes: []HashEntry{
				{Hash: HashToken(tok)},
			},
		}
	}
	store := &memoryStore{synced: true, records: records}
	auth, err := NewAuthenticator(AuthConfig{
		Store:    store,
		CacheTTL: 30 * time.Second,
	})
	if err != nil {
		b.Fatal(err)
	}
	gw, err := New(&Config{
		UpstreamURL: "http://vm.local:8428",
		Auth:        auth,
		Transport:   &benchRoundTripper{body: respBody},
	})
	if err != nil {
		b.Fatal(err)
	}
	return gw, tokens
}

func BenchmarkGatewayServeHTTP_CRDAuth_100Tenants(b *testing.B) {
	benchGatewayServeHTTP(b, 100, []byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
}

func BenchmarkGatewayServeHTTP_CRDAuth_10000Tenants(b *testing.B) {
	benchGatewayServeHTTP(b, 10000, []byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
}

func BenchmarkGatewayResponseStream_64KB(b *testing.B) {
	payload := bytes.Repeat([]byte("a"), 64*1024)
	benchGatewayServeHTTP(b, 100, payload)
}

func benchGatewayServeHTTP(b *testing.B, numTenants int, respBody []byte) {
	b.Helper()
	gw, tokens := newBenchGateway(b, numTenants, respBody)
	reqs := make([]*http.Request, numTenants)
	for i := range numTenants {
		req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/ns/ns-%d/prometheus/api/v1/query?query=up", i), http.NoBody)
		req.Header.Set("Authorization", "Bearer "+tokens[i])
		reqs[i] = req
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, reqs[i%numTenants])
		if rec.Code != http.StatusOK {
			b.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
		}
	}
}

func BenchmarkGatewayServeHTTP_POSTForm_10000Tenants(b *testing.B) {
	gw, tokens := newBenchGateway(b, 10000, []byte(`{"status":"success"}`))
	body := "query=" + strings.Repeat("rate(http_requests_total[5m])+", 4) + "up&extra_label=namespace=evil"

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		idx := i % 10000
		req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/ns/ns-%d/prometheus/api/v1/query", idx), strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tokens[idx])
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
		}
	}
}

func BenchmarkGatewayAuth_TokenReview_ConcurrentColdBurst(b *testing.B) {
	rev := &slowBenchReviewer{delay: 2 * time.Millisecond}
	tok := "eyJhbGciOiJSUzI1NiJ9.e30.sig"

	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		auth, err := NewAuthenticator(AuthConfig{
			Reviewer: rev,
			CacheTTL: 30 * time.Second,
		})
		if err != nil {
			b.Fatal(err)
		}
		b.StopTimer()
		cred := ExtractedCredential{Token: tok}
		b.StartTimer()
		const workers = 32
		errCh := make(chan error, workers)
		for range workers {
			go func() {
				_, authErr := auth.Authenticate(context.Background(), cred, "ns-0")
				errCh <- authErr
			}()
		}
		for range workers {
			if authErr := <-errCh; authErr != nil {
				b.Fatal(authErr)
			}
		}
	}
}

func BenchmarkGatewayAuth_CRD_10000Tenants(b *testing.B) {
	const n = 10000
	records := make(map[string]TenantRecord, n)
	tokens := make([]string, n)
	for i := range n {
		ns := fmt.Sprintf("ns-%d", i)
		tok := fmt.Sprintf("obs_u_benchtoken_%016d", i)
		tokens[i] = tok
		records[ns] = TenantRecord{
			UserCredentialHashes: []HashEntry{
				{Hash: HashToken(tok)},
			},
		}
	}
	auth, err := NewAuthenticator(AuthConfig{
		Store: &memoryStore{synced: true, records: records},
	})
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		idx := i % n
		_, authErr := auth.Authenticate(context.Background(), ExtractedCredential{Token: tokens[idx]}, fmt.Sprintf("ns-%d", idx))
		if authErr != nil {
			b.Fatal(authErr)
		}
	}
}
