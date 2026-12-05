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
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	obs "github.com/scclabs/observability/api/v1alpha1"
	"github.com/scclabs/observability/internal/gateway"
	"github.com/scclabs/observability/internal/gateway/k8sstore"
)

type mockGrafanaServer struct {
	mu           sync.Mutex
	nextOrgID    int64
	orgs         map[string]int64
	folders      map[int64]map[string]string
	dsTokens     map[int64]string
	dashboards   map[int64]map[string]bool
	usersByLogin map[string]int64
}

func newMockGrafanaServer() *mockGrafanaServer {
	return &mockGrafanaServer{
		nextOrgID:    1,
		orgs:         map[string]int64{"Main Org.": 1},
		folders:      map[int64]map[string]string{1: {}},
		dsTokens:     map[int64]string{},
		dashboards:   map[int64]map[string]bool{},
		usersByLogin: map[string]int64{},
	}
}

func (m *mockGrafanaServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()

	orgID, _ := strconv.ParseInt(r.Header.Get("X-Grafana-Org-Id"), 10, 64)
	w.Header().Set("Content-Type", "application/json")
	p := r.URL.Path

	switch {
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/api/orgs/name/"):
		name := strings.TrimPrefix(p, "/api/orgs/name/")
		id, ok := m.orgs[name]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "name": name})
	case r.Method == http.MethodPost && p == "/api/orgs":
		var b struct {
			Name string `json:"name"`
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		m.nextOrgID++
		id := m.nextOrgID
		m.orgs[b.Name] = id
		m.folders[id] = map[string]string{}
		m.dashboards[id] = map[string]bool{}
		_ = json.NewEncoder(w).Encode(map[string]any{"orgId": id})
	case r.Method == http.MethodGet && p == "/api/folders":
		var out []map[string]any
		for uid, title := range m.folders[orgID] {
			out = append(out, map[string]any{"uid": uid, "title": title})
		}
		_ = json.NewEncoder(w).Encode(out)
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/api/folders/"):
		uid := strings.TrimPrefix(p, "/api/folders/")
		if _, ok := m.folders[orgID][uid]; !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"uid": uid})
	case r.Method == http.MethodPost && p == "/api/folders":
		var b struct {
			UID   string `json:"uid"`
			Title string `json:"title"`
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		m.folders[orgID][b.UID] = b.Title
		_ = json.NewEncoder(w).Encode(map[string]any{"uid": b.UID})
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/api/datasources/uid/"):
		if _, ok := m.dsTokens[orgID]; !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"uid": "prometheus"})
	case (r.Method == http.MethodPost && p == "/api/datasources") ||
		(r.Method == http.MethodPut && strings.HasPrefix(p, "/api/datasources/uid/")):
		var b struct {
			Secure map[string]string `json:"secureJsonData"`
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		m.dsTokens[orgID] = strings.TrimPrefix(b.Secure["httpHeaderValue1"], "Bearer ")
		_ = json.NewEncoder(w).Encode(map[string]any{"uid": "prometheus"})
	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/api/datasources/uid/"):
		delete(m.dsTokens, orgID)
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/api/dashboards/uid/"):
		w.WriteHeader(http.StatusNotFound)
	case r.Method == http.MethodPost && p == "/api/dashboards/db":
		var b struct {
			Dashboard map[string]any `json:"dashboard"`
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		uid, _ := b.Dashboard["uid"].(string)
		m.dashboards[orgID][uid] = true
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "success"})
	case r.Method == http.MethodGet && p == "/api/users/lookup":
		login := r.URL.Query().Get("loginOrEmail")
		id, ok := m.usersByLogin[login]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "login": login})
	case r.Method == http.MethodPost && p == "/api/admin/users":
		var b struct {
			Login string `json:"login"`
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		id := int64(len(m.usersByLogin) + 10)
		m.usersByLogin[b.Login] = id
		_ = json.NewEncoder(w).Encode(map[string]any{"id": id})
	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/api/admin/users/"):
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodGet && strings.HasSuffix(p, "/users"):
		_ = json.NewEncoder(w).Encode([]any{})
	case r.Method == http.MethodPost && strings.HasSuffix(p, "/users"):
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodDelete && strings.Contains(p, "/users/"):
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodPost && strings.Contains(p, "/using/"):
		w.WriteHeader(http.StatusOK)
	default:
		w.WriteHeader(http.StatusOK)
	}
}

var _ = Describe("Observability End-to-End Controller + Gateway Flow", func() {
	It("enforces singleton name 'default' via CEL validation", func() {
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "cel-check"}}
		Expect(k8sClient.Create(ctx, ns)).To(Succeed())

		bad := &obs.MetricsTenant{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: "non-default"},
		}
		err := k8sClient.Create(ctx, bad)
		Expect(err).To(HaveOccurred())
		Expect(apierrors.IsInvalid(err)).To(BeTrue())
	})

	It("provisions credentials, Grafana Org/DataSource, rotates keys, suspends, and isolates queries end-to-end", func() {
		mockGraf := newMockGrafanaServer()
		grafSrv := httptest.NewServer(mockGraf)
		defer grafSrv.Close()

		var lastExtraLabel string
		var extraMu sync.Mutex
		vmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			extraMu.Lock()
			lastExtraLabel = r.URL.Query().Get("extra_label")
			extraMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"success"}`))
		}))
		defer vmSrv.Close()

		storeCtx, stopStore := context.WithCancel(ctx)
		defer stopStore()
		store := k8sstore.New(dynClient, time.Minute)
		go store.Start(storeCtx)
		Eventually(store.HasSynced, 10*time.Second, 50*time.Millisecond).Should(BeTrue())

		auth, err := gateway.NewAuthenticator(gateway.AuthConfig{Store: store})
		Expect(err).NotTo(HaveOccurred())
		gw, err := gateway.New(&gateway.Config{
			UpstreamURL: vmSrv.URL,
			Auth:        auth,
		})
		Expect(err).NotTo(HaveOccurred())
		gwSrv := httptest.NewServer(gw)
		defer gwSrv.Close()

		// Seed Grafana admin Secret, builtin Dashboard ConfigMap, and observability-config ConfigMap.
		Expect(k8sClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: testSystemNamespace, Name: "grafana-admin"},
			StringData: map[string]string{"admin-user": "admin", "admin-password": "secret"},
		})).To(Succeed())

		Expect(k8sClient.Create(ctx, &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: testSystemNamespace,
				Name:      "builtin-dashboards",
				Labels:    map[string]string{LabelDashboardConfigMap: "true"},
			},
			Data: map[string]string{
				"namespace-overview.json": `{"uid":"namespace-overview","title":"Namespace Overview","panels":[]}`,
			},
		})).To(Succeed())

		Expect(k8sClient.Create(ctx, &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Namespace: testSystemNamespace, Name: testConfigMapName},
			Data: map[string]string{
				"config.yaml": "gateway:\n" +
					"  internalURL: " + gwSrv.URL + "\n" +
					"  externalURL: " + gwSrv.URL + "\n" +
					"  rotationGracePeriod: 2m\n" +
					"grafana:\n" +
					"  enabled: true\n" +
					"  adminURL: " + grafSrv.URL + "\n" +
					"  externalURL: https://grafana.example.com\n" +
					"  adminSecretName: grafana-admin\n" +
					"  localUser:\n" +
					"    enabled: true\n" +
					"  dashboards:\n" +
					"    builtin: true\n",
			},
		})).To(Succeed())

		// 1. Label tenant namespace -> auto-provisions MetricsTenant/default, Secrets, and Grafana Org.
		ns := &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "team-alpha",
				Labels:      map[string]string{LabelEnabled: "true"},
				Annotations: map[string]string{AnnotationGrafanaRole: "Editor"},
			},
		}
		Expect(k8sClient.Create(ctx, ns)).To(Succeed())

		var mt obs.MetricsTenant
		Eventually(func(g Gomega) {
			g.Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: "team-alpha", Name: SingletonName}, &mt)).To(Succeed())
			g.Expect(mt.Status.Phase).To(Equal(obs.PhaseReady))
			g.Expect(mt.Status.CredentialsSecret).To(Equal(CredentialsSecretName))
			g.Expect(mt.Status.Grafana).NotTo(BeNil())
			g.Expect(mt.Status.Grafana.Phase).To(Equal(obs.PhaseReady))
			g.Expect(mt.Status.Grafana.OrgID).To(BeNumerically(">", 1))
			g.Expect(mt.Status.Grafana.LoginSecret).To(Equal(GrafanaLoginSecretName))
		}, 15*time.Second, 100*time.Millisecond).Should(Succeed())

		var credSec corev1.Secret
		Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: "team-alpha", Name: CredentialsSecretName}, &credSec)).To(Succeed())
		firstToken := string(credSec.Data["token"])
		Expect(firstToken).To(HavePrefix(gateway.UserTokenPrefix))

		// Wait until gateway dynamic informer observes the MetricsTenant status hashes.
		Eventually(func() int {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, gwSrv.URL+"/ns/team-alpha/prometheus/api/v1/query?query=up", http.NoBody)
			req.SetBasicAuth("team-alpha", firstToken)
			resp, reqErr := http.DefaultClient.Do(req)
			if reqErr != nil {
				return 0
			}
			_ = resp.Body.Close()
			return resp.StatusCode
		}, 10*time.Second, 50*time.Millisecond).Should(Equal(http.StatusOK))

		extraMu.Lock()
		Expect(lastExtraLabel).To(Equal("namespace=team-alpha"))
		extraMu.Unlock()

		// Managed Grafana's provisioned datasource token also queries gateway cleanly and cannot cross namespaces.
		mockGraf.mu.Lock()
		grafInternalTok := mockGraf.dsTokens[mt.Status.Grafana.OrgID]
		hasBuiltinDash := mockGraf.dashboards[mt.Status.Grafana.OrgID]["namespace-overview"]
		mockGraf.mu.Unlock()
		Expect(grafInternalTok).To(HavePrefix(gateway.GrafanaTokenPrefix))
		Expect(hasBuiltinDash).To(BeTrue())

		reqGrafOK, _ := http.NewRequestWithContext(ctx, http.MethodGet, gwSrv.URL+"/ns/team-alpha/prometheus/api/v1/query?query=up", http.NoBody)
		reqGrafOK.Header.Set("Authorization", "Bearer "+grafInternalTok)
		respGrafOK, err := http.DefaultClient.Do(reqGrafOK)
		Expect(err).NotTo(HaveOccurred())
		_ = respGrafOK.Body.Close()
		Expect(respGrafOK.StatusCode).To(Equal(http.StatusOK))

		reqGrafCross, _ := http.NewRequestWithContext(ctx, http.MethodGet, gwSrv.URL+"/ns/other-ns/prometheus/api/v1/query?query=up", http.NoBody)
		reqGrafCross.Header.Set("Authorization", "Bearer "+grafInternalTok)
		respGrafCross, err := http.DefaultClient.Do(reqGrafCross)
		Expect(err).NotTo(HaveOccurred())
		_ = respGrafCross.Body.Close()
		Expect(respGrafCross.StatusCode).To(Equal(http.StatusUnauthorized))

		// 2. Rotate user credential: both old (grace) and new tokens work!
		Eventually(func() error {
			var cur obs.MetricsTenant
			if err := k8sClient.Get(ctx, types.NamespacedName{Namespace: "team-alpha", Name: SingletonName}, &cur); err != nil {
				return err
			}
			orig := cur.DeepCopy()
			cur.Spec.RotateID = "rot-1"
			return k8sClient.Patch(ctx, &cur, client.MergeFrom(orig))
		}, 5*time.Second, 100*time.Millisecond).Should(Succeed())

		var secondToken string
		Eventually(func(g Gomega) {
			var sec corev1.Secret
			g.Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: "team-alpha", Name: CredentialsSecretName}, &sec)).To(Succeed())
			secondToken = string(sec.Data["token"])
			g.Expect(secondToken).NotTo(Equal(firstToken))
		}, 10*time.Second, 100*time.Millisecond).Should(Succeed())

		Eventually(func() bool {
			for _, tok := range []string{firstToken, secondToken} {
				req, _ := http.NewRequestWithContext(ctx, http.MethodGet, gwSrv.URL+"/ns/team-alpha/prometheus/api/v1/query?query=up", http.NoBody)
				req.Header.Set("Authorization", "Bearer "+tok)
				resp, reqErr := http.DefaultClient.Do(req)
				if reqErr != nil || resp.StatusCode != http.StatusOK {
					if resp != nil {
						_ = resp.Body.Close()
					}
					return false
				}
				_ = resp.Body.Close()
			}
			return true
		}, 10*time.Second, 50*time.Millisecond).Should(BeTrue())

		// 3. Suspend immediately blocks gateway queries with 403.
		Eventually(func() error {
			var cur obs.MetricsTenant
			if err := k8sClient.Get(ctx, types.NamespacedName{Namespace: "team-alpha", Name: SingletonName}, &cur); err != nil {
				return err
			}
			orig := cur.DeepCopy()
			cur.Spec.Suspend = true
			return k8sClient.Patch(ctx, &cur, client.MergeFrom(orig))
		}, 5*time.Second, 100*time.Millisecond).Should(Succeed())

		Eventually(func() int {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, gwSrv.URL+"/ns/team-alpha/prometheus/api/v1/query?query=up", http.NoBody)
			req.Header.Set("Authorization", "Bearer "+secondToken)
			resp, reqErr := http.DefaultClient.Do(req)
			if reqErr != nil {
				return 0
			}
			_ = resp.Body.Close()
			return resp.StatusCode
		}, 10*time.Second, 50*time.Millisecond).Should(Equal(http.StatusForbidden))

		// 4. Removing namespace label deletes MetricsTenant, revokes Grafana datasource (Retain default), and retains dashboard.
		orgID := mt.Status.Grafana.OrgID
		Eventually(func() error {
			var curNS corev1.Namespace
			if err := k8sClient.Get(ctx, types.NamespacedName{Name: "team-alpha"}, &curNS); err != nil {
				return err
			}
			orig := curNS.DeepCopy()
			delete(curNS.Labels, LabelEnabled)
			return k8sClient.Patch(ctx, &curNS, client.MergeFrom(orig))
		}, 5*time.Second, 100*time.Millisecond).Should(Succeed())

		Eventually(func() bool {
			err := k8sClient.Get(ctx, types.NamespacedName{Namespace: "team-alpha", Name: SingletonName}, &obs.MetricsTenant{})
			return apierrors.IsNotFound(err)
		}, 15*time.Second, 100*time.Millisecond).Should(BeTrue())

		mockGraf.mu.Lock()
		_, dsExistsAfterRetain := mockGraf.dsTokens[orgID]
		dashRetained := mockGraf.dashboards[orgID]["namespace-overview"]
		mockGraf.mu.Unlock()
		Expect(dsExistsAfterRetain).To(BeFalse())
		Expect(dashRetained).To(BeTrue())
	})
})
