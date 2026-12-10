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

package grafana

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

type fakeGrafana struct {
	mu           sync.Mutex
	nextOrgID    int64
	nextUserID   int64
	orgsByName   map[string]int64
	folders      map[int64]map[string]string
	datasources  map[int64]map[string]map[string]any
	dashboards   map[int64]map[string]map[string]any
	usersByLogin map[string]int64
	orgUsers     map[int64]map[int64]string
	dsPutCalls   atomic.Int32
	dbPostCalls  atomic.Int32
	usedStateful atomic.Bool
}

func newFakeGrafana() *fakeGrafana {
	return &fakeGrafana{
		nextOrgID:    1,
		nextUserID:   1,
		orgsByName:   map[string]int64{"Main Org.": 1},
		folders:      map[int64]map[string]string{1: {}},
		datasources:  map[int64]map[string]map[string]any{1: {}},
		dashboards:   map[int64]map[string]map[string]any{1: {}},
		usersByLogin: map[string]int64{},
		orgUsers:     map[int64]map[int64]string{1: {}},
	}
}

func (f *fakeGrafana) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/user/using/") {
		f.usedStateful.Store(true)
		http.Error(w, "stateful org switch forbidden", http.StatusBadRequest)
		return
	}
	user, pass, ok := r.BasicAuth()
	if !ok || user != "admin" || pass != "secret" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	orgID, _ := strconv.ParseInt(r.Header.Get("X-Grafana-Org-Id"), 10, 64)

	f.mu.Lock()
	defer f.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	path := r.URL.Path

	switch {
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/api/orgs/name/"):
		name := strings.TrimPrefix(path, "/api/orgs/name/")
		id, exists := f.orgsByName[name]
		if !exists {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "name": name})

	case r.Method == http.MethodPost && path == "/api/orgs":
		var body struct {
			Name string `json:"name"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.nextOrgID++
		id := f.nextOrgID
		f.orgsByName[body.Name] = id
		f.folders[id] = map[string]string{}
		f.datasources[id] = map[string]map[string]any{}
		f.dashboards[id] = map[string]map[string]any{}
		f.orgUsers[id] = map[int64]string{}
		_ = json.NewEncoder(w).Encode(map[string]any{"orgId": id})

	case r.Method == http.MethodDelete && strings.HasPrefix(path, "/api/orgs/") && !strings.Contains(strings.TrimPrefix(path, "/api/orgs/"), "/"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(path, "/api/orgs/"), 10, 64)
		for k, v := range f.orgsByName {
			if v == id {
				delete(f.orgsByName, k)
			}
		}
		delete(f.folders, id)
		delete(f.datasources, id)
		delete(f.dashboards, id)
		w.WriteHeader(http.StatusOK)

	case r.Method == http.MethodGet && path == "/api/folders":
		var out []map[string]any
		for uid, title := range f.folders[orgID] {
			out = append(out, map[string]any{"uid": uid, "title": title})
		}
		_ = json.NewEncoder(w).Encode(out)

	case r.Method == http.MethodGet && strings.HasPrefix(path, "/api/folders/"):
		uid := strings.TrimPrefix(path, "/api/folders/")
		title, exists := f.folders[orgID][uid]
		if !exists {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"uid": uid, "title": title})

	case r.Method == http.MethodPost && path == "/api/folders":
		var body struct {
			UID   string `json:"uid"`
			Title string `json:"title"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.folders[orgID][body.UID] = body.Title
		_ = json.NewEncoder(w).Encode(map[string]any{"uid": body.UID, "title": body.Title})

	case r.Method == http.MethodDelete && strings.HasPrefix(path, "/api/folders/"):
		uid := strings.TrimPrefix(path, "/api/folders/")
		delete(f.folders[orgID], uid)
		w.WriteHeader(http.StatusOK)

	case r.Method == http.MethodGet && strings.HasPrefix(path, "/api/datasources/uid/"):
		uid := strings.TrimPrefix(path, "/api/datasources/uid/")
		ds, exists := f.datasources[orgID][uid]
		if !exists {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(ds)

	case r.Method == http.MethodPost && path == "/api/datasources":
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		uid, _ := body["uid"].(string)
		editable, _ := body["editable"].(bool)
		body["readOnly"] = !editable
		f.datasources[orgID][uid] = body
		_ = json.NewEncoder(w).Encode(body)

	case r.Method == http.MethodPut && strings.HasPrefix(path, "/api/datasources/uid/"):
		f.dsPutCalls.Add(1)
		uid := strings.TrimPrefix(path, "/api/datasources/uid/")
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		editable, _ := body["editable"].(bool)
		body["readOnly"] = !editable
		f.datasources[orgID][uid] = body
		_ = json.NewEncoder(w).Encode(body)

	case r.Method == http.MethodDelete && strings.HasPrefix(path, "/api/datasources/uid/"):
		uid := strings.TrimPrefix(path, "/api/datasources/uid/")
		delete(f.datasources[orgID], uid)
		w.WriteHeader(http.StatusOK)

	case r.Method == http.MethodGet && strings.HasPrefix(path, "/api/dashboards/uid/"):
		uid := strings.TrimPrefix(path, "/api/dashboards/uid/")
		db, exists := f.dashboards[orgID][uid]
		if !exists {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"dashboard": db})

	case r.Method == http.MethodPost && path == "/api/dashboards/db":
		f.dbPostCalls.Add(1)
		var body struct {
			Dashboard map[string]any `json:"dashboard"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		uid, _ := body.Dashboard["uid"].(string)
		f.dashboards[orgID][uid] = body.Dashboard
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "success"})

	case r.Method == http.MethodGet && path == "/api/users/lookup":
		login := r.URL.Query().Get("loginOrEmail")
		id, exists := f.usersByLogin[login]
		if !exists {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "login": login})

	case r.Method == http.MethodPost && path == "/api/admin/users":
		var body struct {
			Login string `json:"login"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.nextUserID++
		id := f.nextUserID
		f.usersByLogin[body.Login] = id
		f.orgUsers[1][id] = "Viewer"
		_ = json.NewEncoder(w).Encode(map[string]any{"id": id})

	case r.Method == http.MethodPut && strings.HasSuffix(path, "/password"):
		w.WriteHeader(http.StatusOK)

	case r.Method == http.MethodDelete && strings.HasPrefix(path, "/api/admin/users/"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(path, "/api/admin/users/"), 10, 64)
		for login, uid := range f.usersByLogin {
			if uid == id {
				delete(f.usersByLogin, login)
			}
		}
		for _, members := range f.orgUsers {
			delete(members, id)
		}
		w.WriteHeader(http.StatusOK)

	case r.Method == http.MethodGet && strings.HasSuffix(path, "/users") && strings.HasPrefix(path, "/api/orgs/"):
		parts := strings.Split(strings.TrimPrefix(path, "/api/orgs/"), "/")
		oid, _ := strconv.ParseInt(parts[0], 10, 64)
		var out []map[string]any
		for uid, role := range f.orgUsers[oid] {
			out = append(out, map[string]any{"userId": uid, "role": role})
		}
		_ = json.NewEncoder(w).Encode(out)

	case r.Method == http.MethodPost && strings.HasSuffix(path, "/users") && strings.HasPrefix(path, "/api/orgs/"):
		parts := strings.Split(strings.TrimPrefix(path, "/api/orgs/"), "/")
		oid, _ := strconv.ParseInt(parts[0], 10, 64)
		var body struct {
			Login string `json:"loginOrEmail"`
			Role  string `json:"role"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		uid := f.usersByLogin[body.Login]
		f.orgUsers[oid][uid] = body.Role
		w.WriteHeader(http.StatusOK)

	case r.Method == http.MethodDelete && strings.Contains(path, "/users/") && strings.HasPrefix(path, "/api/orgs/"):
		parts := strings.Split(strings.TrimPrefix(path, "/api/orgs/"), "/")
		oid, _ := strconv.ParseInt(parts[0], 10, 64)
		uid, _ := strconv.ParseInt(parts[2], 10, 64)
		delete(f.orgUsers[oid], uid)
		w.WriteHeader(http.StatusOK)

	case r.Method == http.MethodPost && strings.HasPrefix(path, "/api/users/") && strings.Contains(path, "/using/"):
		w.WriteHeader(http.StatusOK)

	default:
		http.NotFound(w, r)
	}
}

func TestGrafanaClientGuardrailsIdempotencyAndRetainProtection(t *testing.T) {
	fg := newFakeGrafana()
	srv := httptest.NewServer(fg)
	defer srv.Close()

	cl, err := NewClient(srv.URL, "admin", "secret", srv.Client())
	if err != nil {
		t.Fatal(err)
	}

	// 1. Main Org (orgID=1) operations are unconditionally rejected.
	if err := cl.EnsurePrometheusDataSource(t.Context(), 1, "http://gw/ns/a/prometheus", "tok"); !errors.Is(err, ErrMainOrgForbidden) {
		t.Fatalf("expected ErrMainOrgForbidden, got %v", err)
	}
	if _, err := cl.EnsureOrg(t.Context(), "Main Org.", "uid-1", false); !errors.Is(err, ErrMainOrgForbidden) {
		t.Fatalf("expected ErrMainOrgForbidden on Main Org., got %v", err)
	}

	// 2. Provision Org + DataSource + Dashboard + LocalUser idempotently.
	orgID, err := cl.EnsureOrg(t.Context(), "ns:team-a", "ns-uid-11111111", false)
	if err != nil || orgID <= 1 {
		t.Fatalf("EnsureOrg = %d, %v", orgID, err)
	}
	for range 2 {
		if err := cl.EnsurePrometheusDataSource(t.Context(), orgID, "http://gw/ns/team-a/prometheus", "obs_g_token1"); err != nil {
			t.Fatal(err)
		}
	}
	if got := fg.dsPutCalls.Load(); got != 0 {
		t.Fatalf("unchanged datasource triggered %d PUT calls, want 0", got)
	}
	// Rotating the internal token triggers exactly one PUT.
	if err := cl.EnsurePrometheusDataSource(t.Context(), orgID, "http://gw/ns/team-a/prometheus", "obs_g_token2"); err != nil {
		t.Fatal(err)
	}
	if got := fg.dsPutCalls.Load(); got != 1 {
		t.Fatalf("rotated datasource triggered %d PUT calls, want 1", got)
	}

	dash := []DashboardSpec{{UID: "ns-overview", RawJSON: []byte(`{"uid":"ns-overview","title":"Namespace Overview","panels":[]}`)}}
	for range 2 {
		if err := cl.EnsureDashboards(t.Context(), orgID, dash); err != nil {
			t.Fatal(err)
		}
	}
	if got := fg.dbPostCalls.Load(); got != 1 {
		t.Fatalf("unchanged dashboard triggered %d POST calls, want 1", got)
	}

	// Admin role is rejected for local users; Viewer succeeds and strips Org 1 membership.
	if err := cl.EnsureLocalUser(t.Context(), orgID, "ns-team-a", "pw123", "Admin", false); !errors.Is(err, ErrAdminRoleForbidden) {
		t.Fatalf("expected ErrAdminRoleForbidden, got %v", err)
	}
	if err := cl.EnsureLocalUser(t.Context(), orgID, "ns-team-a", "pw123", "Viewer", false); err != nil {
		t.Fatal(err)
	}
	fg.mu.Lock()
	inMainOrg := len(fg.orgUsers[1])
	fg.mu.Unlock()
	if inMainOrg != 0 {
		t.Fatalf("local user remained in Main Org (count=%d)", inMainOrg)
	}

	// 3. Retain cleanup revokes datasource + local user while keeping custom dashboards,
	//    and blocks a recreated Namespace with a different UID unless allowAdopt=true.
	if err := cl.CleanupOrg(t.Context(), "ns:team-a", "ns-team-a", false); err != nil {
		t.Fatal(err)
	}
	fg.mu.Lock()
	_, dsStillThere := fg.datasources[orgID][DatasourceUID]
	_, dashStillThere := fg.dashboards[orgID]["ns-overview"]
	fg.mu.Unlock()
	if dsStillThere || !dashStillThere {
		t.Fatalf("Retain cleanup mismatch: dsStillThere=%v dashStillThere=%v", dsStillThere, dashStillThere)
	}

	var conflictErr *OrgUIDConflictError
	if _, err := cl.EnsureOrg(t.Context(), "ns:team-a", "ns-uid-22222222", false); !errors.As(err, &conflictErr) {
		t.Fatalf("expected OrgUIDConflictError on recreated namespace UID, got %v", err)
	}
	if adoptedID, err := cl.EnsureOrg(t.Context(), "ns:team-a", "ns-uid-22222222", true); err != nil || adoptedID != orgID {
		t.Fatalf("adopt retained org = %d, %v", adoptedID, err)
	}
	if fg.usedStateful.Load() {
		t.Fatal("client must never invoke stateful /api/user/using endpoint")
	}
}

func TestValidateTenantDashboardJSONAndMainOrgGuards(t *testing.T) {
	valid := []byte(`{"uid":"my-app","title":"App","panels":[{"id":1,"datasource":{"type":"prometheus","uid":"prometheus"}}]}`)
	if err := ValidateTenantDashboardJSON(valid, []string{DatasourceUID}); err != nil {
		t.Fatalf("valid tenant dashboard rejected: %v", err)
	}

	disallowed := []byte(`{"uid":"evil","panels":[{"id":1,"datasource":{"type":"prometheus","uid":"other-ds"}}]}`)
	if err := ValidateTenantDashboardJSON(disallowed, []string{DatasourceUID}); err == nil {
		t.Fatal("expected error for disallowed datasource UID")
	}

	inlineURL := []byte(`{"uid":"ssrf","panels":[{"id":1,"datasource":{"uid":"prometheus","url":"http://169.254.169.254"}}]}`)
	if err := ValidateTenantDashboardJSON(inlineURL, []string{DatasourceUID}); err == nil {
		t.Fatal("expected error for inline datasource url")
	}

	cl, err := NewClient("http://127.0.0.1:1", "admin", "secret", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := cl.EnsureOrgPreferences(t.Context(), 1, "dash", "utc"); !errors.Is(err, ErrMainOrgForbidden) {
		t.Fatalf("EnsureOrgPreferences(1) = %v, want ErrMainOrgForbidden", err)
	}
	if err := cl.EnsureExtraDataSource(t.Context(), 1, LogsDatasourceUID, LogsDatasourceName, "loki", "http://gw/ns/a/logs", "tok"); !errors.Is(err, ErrMainOrgForbidden) {
		t.Fatalf("EnsureExtraDataSource(1) = %v, want ErrMainOrgForbidden", err)
	}
	if err := cl.EnsureDashboardsInFolder(t.Context(), 1, TenantGitOpsFolderUID, TenantGitOpsFolderTitle, nil); !errors.Is(err, ErrMainOrgForbidden) {
		t.Fatalf("EnsureDashboardsInFolder(1) = %v, want ErrMainOrgForbidden", err)
	}
}
