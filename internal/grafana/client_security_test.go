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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestGrafanaClientSecurityGuards(t *testing.T) {
	t.Parallel()

	// 1. Reject non-http/https baseURL schemes.
	if _, err := NewClient("file:///etc/passwd", "admin", "secret", nil); err == nil {
		t.Fatal("expected NewClient to reject file:// URL")
	}
	if _, err := NewClient("http://", "admin", "secret", nil); err == nil {
		t.Fatal("expected NewClient to reject URL without host")
	}

	// 2. Refuse to touch or reset password of a Grafana Server Admin user,
	//    and fail closed if Main Org removal fails.
	var (
		isAdminUser = true
		failMainOrg = false
		passwordPut bool
		folderPage2 = []map[string]any{{"uid": "obs-ns-oldstale", "title": "Stale"}}
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/users/lookup":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 42, "isGrafanaAdmin": isAdminUser})
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/password"):
			passwordPut = true
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/users"):
			_ = json.NewEncoder(w).Encode([]map[string]any{{"userId": 42, "role": "Viewer"}})
		case r.Method == http.MethodDelete && r.URL.Path == "/api/orgs/1/users/42":
			if failMainOrg {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/orgs/name/ns:paginated":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 5, "name": "ns:paginated"})
		case r.Method == http.MethodGet && r.URL.Path == "/api/folders":
			page, _ := strconv.Atoi(r.URL.Query().Get("page"))
			if page == 1 {
				items := make([]map[string]any, 200)
				for i := range items {
					items[i] = map[string]any{"uid": fmt.Sprintf("f-%d", i), "title": "Folder"}
				}
				_ = json.NewEncoder(w).Encode(items)
				return
			}
			_ = json.NewEncoder(w).Encode(folderPage2)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	cl, err := NewClient(srv.URL, "admin", "secret", srv.Client())
	if err != nil {
		t.Fatal(err)
	}

	if err := cl.EnsureLocalUser(t.Context(), 2, "ns-team-a", "newpw", "Viewer", true); err == nil || passwordPut {
		t.Fatalf("expected refusal on Grafana Server Admin user, err=%v passwordPut=%v", err, passwordPut)
	}

	isAdminUser = false
	failMainOrg = true
	if err := cl.EnsureLocalUser(t.Context(), 2, "ns-team-a", "newpw", "Viewer", false); err == nil {
		t.Fatal("expected error when removing user from Main Org fails")
	}

	// 3. DeleteLocalUser refuses to delete a Grafana Server Admin user.
	isAdminUser = true
	if err := cl.DeleteLocalUser(t.Context(), "ns-team-a"); err == nil {
		t.Fatal("expected DeleteLocalUser to refuse deleting Grafana Server Admin user")
	}

	// 4. NewClient reuses shared default HTTP client/transport when httpClient == nil.
	c1, err := NewClient(srv.URL, "admin", "secret", nil)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := NewClient(srv.URL, "admin", "secret", nil)
	if err != nil {
		t.Fatal(err)
	}
	if c1.httpClient != c2.httpClient || c1.httpClient.Transport != c2.httpClient.Transport {
		t.Fatal("expected NewClient(nil) to reuse shared default HTTPClient and Transport")
	}

	// 5. Paginated folder check catches stale obs-ns-* marker on page 2.
	var conflictErr *OrgUIDConflictError
	if _, err := cl.EnsureOrg(t.Context(), "ns:paginated", "new-ns-uid", false); !errors.As(err, &conflictErr) {
		t.Fatalf("expected OrgUIDConflictError across >200 folders, got %v", err)
	}
}
