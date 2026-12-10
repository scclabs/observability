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

package promqlguard

import (
	"errors"
	"net/http"
	"testing"
)

func TestEnforceNamespaces(t *testing.T) {
	t.Run("injects anchored regex for multiple namespaces", func(t *testing.T) {
		got, err := EnforceNamespaces(`sum(rate(http_requests_total[5m]))`, []string{"team-b", "team-a"})
		if err != nil {
			t.Fatalf("EnforceNamespaces failed: %v", err)
		}
		want := `sum(rate(http_requests_total{namespace=~"^(team-a|team-b)$"}[5m]))`
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("preserves exact allowed namespace matcher", func(t *testing.T) {
		got, err := EnforceNamespaces(`up{namespace="team-a"}`, []string{"team-a", "team-b"})
		if err != nil {
			t.Fatalf("EnforceNamespaces failed: %v", err)
		}
		if got != `up{namespace="team-a"}` {
			t.Fatalf("got %q", got)
		}
	})

	t.Run("rejects disallowed namespace", func(t *testing.T) {
		_, err := EnforceNamespaces(`up{namespace="kube-system"}`, []string{"team-a", "team-b"})
		var qe *QueryError
		if !errors.As(err, &qe) || qe.Status != http.StatusForbidden {
			t.Fatalf("expected 403 QueryError, got %v", err)
		}
	})

	t.Run("rejects wildcard regex even in multi-ns view", func(t *testing.T) {
		_, err := EnforceNamespaces(`up{namespace=~".*"}`, []string{"team-a", "team-b"})
		var qe *QueryError
		if !errors.As(err, &qe) || qe.Status != http.StatusForbidden {
			t.Fatalf("expected 403 QueryError, got %v", err)
		}
	})

	t.Run("rejects empty namespace list fail-closed", func(t *testing.T) {
		_, err := EnforceNamespaces(`up`, nil)
		var qe *QueryError
		if !errors.As(err, &qe) || qe.Status != http.StatusForbidden {
			t.Fatalf("expected 403 QueryError, got %v", err)
		}
	})
}

func FuzzEnforceTenant(f *testing.F) {
	f.Add(`up`)
	f.Add(`sum(rate(http_requests_total{pod="a"}[5m]))`)
	f.Add(`up{namespace="kube-system"}`)
	f.Add(`with (x = up) x + down`)
	f.Fuzz(func(t *testing.T, expr string) {
		_, _ = EnforceTenant(expr, "team-a")
	})
}
