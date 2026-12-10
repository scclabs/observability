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
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

func isAllowedLogsRoute(method, apiPath string) bool {
	if method != http.MethodGet && method != http.MethodPost && method != http.MethodHead {
		return false
	}
	switch apiPath {
	case "/select/logsql/query",
		"/select/logsql/hits",
		"/select/logsql/stats_query",
		"/select/logsql/stats_query_range",
		"/select/logsql/field_names",
		"/select/logsql/field_values",
		"/select/logsql/stream_field_names",
		"/select/logsql/stream_field_values",
		"/select/logsql/streams":
		return true
	}
	return false
}

func isAllowedTracesRoute(method, apiPath string) bool {
	if method != http.MethodGet && method != http.MethodHead {
		return false
	}
	switch apiPath {
	case pathAPITracesSearch,
		"/api/search/tags",
		"/api/echo":
		return true
	}
	if strings.HasPrefix(apiPath, "/api/search/tag/") && strings.HasSuffix(apiPath, "/values") {
		mid := strings.TrimSuffix(strings.TrimPrefix(apiPath, "/api/search/tag/"), "/values")
		return isValidTraceTagName(mid)
	}
	return false
}

func isValidTraceTagName(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	for i := range len(name) {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func (g *Gateway) prepareLogsUpstreamParams(r *http.Request, apiPath, ns string) (preparedUpstream, error) {
	q, form, isFormPOST, err := parseQueryAndForm(r)
	if err != nil {
		return preparedUpstream{}, err
	}

	// Strip all client-supplied extra_* and _stream_filter parameters before injecting tenant filter.
	stripLogsExtraParams(q)
	streamFilter := fmt.Sprintf(`{namespace=%q}`, ns)
	q.Set("extra_stream_filters", streamFilter)

	prep := preparedUpstream{
		apiPath:  apiPath,
		rawQuery: q.Encode(),
	}
	if isFormPOST {
		if form == nil {
			form = url.Values{}
		}
		stripLogsExtraParams(form)
		form.Set("extra_stream_filters", streamFilter)
		prep.formBody = form.Encode()
		prep.hasForm = true
	}
	return prep, nil
}

func stripLogsExtraParams(vals url.Values) {
	for k := range vals {
		if hasPrefixFold(k, "extra_") || strings.EqualFold(k, "_stream_filter") ||
			strings.EqualFold(k, "accountid") || strings.EqualFold(k, "projectid") {
			vals.Del(k)
		}
	}
}

func (g *Gateway) prepareTracesUpstreamParams(r *http.Request, apiPath, ns string) (preparedUpstream, error) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return preparedUpstream{}, &QueryError{Status: http.StatusBadRequest, Message: msgInvalidURLQuery}
	}
	if rawQ := strings.TrimSpace(q.Get("q")); rawQ != "" {
		if err := validateTraceQLQuery(rawQ); err != nil {
			return preparedUpstream{}, err
		}
		q.Set("q", fmt.Sprintf(`{ resource.k8s.namespace.name = %q } && (%s)`, ns, rawQ))
	} else if apiPath == pathAPITracesSearch {
		q.Set("q", fmt.Sprintf(`{ resource.k8s.namespace.name = %q }`, ns))
	}
	// Strip/reject any client-supplied tags containing namespace to prevent bypass.
	if tags := strings.TrimSpace(q.Get("tags")); tags != "" {
		if strings.Contains(strings.ToLower(tags), "namespace") {
			return preparedUpstream{}, &QueryError{Status: http.StatusForbidden, Message: "custom namespace tag filter is forbidden"}
		}
	}
	return preparedUpstream{
		apiPath:  apiPath,
		rawQuery: q.Encode(),
	}, nil
}

// validateTraceQLQuery performs lexical and delimiter-balance validation on user TraceQL:
// 1) Rejects any occurrence of "namespace" (quoted or unquoted) so the gateway exclusively owns namespace scoping.
// 2) Rejects unbalanced parentheses, braces, or unterminated string literals (preventing outer && (...) escape).
// 3) Rejects top-level logical OR ("||") outside grouping to prevent precedence bypass.
func validateTraceQLQuery(rawQ string) error {
	const maxTraceQLLen = 16 << 10
	if len(rawQ) > maxTraceQLLen {
		return &QueryError{Status: http.StatusBadRequest, Message: "TraceQL query exceeds maximum length"}
	}
	if strings.Contains(strings.ToLower(rawQ), "namespace") {
		return &QueryError{Status: http.StatusForbidden, Message: "custom namespace selector in TraceQL is forbidden"}
	}
	parenDepth := 0
	braceDepth := 0
	n := len(rawQ)
	for i := 0; i < n; i++ {
		c := rawQ[i]
		switch c {
		case '"', '\'':
			quote := c
			i++
			closed := false
			for i < n {
				if rawQ[i] == '\\' {
					i += 2
					continue
				}
				if rawQ[i] == quote {
					closed = true
					break
				}
				i++
			}
			if !closed {
				return &QueryError{Status: http.StatusBadRequest, Message: "unterminated string literal in TraceQL"}
			}
		case '`':
			rel := strings.IndexByte(rawQ[i+1:], '`')
			if rel < 0 {
				return &QueryError{Status: http.StatusBadRequest, Message: "unterminated raw string literal in TraceQL"}
			}
			i += rel + 1
		case '(':
			parenDepth++
		case ')':
			parenDepth--
			if parenDepth < 0 {
				return &QueryError{Status: http.StatusBadRequest, Message: "unbalanced ')' in TraceQL"}
			}
		case '{':
			braceDepth++
		case '}':
			braceDepth--
			if braceDepth < 0 {
				return &QueryError{Status: http.StatusBadRequest, Message: "unbalanced '}' in TraceQL"}
			}
		case '|':
			if parenDepth == 0 && braceDepth == 0 && i+1 < n && rawQ[i+1] == '|' {
				return &QueryError{Status: http.StatusForbidden, Message: "top-level '||' in TraceQL is forbidden"}
			}
		}
	}
	if parenDepth != 0 || braceDepth != 0 {
		return &QueryError{Status: http.StatusBadRequest, Message: "unclosed '(' or '{' in TraceQL"}
	}
	return nil
}
