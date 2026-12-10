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
	"io"
	"mime"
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
	case "/api/search",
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
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return preparedUpstream{}, &QueryError{Status: http.StatusBadRequest, Message: msgInvalidURLQuery}
	}
	var form url.Values
	isFormPOST := false
	if r.Method == http.MethodPost {
		ct := strings.TrimSpace(r.Header.Get("Content-Type"))
		if ct != "" {
			mediaType, _, mimeErr := mime.ParseMediaType(ct)
			if mimeErr != nil || mediaType != "application/x-www-form-urlencoded" {
				return preparedUpstream{}, &QueryError{Status: http.StatusBadRequest, Message: msgPostMustBeForm}
			}
			isFormPOST = true
		}
		if isFormPOST && r.Body != nil {
			rawBody, readErr := io.ReadAll(io.LimitReader(r.Body, maxFormBodyBytes+1))
			if readErr != nil {
				return preparedUpstream{}, fmt.Errorf("read request body: %w", readErr)
			}
			if len(rawBody) > maxFormBodyBytes {
				return preparedUpstream{}, &QueryError{Status: http.StatusBadRequest, Message: "request body exceeds 1 MiB limit"}
			}
			parsed, parseErr := url.ParseQuery(string(rawBody))
			if parseErr != nil {
				return preparedUpstream{}, &QueryError{Status: http.StatusBadRequest, Message: "invalid form body parameters"}
			}
			form = parsed
		}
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
		if hasPrefixFold(k, "extra_") || strings.EqualFold(k, "_stream_filter") {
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
		// Reject any explicit cross-namespace TraceQL filter attempt and wrap with namespace scope.
		lower := strings.ToLower(rawQ)
		if strings.Contains(lower, "namespace") && !strings.Contains(rawQ, fmt.Sprintf(`"%s"`, ns)) {
			return preparedUpstream{}, &QueryError{Status: http.StatusForbidden, Message: "cross-namespace TraceQL selector is forbidden"}
		}
		q.Set("q", fmt.Sprintf(`{ resource.k8s.namespace.name = %q } && (%s)`, ns, rawQ))
	} else if apiPath == "/api/search" {
		q.Set("q", fmt.Sprintf(`{ resource.k8s.namespace.name = %q }`, ns))
	}
	// Strip any client-supplied tags containing k8s.namespace.name or namespace to avoid bypass.
	if tags := strings.TrimSpace(q.Get("tags")); tags != "" {
		lower := strings.ToLower(tags)
		if strings.Contains(lower, "namespace") {
			return preparedUpstream{}, &QueryError{Status: http.StatusForbidden, Message: "custom namespace tag filter is forbidden"}
		}
	}
	return preparedUpstream{
		apiPath:  apiPath,
		rawQuery: q.Encode(),
	}, nil
}
