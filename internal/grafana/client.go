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

// Package grafana implements a stateless, Org-isolated Grafana HTTP Admin API client.
// Every Organization-scoped call passes the explicit X-Grafana-Org-Id header and
// never mutates the admin caller's active Organization context.
package grafana

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	DatasourceUID           = "prometheus"
	DatasourceName          = "VictoriaMetrics"
	LogsDatasourceUID       = "logs"
	LogsDatasourceName      = "VictoriaLogs"
	TracesDatasourceUID     = "traces"
	TracesDatasourceName    = "Traces"
	SystemFolderUID         = "scclabs-system"
	SystemFolderTitle       = "Platform Overview"
	TenantGitOpsFolderUID   = "scclabs-tenant-gitops"
	TenantGitOpsFolderTitle = "Tenant GitOps"
	markerFolderPrefix      = "obs-ns-"
	shaTagPrefix            = "obs-sha:"
	fieldUID                = "uid"
	fieldName               = "name"
	accessProxy             = "proxy"
	headerAuthorization     = "Authorization"
)

var (
	// ErrMainOrgForbidden guards against accidentally mutating Grafana's Main Org (ID 1).
	ErrMainOrgForbidden = errors.New("grafana: refusing to operate on Main Org (orgID <= 1)")
	// ErrAdminRoleForbidden guards against granting tenant users Org Admin privileges.
	ErrAdminRoleForbidden = errors.New("grafana: tenant role must be Viewer or Editor; Admin is forbidden")

	defaultHTTPTransport = &http.Transport{
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     90 * time.Second,
	}
	defaultHTTPClient = &http.Client{
		Timeout:   15 * time.Second,
		Transport: defaultHTTPTransport,
	}
)

// OrgUIDConflictError indicates a retained Grafana Org belongs to a previous Namespace UID.
type OrgUIDConflictError struct {
	OrgName      string
	OrgID        int64
	ExistingMark string
	ExpectedMark string
}

func (e *OrgUIDConflictError) Error() string {
	return fmt.Sprintf(
		"grafana org %q (id=%d) is bound to previous namespace marker %q (current %q); "+
			"annotate MetricsTenant with obs.scclabs.dev/adopt-retained-grafana-org=true or delete the stale org",
		e.OrgName, e.OrgID, e.ExistingMark, e.ExpectedMark,
	)
}

// DashboardSpec describes a built-in JSON dashboard to synchronize into a tenant Org.
type DashboardSpec struct {
	UID     string
	RawJSON []byte
}

// Client talks to Grafana's Admin & HTTP APIs statelessly.
type Client struct {
	baseURL    string
	adminUser  string
	adminPass  string
	httpClient *http.Client
}

// NewClient constructs a stateless Grafana Admin API client.
func NewClient(baseURL, adminUser, adminPass string, httpClient *http.Client) (*Client, error) {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		return nil, errors.New("grafana: baseURL is required")
	}
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("grafana: invalid baseURL %q", base)
	}
	if strings.TrimSpace(adminUser) == "" || adminPass == "" {
		return nil, errors.New("grafana: admin credentials are required")
	}
	if httpClient == nil {
		httpClient = defaultHTTPClient
	}
	return &Client{
		baseURL:    base,
		adminUser:  adminUser,
		adminPass:  adminPass,
		httpClient: httpClient,
	}, nil
}

// EnsureOrg ensures a dedicated Grafana Organization exists for orgName and verifies
// that its Namespace UID ownership marker matches namespaceUID (unless allowAdopt is true).
func (c *Client) EnsureOrg(ctx context.Context, orgName, namespaceUID string, allowAdopt bool) (int64, error) {
	if strings.TrimSpace(orgName) == "" {
		return 0, errors.New("grafana: orgName is required")
	}
	var org struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
	}
	status, err := c.doJSON(ctx, 0, http.MethodGet, "/api/orgs/name/"+url.PathEscape(orgName), nil, &org)
	if err != nil {
		return 0, err
	}
	if status == http.StatusNotFound {
		var created struct {
			OrgID int64 `json:"orgId"`
		}
		st, createErr := c.doJSON(ctx, 0, http.MethodPost, "/api/orgs", map[string]any{fieldName: orgName}, &created)
		if createErr != nil {
			return 0, createErr
		}
		if st != http.StatusOK {
			return 0, fmt.Errorf("grafana: create org %q returned HTTP %d", orgName, st)
		}
		org.ID = created.OrgID
	} else if status != http.StatusOK {
		return 0, fmt.Errorf("grafana: lookup org %q returned HTTP %d", orgName, status)
	}

	if org.ID <= 1 {
		return 0, ErrMainOrgForbidden
	}

	if err := c.ensureNamespaceMarker(ctx, org.ID, orgName, namespaceUID, allowAdopt); err != nil {
		return 0, err
	}
	return org.ID, nil
}

func markerUIDForNamespace(namespaceUID string) string {
	var b strings.Builder
	for i := 0; i < len(namespaceUID) && b.Len() < 16; i++ {
		ch := namespaceUID[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') {
			b.WriteByte(ch)
		}
	}
	if b.Len() == 0 {
		return markerFolderPrefix + "default"
	}
	return markerFolderPrefix + strings.ToLower(b.String())
}

func (c *Client) ensureNamespaceMarker(ctx context.Context, orgID int64, orgName, namespaceUID string, allowAdopt bool) error {
	if orgID <= 1 {
		return ErrMainOrgForbidden
	}
	wantUID := markerUIDForNamespace(namespaceUID)

	const pageLimit = 200
	const maxPages = 50
	hasWant := false
	for page := 1; page <= maxPages; page++ {
		var folders []struct {
			UID   string `json:"uid"`
			Title string `json:"title"`
		}
		st, err := c.doJSON(ctx, orgID, http.MethodGet, fmt.Sprintf("/api/folders?limit=%d&page=%d", pageLimit, page), nil, &folders)
		if err != nil {
			return err
		}
		if st != http.StatusOK {
			return fmt.Errorf("grafana: list folders in org %d returned HTTP %d", orgID, st)
		}

		for _, f := range folders {
			if f.UID == wantUID {
				hasWant = true
				continue
			}
			if strings.HasPrefix(f.UID, markerFolderPrefix) {
				if !allowAdopt {
					return &OrgUIDConflictError{
						OrgName:      orgName,
						OrgID:        orgID,
						ExistingMark: f.UID,
						ExpectedMark: wantUID,
					}
				}
				delSt, delErr := c.doJSON(ctx, orgID, http.MethodDelete, "/api/folders/"+url.PathEscape(f.UID), nil, nil)
				if delErr != nil {
					return delErr
				}
				if delSt != http.StatusOK && delSt != http.StatusNotFound {
					return fmt.Errorf("grafana: delete stale marker folder %q in org %d returned HTTP %d", f.UID, orgID, delSt)
				}
			}
		}
		if len(folders) < pageLimit {
			break
		}
	}
	if hasWant {
		return nil
	}
	createSt, err := c.doJSON(ctx, orgID, http.MethodPost, "/api/folders", map[string]any{
		fieldUID: wantUID,
		"title":  "Namespace Ownership Marker (" + wantUID + ")",
	}, nil)
	if err != nil {
		return err
	}
	if createSt != http.StatusOK && createSt != http.StatusConflict {
		return fmt.Errorf("grafana: create ownership marker in org %d returned HTTP %d", orgID, createSt)
	}
	return nil
}

// EnsurePrometheusDataSource idempotently creates or updates the locked, read-only
// Prometheus datasource pointing to observability-gateway for orgID.
func (c *Client) EnsurePrometheusDataSource(ctx context.Context, orgID int64, metricsURL, bearerToken string) error {
	if orgID <= 1 {
		return ErrMainOrgForbidden
	}
	sum := sha256.Sum256([]byte(bearerToken))
	tokenFP := hex.EncodeToString(sum[:8])

	payload := map[string]any{
		fieldUID:    DatasourceUID,
		fieldName:   DatasourceName,
		"type":      "prometheus",
		"access":    accessProxy,
		"url":       metricsURL,
		"isDefault": true,
		"editable":  false,
		"jsonData": map[string]any{
			"httpMethod":      "POST",
			"manageAlerts":    false,
			"timeInterval":    "15s",
			"httpHeaderName1": headerAuthorization,
			"obsTokenHash":    tokenFP,
		},
		"secureJsonData": map[string]any{
			"httpHeaderValue1": "Bearer " + bearerToken,
		},
	}

	var existing struct {
		ID        int64          `json:"id"`
		Type      string         `json:"type"`
		URL       string         `json:"url"`
		Access    string         `json:"access"`
		IsDefault bool           `json:"isDefault"`
		ReadOnly  bool           `json:"readOnly"`
		JSONData  map[string]any `json:"jsonData"`
	}
	st, err := c.doJSON(ctx, orgID, http.MethodGet, "/api/datasources/uid/"+DatasourceUID, nil, &existing)
	if err != nil {
		return err
	}
	if st == http.StatusNotFound {
		postSt, postErr := c.doJSON(ctx, orgID, http.MethodPost, "/api/datasources", payload, nil)
		if postErr != nil {
			return postErr
		}
		if postSt != http.StatusOK {
			return fmt.Errorf("grafana: create datasource in org %d returned HTTP %d", orgID, postSt)
		}
		return nil
	}
	if st != http.StatusOK {
		return fmt.Errorf("grafana: get datasource in org %d returned HTTP %d", orgID, st)
	}

	manageAlerts, hasManageAlerts := existing.JSONData["manageAlerts"].(bool)
	if (existing.Type == "" || existing.Type == "prometheus") &&
		existing.URL == metricsURL &&
		existing.Access == accessProxy &&
		existing.IsDefault &&
		existing.ReadOnly &&
		existing.JSONData["httpMethod"] == "POST" &&
		hasManageAlerts && !manageAlerts &&
		existing.JSONData["httpHeaderName1"] == headerAuthorization &&
		existing.JSONData["obsTokenHash"] == tokenFP {
		return nil
	}

	putSt, err := c.doJSON(ctx, orgID, http.MethodPut, "/api/datasources/uid/"+DatasourceUID, payload, nil)
	if err != nil {
		return err
	}
	if putSt != http.StatusOK {
		return fmt.Errorf("grafana: update datasource in org %d returned HTTP %d", orgID, putSt)
	}
	return nil
}

// EnsureDashboards synchronizes built-in dashboards into the Platform Overview folder,
// skipping dashboards whose SHA-256 content tag has not changed.
func (c *Client) EnsureDashboards(ctx context.Context, orgID int64, dashboards []DashboardSpec) error {
	return c.EnsureDashboardsInFolder(ctx, orgID, SystemFolderUID, SystemFolderTitle, dashboards)
}

// EnsureDashboardsInFolder synchronizes dashboards into a specific folder inside orgID.
func (c *Client) EnsureDashboardsInFolder(ctx context.Context, orgID int64, folderUID, folderTitle string, dashboards []DashboardSpec) error {
	if orgID <= 1 {
		return ErrMainOrgForbidden
	}
	if len(dashboards) == 0 {
		return nil
	}

	folderSt, err := c.doJSON(ctx, orgID, http.MethodGet, "/api/folders/"+url.PathEscape(folderUID), nil, nil)
	if err != nil {
		return err
	}
	if folderSt == http.StatusNotFound {
		crSt, crErr := c.doJSON(ctx, orgID, http.MethodPost, "/api/folders", map[string]any{
			fieldUID: folderUID,
			"title":  folderTitle,
		}, nil)
		if crErr != nil {
			return crErr
		}
		if crSt != http.StatusOK && crSt != http.StatusConflict {
			return fmt.Errorf("grafana: create folder %q in org %d returned HTTP %d", folderUID, orgID, crSt)
		}
	}

	for _, d := range dashboards {
		if err := c.ensureOneDashboard(ctx, orgID, folderUID, d); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) ensureOneDashboard(ctx context.Context, orgID int64, folderUID string, d DashboardSpec) error {
	var model map[string]any
	if err := json.Unmarshal(d.RawJSON, &model); err != nil {
		return fmt.Errorf("grafana: invalid dashboard JSON %q: %w", d.UID, err)
	}
	uid := d.UID
	if uid == "" {
		if s, ok := model[fieldUID].(string); ok {
			uid = s
		}
	}
	if uid == "" {
		return errors.New("grafana: dashboard uid is required")
	}

	sum := sha256.Sum256(d.RawJSON)
	shaTag := shaTagPrefix + hex.EncodeToString(sum[:6])

	var existing struct {
		Dashboard struct {
			Tags []string `json:"tags"`
		} `json:"dashboard"`
	}
	st, err := c.doJSON(ctx, orgID, http.MethodGet, "/api/dashboards/uid/"+url.PathEscape(uid), nil, &existing)
	if err != nil {
		return err
	}
	if st == http.StatusOK && slices.Contains(existing.Dashboard.Tags, shaTag) {
		return nil
	}

	delete(model, "id")
	model[fieldUID] = uid
	var tags []string
	if rawTags, ok := model["tags"].([]any); ok {
		for _, rt := range rawTags {
			if ts, isStr := rt.(string); isStr && !strings.HasPrefix(ts, shaTagPrefix) {
				tags = append(tags, ts)
			}
		}
	}
	tags = append(tags, shaTag)
	model["tags"] = tags

	upSt, err := c.doJSON(ctx, orgID, http.MethodPost, "/api/dashboards/db", map[string]any{
		"dashboard": model,
		"folderUid": folderUID,
		"overwrite": true,
	}, nil)
	if err != nil {
		return err
	}
	if upSt != http.StatusOK {
		return fmt.Errorf("grafana: upsert dashboard %q in org %d returned HTTP %d", uid, orgID, upSt)
	}
	return nil
}

// ValidateTenantDashboardJSON verifies that a tenant-supplied GitOps dashboard JSON
// only references approved locked datasource UIDs (e.g. "prometheus", "logs", "traces").
func ValidateTenantDashboardJSON(raw []byte, allowedUIDs []string) error {
	var model map[string]any
	if err := json.Unmarshal(raw, &model); err != nil {
		return fmt.Errorf("invalid dashboard JSON: %w", err)
	}
	allowed := make(map[string]struct{}, len(allowedUIDs)+2)
	allowed[""] = struct{}{}
	allowed["-- Grafana --"] = struct{}{}
	for _, u := range allowedUIDs {
		allowed[u] = struct{}{}
	}
	return walkDashboardDatasources(model, allowed)
}

func walkDashboardDatasources(node any, allowed map[string]struct{}) error {
	switch v := node.(type) {
	case map[string]any:
		if ds, exists := v["datasource"]; exists {
			if err := checkDatasourceRef(ds, allowed); err != nil {
				return err
			}
		}
		for _, child := range v {
			if err := walkDashboardDatasources(child, allowed); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range v {
			if err := walkDashboardDatasources(item, allowed); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkDatasourceRef(ds any, allowed map[string]struct{}) error {
	switch ref := ds.(type) {
	case nil:
		return nil
	case string:
		// Template variables (e.g. "$datasource") or allowed UID/names are permitted.
		if strings.HasPrefix(ref, "$") {
			return nil
		}
		if _, ok := allowed[ref]; !ok {
			return fmt.Errorf("dashboard references disallowed datasource %q", ref)
		}
	case map[string]any:
		if _, hasURL := ref["url"]; hasURL {
			return errors.New("dashboard datasource object must not specify inline url")
		}
		if uid, ok := ref[fieldUID].(string); ok && !strings.HasPrefix(uid, "$") {
			if _, ok := allowed[uid]; !ok {
				return fmt.Errorf("dashboard references disallowed datasource uid %q", uid)
			}
		}
	}
	return nil
}

// EnsureOrgPreferences idempotently sets optional homeDashboardUID and timezone for orgID.
func (c *Client) EnsureOrgPreferences(ctx context.Context, orgID int64, homeDashboardUID, timezone string) error {
	if orgID <= 1 {
		return ErrMainOrgForbidden
	}
	homeDashboardUID = strings.TrimSpace(homeDashboardUID)
	timezone = strings.TrimSpace(timezone)
	if homeDashboardUID == "" && timezone == "" {
		return nil
	}
	payload := map[string]any{}
	if homeDashboardUID != "" {
		payload["homeDashboardUID"] = homeDashboardUID
	}
	if timezone != "" {
		payload["timezone"] = timezone
	}
	st, err := c.doJSON(ctx, orgID, http.MethodPut, "/api/org/preferences", payload, nil)
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("grafana: update org preferences in org %d returned HTTP %d", orgID, st)
	}
	return nil
}

// EnsureExtraDataSource idempotently creates or updates an additional locked read-only
// datasource (e.g. Logs or Traces) pointing back to observability-gateway.
func (c *Client) EnsureExtraDataSource(ctx context.Context, orgID int64, uid, name, dsType, dsURL, bearerToken string) error {
	if orgID <= 1 {
		return ErrMainOrgForbidden
	}
	sum := sha256.Sum256([]byte(bearerToken))
	tokenFP := hex.EncodeToString(sum[:8])

	payload := map[string]any{
		fieldUID:    uid,
		fieldName:   name,
		"type":      dsType,
		"access":    accessProxy,
		"url":       dsURL,
		"isDefault": false,
		"editable":  false,
		"jsonData": map[string]any{
			"httpHeaderName1": headerAuthorization,
			"obsTokenHash":    tokenFP,
		},
		"secureJsonData": map[string]any{
			"httpHeaderValue1": "Bearer " + bearerToken,
		},
	}

	var existing struct {
		Type     string         `json:"type"`
		URL      string         `json:"url"`
		Access   string         `json:"access"`
		ReadOnly bool           `json:"readOnly"`
		JSONData map[string]any `json:"jsonData"`
	}
	st, err := c.doJSON(ctx, orgID, http.MethodGet, "/api/datasources/uid/"+url.PathEscape(uid), nil, &existing)
	if err != nil {
		return err
	}
	if st == http.StatusNotFound {
		postSt, postErr := c.doJSON(ctx, orgID, http.MethodPost, "/api/datasources", payload, nil)
		if postErr != nil {
			return postErr
		}
		if postSt != http.StatusOK {
			return fmt.Errorf("grafana: create extra datasource %q in org %d returned HTTP %d", uid, orgID, postSt)
		}
		return nil
	}
	if st != http.StatusOK {
		return fmt.Errorf("grafana: get extra datasource %q in org %d returned HTTP %d", uid, orgID, st)
	}
	if existing.Type == dsType && existing.URL == dsURL && existing.Access == accessProxy && existing.ReadOnly &&
		existing.JSONData["httpHeaderName1"] == headerAuthorization && existing.JSONData["obsTokenHash"] == tokenFP {
		return nil
	}
	putSt, err := c.doJSON(ctx, orgID, http.MethodPut, "/api/datasources/uid/"+url.PathEscape(uid), payload, nil)
	if err != nil {
		return err
	}
	if putSt != http.StatusOK {
		return fmt.Errorf("grafana: update extra datasource %q in org %d returned HTTP %d", uid, orgID, putSt)
	}
	return nil
}

// EnsureLocalUser creates or updates a dedicated local Grafana user bound exclusively
// to orgID with role Viewer or Editor (never Admin).
func (c *Client) EnsureLocalUser(ctx context.Context, orgID int64, login, password, role string, syncPassword bool) error {
	if orgID <= 1 {
		return ErrMainOrgForbidden
	}
	if role != "Viewer" && role != "Editor" {
		return ErrAdminRoleForbidden
	}

	var user struct {
		ID             int64 `json:"id"`
		IsGrafanaAdmin bool  `json:"isGrafanaAdmin"`
	}
	st, err := c.doJSON(ctx, 0, http.MethodGet, "/api/users/lookup?loginOrEmail="+url.QueryEscape(login), nil, &user)
	if err != nil {
		return err
	}
	switch st {
	case http.StatusNotFound:
		var created struct {
			ID int64 `json:"id"`
		}
		crSt, crErr := c.doJSON(ctx, 0, http.MethodPost, "/api/admin/users", map[string]any{
			fieldName:  login,
			"login":    login,
			"email":    login + "@observability.local",
			"password": password,
		}, &created)
		if crErr != nil {
			return crErr
		}
		if crSt != http.StatusOK {
			return fmt.Errorf("grafana: create local user %q returned HTTP %d", login, crSt)
		}
		user.ID = created.ID
	case http.StatusOK:
		if user.IsGrafanaAdmin {
			return fmt.Errorf("grafana: refusing to manage Grafana Server Admin user %q", login)
		}
		if syncPassword {
			pwSt, pwErr := c.doJSON(ctx, 0, http.MethodPut, fmt.Sprintf("/api/admin/users/%d/password", user.ID), map[string]any{
				"password": password,
			}, nil)
			if pwErr != nil {
				return pwErr
			}
			if pwSt != http.StatusOK {
				return fmt.Errorf("grafana: update password for %q returned HTTP %d", login, pwSt)
			}
		}
	default:
		return fmt.Errorf("grafana: lookup user %q returned HTTP %d", login, st)
	}

	var members []struct {
		UserID int64  `json:"userId"`
		Login  string `json:"login"`
		Role   string `json:"role"`
	}
	memSt, err := c.doJSON(ctx, 0, http.MethodGet, fmt.Sprintf("/api/orgs/%d/users", orgID), nil, &members)
	if err != nil {
		return err
	}
	if memSt != http.StatusOK {
		return fmt.Errorf("grafana: list users in org %d returned HTTP %d", orgID, memSt)
	}

	foundRole := ""
	for _, m := range members {
		if m.UserID == user.ID || m.Login == login {
			foundRole = m.Role
			break
		}
	}
	switch {
	case foundRole == "":
		addSt, addErr := c.doJSON(ctx, 0, http.MethodPost, fmt.Sprintf("/api/orgs/%d/users", orgID), map[string]any{
			"loginOrEmail": login,
			"role":         role,
		}, nil)
		if addErr != nil {
			return addErr
		}
		if addSt != http.StatusOK && addSt != http.StatusConflict {
			return fmt.Errorf("grafana: add user %q to org %d returned HTTP %d", login, orgID, addSt)
		}
	case foundRole != role:
		patchSt, patchErr := c.doJSON(ctx, 0, http.MethodPatch, fmt.Sprintf("/api/orgs/%d/users/%d", orgID, user.ID), map[string]any{
			"role": role,
		}, nil)
		if patchErr != nil {
			return patchErr
		}
		if patchSt != http.StatusOK {
			return fmt.Errorf("grafana: update role for %q in org %d returned HTTP %d", login, orgID, patchSt)
		}
	}

	// Remove default Main Org (ID 1) membership after binding to the tenant Org.
	rmSt, rmErr := c.doJSON(ctx, 0, http.MethodDelete, fmt.Sprintf("/api/orgs/1/users/%d", user.ID), nil, nil)
	if rmErr != nil {
		return rmErr
	}
	if rmSt != http.StatusOK && rmSt != http.StatusNotFound {
		return fmt.Errorf("grafana: remove user %q from Main Org returned HTTP %d", login, rmSt)
	}
	_, _ = c.doJSON(ctx, 0, http.MethodPost, fmt.Sprintf("/api/users/%d/using/%d", user.ID, orgID), nil, nil)
	return nil
}

// DeleteLocalUser deletes the local Grafana user if present.
func (c *Client) DeleteLocalUser(ctx context.Context, login string) error {
	if strings.TrimSpace(login) == "" {
		return nil
	}
	var user struct {
		ID             int64 `json:"id"`
		IsGrafanaAdmin bool  `json:"isGrafanaAdmin"`
	}
	st, err := c.doJSON(ctx, 0, http.MethodGet, "/api/users/lookup?loginOrEmail="+url.QueryEscape(login), nil, &user)
	if err != nil || st == http.StatusNotFound {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("grafana: lookup user %q for deletion returned HTTP %d", login, st)
	}
	if user.IsGrafanaAdmin {
		return fmt.Errorf("grafana: refusing to delete Grafana Server Admin user %q", login)
	}
	delSt, err := c.doJSON(ctx, 0, http.MethodDelete, fmt.Sprintf("/api/admin/users/%d", user.ID), nil, nil)
	if err != nil || delSt == http.StatusNotFound || delSt == http.StatusOK {
		return err
	}
	return fmt.Errorf("grafana: delete user %q returned HTTP %d", login, delSt)
}

// CleanupOrg revokes tenant access on deletion: deletes any local user, and either
// deletes the Organization (deleteOrg=true) or deletes only the Prometheus datasource
// while retaining custom dashboards (deleteOrg=false, Retain mode).
func (c *Client) CleanupOrg(ctx context.Context, orgName, localLogin string, deleteOrg bool) error {
	if err := c.DeleteLocalUser(ctx, localLogin); err != nil {
		return err
	}
	var org struct {
		ID int64 `json:"id"`
	}
	st, err := c.doJSON(ctx, 0, http.MethodGet, "/api/orgs/name/"+url.PathEscape(orgName), nil, &org)
	if err != nil || st == http.StatusNotFound {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("grafana: lookup org %q for cleanup returned HTTP %d", orgName, st)
	}
	if org.ID <= 1 {
		return ErrMainOrgForbidden
	}

	if deleteOrg {
		delSt, delErr := c.doJSON(ctx, 0, http.MethodDelete, fmt.Sprintf("/api/orgs/%d", org.ID), nil, nil)
		if delErr != nil || delSt == http.StatusNotFound || delSt == http.StatusOK {
			return delErr
		}
		return fmt.Errorf("grafana: delete org %d returned HTTP %d", org.ID, delSt)
	}

	dsSt, err := c.doJSON(ctx, org.ID, http.MethodDelete, "/api/datasources/uid/"+DatasourceUID, nil, nil)
	if err != nil || dsSt == http.StatusNotFound || dsSt == http.StatusOK {
		return err
	}
	return fmt.Errorf("grafana: revoke datasource in org %d returned HTTP %d", org.ID, dsSt)
}

func (c *Client) doJSON(ctx context.Context, orgID int64, method, path string, reqBody, respOut any) (int, error) {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return 0, fmt.Errorf("grafana: marshal request: %w", err)
		}
		bodyReader = bytes.NewReader(raw)
	} else {
		bodyReader = http.NoBody
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return 0, err
	}
	req.SetBasicAuth(c.adminUser, c.adminPass)
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if orgID > 0 {
		req.Header.Set("X-Grafana-Org-Id", strconv.FormatInt(orgID, 10))
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, fmt.Errorf("grafana %s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return 0, fmt.Errorf("grafana read response %s %s: %w", method, path, err)
	}
	if respOut != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 && len(rawResp) > 0 {
		if err := json.Unmarshal(rawResp, respOut); err != nil {
			return resp.StatusCode, fmt.Errorf("grafana decode %s %s: %w", method, path, err)
		}
	}
	return resp.StatusCode, nil
}
