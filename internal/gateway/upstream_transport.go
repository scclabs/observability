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
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// UpstreamTLSAuthConfig configures optional file-mounted TLS and auth credentials
// for upstream VictoriaMetrics/Logs/Traces connections without granting the gateway
// any Kubernetes Secret RBAC permissions.
type UpstreamTLSAuthConfig struct {
	BearerTokenFile string
	BasicAuthFile   string // Format: "username:password"
	CAFile          string
	ClientCertFile  string
	ClientKeyFile   string
}

// NewUpstreamTransport builds an HTTP RoundTripper with optional TLS CA/mTLS
// and periodically reloaded file-based Bearer/Basic authentication.
func NewUpstreamTransport(cfg UpstreamTLSAuthConfig) (http.RoundTripper, error) {
	if cfg.BearerTokenFile != "" && cfg.BasicAuthFile != "" {
		return nil, errors.New("gateway: cannot set both upstream bearer token file and basic auth file")
	}

	var tlsCfg *tls.Config
	if cfg.CAFile != "" || cfg.ClientCertFile != "" || cfg.ClientKeyFile != "" {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
		if cfg.CAFile != "" {
			pemBytes, err := os.ReadFile(cfg.CAFile)
			if err != nil {
				return nil, fmt.Errorf("gateway: read upstream CA file: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pemBytes) {
				return nil, errors.New("gateway: upstream CA file contains no valid PEM certificates")
			}
			tlsCfg.RootCAs = pool
		}
		if cfg.ClientCertFile != "" || cfg.ClientKeyFile != "" {
			if cfg.ClientCertFile == "" || cfg.ClientKeyFile == "" {
				return nil, errors.New("gateway: both client cert and key files are required for mTLS")
			}
			cert, err := tls.LoadX509KeyPair(cfg.ClientCertFile, cfg.ClientKeyFile)
			if err != nil {
				return nil, fmt.Errorf("gateway: load upstream mTLS keypair: %w", err)
			}
			tlsCfg.Certificates = []tls.Certificate{cert}
		}
	}

	base := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   256,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig:       tlsCfg,
	}

	if cfg.BearerTokenFile == "" && cfg.BasicAuthFile == "" {
		return base, nil
	}

	rt := &fileAuthRoundTripper{
		base:       base,
		bearerFile: cfg.BearerTokenFile,
		basicFile:  cfg.BasicAuthFile,
		reloadTTL:  30 * time.Second,
	}
	if _, err := rt.loadHeader(); err != nil {
		return nil, err
	}
	return rt, nil
}

type fileAuthRoundTripper struct {
	base       http.RoundTripper
	bearerFile string
	basicFile  string
	reloadTTL  time.Duration

	mu         sync.RWMutex
	cachedAuth string
	loadedAt   time.Time
}

func (f *fileAuthRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	authVal, err := f.authHeader()
	if err != nil {
		return nil, err
	}
	clone := req.Clone(req.Context())
	if authVal != "" {
		clone.Header.Set("Authorization", authVal)
	}
	return f.base.RoundTrip(clone)
}

func (f *fileAuthRoundTripper) authHeader() (string, error) {
	now := time.Now()
	f.mu.RLock()
	if !f.loadedAt.IsZero() && now.Sub(f.loadedAt) < f.reloadTTL {
		val := f.cachedAuth
		f.mu.RUnlock()
		return val, nil
	}
	f.mu.RUnlock()
	return f.loadHeader()
}

func (f *fileAuthRoundTripper) loadHeader() (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.bearerFile != "" {
		raw, err := os.ReadFile(f.bearerFile)
		if err != nil {
			return "", fmt.Errorf("gateway: read upstream bearer token file: %w", err)
		}
		tok := strings.TrimSpace(string(raw))
		if tok == "" {
			return "", errors.New("gateway: upstream bearer token file is empty")
		}
		f.cachedAuth = "Bearer " + tok
		f.loadedAt = time.Now()
		return f.cachedAuth, nil
	}
	raw, err := os.ReadFile(f.basicFile)
	if err != nil {
		return "", fmt.Errorf("gateway: read upstream basic auth file: %w", err)
	}
	line := strings.TrimSpace(string(raw))
	user, pass, ok := strings.Cut(line, ":")
	if !ok || user == "" {
		return "", errors.New("gateway: upstream basic auth file must be formatted as username:password")
	}
	f.cachedAuth = "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
	f.loadedAt = time.Now()
	return f.cachedAuth, nil
}
