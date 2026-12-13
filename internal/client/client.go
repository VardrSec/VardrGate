package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/VardrSec/vardrgate/internal/model"
	"github.com/VardrSec/vardrgate/internal/requestguard"
	"github.com/VardrSec/vardrgate/internal/responsebudget"
	"github.com/VardrSec/vardrgate/internal/urlcheck"
)

const (
	defaultTimeout      = 30 * time.Second
	defaultMaxBodyBytes = 5 * 1024 * 1024 // 5 MB
)

var errAddressBlocked = errors.New("target address blocked")

// Config controls client behavior. Zero values use safe defaults.
type Config struct {
	Timeout             time.Duration
	MaxBodyBytes        int64
	AllowPrivateTargets bool                // permit loopback and private-network targets
	RequestGuard        *requestguard.Guard // explicit NM-1 fixed-request projection only
}

// Client executes HTTP requests on behalf of an identity.
// It never logs or exposes raw credential values.
type Client struct {
	http *http.Client
	cfg  Config
}

// New returns a Client with safe defaults:
// private and loopback targets blocked, 30 s timeout, 5 MB body limit.
func New(httpClient *http.Client) *Client {
	return NewWithConfig(httpClient, Config{})
}

// NewWithConfig returns a Client with the provided config.
// Zero-value fields use safe defaults.
//
// When httpClient is nil a default http.Client is constructed with a custom
// DialContext that resolves hostnames and validates every candidate address
// against the blocking policy at connect time. This prevents DNS rebinding:
// the IP used for the connection is the same one that was validated, with no
// second resolution between check and dial.
func NewWithConfig(httpClient *http.Client, cfg Config) *Client {
	if cfg.Timeout == 0 {
		cfg.Timeout = defaultTimeout
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = defaultMaxBodyBytes
	}
	cfg.MaxBodyBytes = min(cfg.MaxBodyBytes, responsebudget.CaseBytes)
	if httpClient == nil {
		httpClient = buildHTTPClient(cfg.AllowPrivateTargets)
	}
	return &Client{http: httpClient, cfg: cfg}
}

// buildHTTPClient constructs an http.Client whose DialContext resolves
// hostnames and validates every candidate IP before opening a connection.
// Dialing uses the pre-validated IP directly so no second DNS resolution occurs.
func buildHTTPClient(allowPrivate bool) *http.Client {
	dialer := &net.Dialer{}
	transport := &http.Transport{
		MaxResponseHeaderBytes: 64 << 10,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("split host/port %q: %w", addr, err)
			}

			addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, fmt.Errorf("cannot resolve %q: %w", host, err)
			}
			if len(addrs) == 0 {
				return nil, fmt.Errorf("host %q resolved to no addresses", host)
			}

			var selected net.IP
			for _, a := range addrs {
				err := urlcheck.CheckIP(a.IP, allowPrivate)
				if errors.Is(err, urlcheck.ErrUnclassifiedIPv6) {
					continue
				}
				if err != nil {
					return nil, errAddressBlocked
				}
				if selected == nil {
					selected = a.IP
				}
			}
			if selected == nil {
				return nil, errAddressBlocked
			}

			// Dial the first validated address directly — no re-resolution.
			return dialer.DialContext(ctx, network, net.JoinHostPort(selected.String(), port))
		},
	}
	return &http.Client{
		// Do not follow redirects; authorization tests must observe the
		// raw decision, not the post-redirect destination.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: transport,
	}
}

// Execute performs the request described by tmpl for the given identity.
// All errors are captured inside the result so the engine can continue
// with remaining identities.
func (c *Client) Execute(ctx context.Context, identity model.Identity, tmpl model.RequestTemplate) model.ExecutionResult {
	result := model.ExecutionResult{IdentityID: identity.ID}
	maximum, consume := responsebudget.Limit(ctx, c.cfg.MaxBodyBytes)
	var received int
	defer func() { consume(received) }()
	if maximum <= 0 {
		result.Error = "aggregate response budget exhausted"
		result.ErrorKind = model.ErrorKindBodySizeExceeded
		result.ObservedOutcome = model.OutcomeError
		return result
	}
	if c.cfg.RequestGuard != nil {
		if err := c.cfg.RequestGuard.Allow(ctx, identity, tmpl); err != nil {
			result.Error = "authorization request projection denied"
			result.ErrorKind = model.ErrorKindURLValidation
			result.ObservedOutcome = model.OutcomeError
			return result
		}
	}

	// Pre-flight: validate scheme and literal IPs before spending the timeout budget.
	// Hostname-based targets are validated at connect time by the DialContext.
	if err := urlcheck.Check(ctx, tmpl.URL, c.cfg.AllowPrivateTargets); err != nil {
		result.Error = err.Error()
		result.ErrorKind = model.ErrorKindURLValidation
		result.ObservedOutcome = model.OutcomeError
		return result
	}

	reqCtx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()

	req, err := c.buildRequest(reqCtx, identity, tmpl)
	if err != nil {
		result.Error = "could not build HTTP request"
		result.ErrorKind = model.ErrorKindBuildRequest
		result.ObservedOutcome = model.OutcomeError
		return result
	}

	start := time.Now()
	resp, err := c.http.Do(req)
	result.DurationMS = time.Since(start).Milliseconds()

	if err != nil {
		result.Error = requestFailure(err)
		result.ErrorKind = model.ErrorKindNetwork
		result.ObservedOutcome = model.OutcomeError
		return result
	}
	defer resp.Body.Close()

	lr := io.LimitReader(resp.Body, maximum+1)
	body, err := io.ReadAll(lr)
	received = len(body)
	if err != nil {
		result.Error = "could not read response body"
		result.ErrorKind = model.ErrorKindBodyRead
		result.ObservedOutcome = model.OutcomeError
		return result
	}
	if int64(len(body)) > maximum {
		result.Error = fmt.Sprintf("response body exceeded maximum of %d bytes", maximum)
		result.ErrorKind = model.ErrorKindBodySizeExceeded
		result.ObservedOutcome = model.OutcomeError
		return result
	}

	result.StatusCode = resp.StatusCode
	result.ObservedOutcome = model.ClassifyOutcome(resp.StatusCode, false)
	result.Body = body
	result.Headers = selectedHeaders(resp.Header)
	return result
}

// Transport errors can contain the full URL and arbitrary text from a transport.
// Only persist diagnostics derived from recognized error types.
func requestFailure(err error) string {
	var dnsErr *net.DNSError
	var netErr net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return "HTTP request canceled"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return "HTTP request timed out"
	case errors.As(err, &dnsErr):
		return "could not resolve target hostname"
	case errors.Is(err, errAddressBlocked):
		return errAddressBlocked.Error()
	default:
		return "HTTP request failed before a response was received"
	}
}

// buildRequest constructs an *http.Request with credentials applied.
// ctx must already carry the per-request timeout.
func (c *Client) buildRequest(ctx context.Context, identity model.Identity, tmpl model.RequestTemplate) (*http.Request, error) {
	var body io.Reader
	if len(tmpl.Body) > 0 {
		body = bytes.NewReader(tmpl.Body)
	}

	req, err := http.NewRequestWithContext(ctx, tmpl.Method, tmpl.URL, body)
	if err != nil {
		return nil, err
	}

	for k, v := range tmpl.Headers {
		req.Header.Set(k, v)
	}

	if len(tmpl.QueryParams) > 0 {
		q := req.URL.Query()
		for k, v := range tmpl.QueryParams {
			q.Set(k, v)
		}
		req.URL.RawQuery = q.Encode()
	}

	applyCredential(req, identity.Credential)

	if body != nil && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}

	return req, nil
}

// applyCredential attaches the credential to the request without logging its value.
func applyCredential(req *http.Request, cred model.Credential) {
	switch cred.Type {
	case model.CredentialTypeBearer:
		req.Header.Set("Authorization", "Bearer "+cred.Value)
	case model.CredentialTypeAPIKeyHeader:
		header := cred.Header
		if header == "" {
			header = "X-API-Key"
		}
		req.Header.Set(header, cred.Value)
	case model.CredentialTypeStaticHeader:
		if cred.Header != "" {
			req.Header.Set(cred.Header, cred.Value)
		}
	}
}

// selectedHeaders captures a small set of security-relevant response headers.
func selectedHeaders(h http.Header) map[string]string {
	keys := []string{
		"Content-Type",
		"WWW-Authenticate",
		"X-Request-Id",
		"X-RateLimit-Remaining",
		"Access-Control-Allow-Origin",
		"Access-Control-Allow-Credentials",
	}
	out := make(map[string]string, len(keys))
	for _, k := range keys {
		if v := h.Get(k); v != "" {
			out[k] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// Redact returns a copy of the credential with its value replaced by a
// placeholder. Use this when the credential must appear in logs or errors.
func Redact(cred model.Credential) model.Credential {
	c := cred
	if c.Value != "" {
		c.Value = "[REDACTED]"
	}
	return c
}
