// Package intyga is the Go client for Intyga. The primitive is uniform: request a challenge → a human
// approves with a passkey or security key → poll until resolved. It works for AI agents, humans, and
// any backend service; the only difference is which API key/token you hold.
//
// Offline receipt verification lives in the standalone github.com/intyga-dev/sdk-go/v2/verify package;
// this client returns its ApprovalReceipt type so a relying party can re-verify what was signed.
package intyga

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	verify "github.com/intyga-dev/sdk-go/v2/verify"
)

// ApprovalReceipt is re-exported from verify-go so callers can verify offline without a second import.
type ApprovalReceipt = verify.ApprovalReceipt

// ApprovalStatus is the lifecycle state of a challenge.
//
// CONSUMED means the approval was real but has ALREADY BEEN REDEEMED — single-use is enforced by the
// gateway. Treat it as not authorized: only APPROVED permits execution.
//
// WITHDRAWN means the requester took the challenge back before it was redeemed (Withdraw). It is
// terminal and, like every status but APPROVED, it does not authorize.
type ApprovalStatus string

const (
	StatusApproved  ApprovalStatus = "APPROVED"
	StatusConsumed  ApprovalStatus = "CONSUMED"
	StatusDenied    ApprovalStatus = "DENIED"
	StatusExpired   ApprovalStatus = "EXPIRED"
	StatusPending   ApprovalStatus = "PENDING"
	StatusWithdrawn ApprovalStatus = "WITHDRAWN"
	// StatusOfflineApproved means an OFFLINE APPROVAL authorized this — real human signatures,
	// collected out of band at incident time because the gateway could not be reached (DIV §5a).
	//
	// Deliberately NOT StatusApproved. The usual caller guard is `if r.Status != StatusApproved`, so a
	// distinct status means adding offline approval to an existing service cannot silently start
	// permitting things: handling it has to be a conscious change at the call site. Only
	// RequireApproval with RequireApprovalOptions.Offline set ever returns it.
	StatusOfflineApproved ApprovalStatus = "OFFLINE_APPROVED"
)

// ClientOptions configures a Client.
type ClientOptions struct {
	// GatewayURL must be https://. Plain http:// is accepted only for a loopback host (localhost,
	// 127.0.0.0/8, ::1) for local development; anything else is refused by NewClient, because every
	// request carries a bearer token or client secret.
	GatewayURL string
	// Token is a pre-minted bearer token (agent or human). If empty, ClientID/ClientSecret are exchanged.
	// An explicit Token is used as-is: it is never re-exchanged, and a 401 on it is returned to the
	// caller rather than retried, because there is no credential behind it to exchange again.
	Token string
	// ClientID / ClientSecret are exchanged for a bearer token via client-credentials when Token is empty.
	// The exchanged token is cached and re-exchanged automatically shortly before the `expires_in` the
	// gateway reported (see Token), so a long-lived Client keeps working across token lifetimes.
	ClientID     string
	ClientSecret string
	// HTTPClient is optional; a sensible default with a 30s timeout is used when nil.
	HTTPClient *http.Client
}

// Client talks to a Intyga gateway. It is safe for concurrent use.
type Client struct {
	opts ClientOptions
	http *http.Client

	// mu guards the token cache. It is held across the exchange itself so that concurrent first
	// callers (or concurrent callers at refresh time) perform one exchange, not one each.
	mu           sync.Mutex
	cachedToken  string
	cachedExpiry time.Time     // when the cached token expires; zero when the exchange reported no expires_in
	cachedMargin time.Duration // how long before cachedExpiry the cache stops being served

	// now is the clock the expiry check reads. It exists so tests can advance time without sleeping;
	// it defaults to time.Now.
	now func() time.Time
}

// NewClient constructs a Client. It does not perform any network I/O. It returns an error when
// GatewayURL is not https:// (plain http:// is accepted only for a loopback host, for local
// development), so a misconfiguration fails before any credential is sent.
func NewClient(opts ClientOptions) (*Client, error) {
	gatewayURL, err := validateGatewayURL(opts.GatewayURL)
	if err != nil {
		return nil, err
	}
	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	}
	opts.GatewayURL = gatewayURL
	return &Client{opts: opts, http: httpClient, now: time.Now}, nil
}

// validateGatewayURL returns raw without trailing slashes, or an error unless it is https:// or
// http:// to a loopback host. The same rule every Intyga client applies (TypeScript, Python, Rust,
// Java): change them together.
func validateGatewayURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("intyga: GatewayURL is not a valid absolute URL: %q", raw)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return strings.TrimRight(raw, "/"), nil
	case "http":
		if isLoopbackHost(u.Hostname()) {
			return strings.TrimRight(raw, "/"), nil
		}
	}
	return "", fmt.Errorf("intyga: GatewayURL must use https:// (got %s://%s): Intyga clients send "+
		"credentials on every request and refuse plain http except to a loopback host (localhost, "+
		"127.0.0.0/8, ::1) for local development", u.Scheme, u.Host)
}

// isLoopbackHost reports whether host (as returned by url.URL.Hostname, brackets stripped) is
// localhost, an IPv4 address in 127.0.0.0/8, or the IPv6 loopback ::1.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if strings.Contains(host, ":") {
		return ip.Equal(net.IPv6loopback)
	}
	return ip.To4() != nil && ip.To4()[0] == 127
}

// maxRefreshMargin caps how early a token is re-exchanged ahead of its expiry. The margin is
// min(maxRefreshMargin, expires_in/10): 60s for anything a gateway mints today, and proportionally
// less for a very short-lived token so it is not refreshed on every call.
const maxRefreshMargin = 60 * time.Second

// refreshMargin returns how far ahead of expiry a token with the given lifetime is refreshed.
func refreshMargin(ttl time.Duration) time.Duration {
	margin := ttl / 10
	if margin > maxRefreshMargin {
		margin = maxRefreshMargin
	}
	return margin
}

// AuthorizeOptions carries the structured, WYSIWYS-bound details of an approval request.
type AuthorizeOptions struct {
	// Target identifies the relying party / execution environment this approval is bound to
	// (DIV §3 Invariant 5, Target Isolation). REQUIRED, and asserted from YOUR own identity.
	//
	// Leaving it empty is not neutral: the gateway defaults a missing target to the literal
	// "global", so the signed intent binds no environment and an approval minted for this service
	// verifies at every other relying party that also asserts "global". That is exactly the
	// cross-service replay Target Isolation exists to prevent, which is why this is rejected
	// client-side rather than quietly defaulted.
	Target string
	// ActionType is the action identifier, e.g. "wire_transfer". Bound into the signed payload.
	ActionType string
	// Params are the exact structured variables that will execute — displayed to the approver AND signed.
	Params map[string]interface{}
	// AgentContext is the RP's continuity claim (action, config digest, delegation and session).
	AgentContext map[string]interface{}
	// TimeoutSeconds optionally sets the approval's lifetime, 1 to 86,400. Zero means the gateway's
	// default (120 on the hosted service). It covers signing, Consume and offline verification
	// together, not only the wait for a signature. An AI_AGENT request is held to 300.
	TimeoutSeconds int
}

// AuthorizeResponse is returned by Authorize.
type AuthorizeResponse struct {
	Nonce        string                 `json:"nonce"`
	Status       ApprovalStatus         `json:"status"`
	AgentContext map[string]interface{} `json:"agentContext,omitempty"`
	// ExpiresAt is the signed expiry (RFC 3339, UTC), exactly as the approver signs it. It bounds
	// signing, Consume and offline verification alike, so act before it. Empty from a gateway that
	// predates the field.
	ExpiresAt string `json:"expiresAt,omitempty"`
}

// ConsumeResult is returned by Consume.
//
// Reason is not where a refusal's cause arrives. The gateway answers a refused redemption with a 409,
// which Consume returns as a *GatewayRefusedError: the cause is that error's Refusal field (the
// x-intyga-refusal header, one of AuthorizationRefusals). Reason is filled only if a 2xx body carries
// one, which the gateway does not send today.
type ConsumeResult struct {
	OK     bool   `json:"ok"`
	Reason string `json:"reason,omitempty"`
}

// ApprovalResult is the current state of a challenge.
type ApprovalResult struct {
	Status        ApprovalStatus   `json:"status"`
	SignatureHash string           `json:"signatureHash,omitempty"`
	Receipt       *ApprovalReceipt `json:"receipt,omitempty"`
	// Nonce is the challenge this result belongs to. Set by RequireApproval so callers can pass it as
	// expected.Nonce to verify.VerifyApprovalReceipt and record it as redeemed for their own single-use check.
	Nonce string `json:"nonce,omitempty"`
	// Context frozen at issuance, retained independently of the returned receipt.
	AgentContext map[string]interface{} `json:"agentContext,omitempty"`
	// Execution is DEWP §4.7 evidence for a CONSUMED approval whose dispatch was reported.
	Execution *ExecutionState `json:"execution,omitempty"`
	// ExpiresAt is the signed expiry, as in AuthorizeResponse. Empty from a gateway that predates the
	// field, for a nonce the gateway does not know as yours, and on a StatusOfflineApproved result.
	ExpiresAt string `json:"expiresAt,omitempty"`
}

// ExecutionState is DEWP §4.7 execution evidence as the gateway folds it. confirmed/contradicted come
// only from statements signed by a REGISTERED evidence source; unconfirmed means the window closed
// without one. It reports what a source observed — not proof of what physically happened.
type ExecutionState struct {
	// Status is "pending", "confirmed", "contradicted" or "unconfirmed".
	Status           string `json:"status"`
	DispatchedAt     string `json:"dispatchedAt"`
	EvidenceDeadline string `json:"evidenceDeadline"`
	// Evidence is every witnessed statement for the approval, in ledger order — counted or not.
	Evidence []ExecutionEvidenceRecord `json:"evidence"`
}

// ExecutionEvidenceRecord is one witnessed statement (an EXECUTION_CONFIRMED or
// EXECUTION_CONTRADICTED Evidence Record) as the gateway summarizes it.
type ExecutionEvidenceRecord struct {
	// Seq is the record's ledger sequence number.
	Seq string `json:"seq"`
	// Verdict is "confirmed" or "contradicted".
	Verdict string `json:"verdict"`
	// Source is the record's signerDid: the registered evidence source that signed the statement.
	Source *string `json:"source"`
	// RecordedAt is when the gateway witnessed the statement, not when it was sampled.
	RecordedAt string `json:"recordedAt"`
	// SampledAt is the statement's own sample time (DEWP §4.7.2 rule 11), which the evidence window is
	// evaluated on; nil when the gateway could not read the statement.
	SampledAt *string `json:"sampledAt"`
	// Sequence is the source's own per-log counter (DEWP §4.7.2 rule 12); nil when the gateway could
	// not read the statement.
	Sequence *int64 `json:"sequence"`
	// Late is true when the statement was sampled after the evidence window closed: witnessed, never
	// counted. A late "contradicted" is the challenge.execution_late_contradiction alert — route it to
	// escalation, not investigation; it never changes Status. False when the statement could not be
	// read.
	Late bool `json:"late"`
}

// DispatchResult is the answer to ReportDispatched.
type DispatchResult struct {
	OK               bool    `json:"ok"`
	DispatchedAt     string  `json:"dispatchedAt"`
	EvidenceDeadline string  `json:"evidenceDeadline"`
	AuditSeq         *string `json:"auditSeq"`
}

// EvidenceResult is the answer to SubmitEvidence. Counted is false for an observation outside the
// evidence window: witnessed, but not counted.
type EvidenceResult struct {
	OK              bool    `json:"ok"`
	Verdict         string  `json:"verdict"`
	Counted         bool    `json:"counted"`
	ExecutionStatus *string `json:"executionStatus"`
	AuditSeq        *string `json:"auditSeq"`
}

// VerifyResult is the public witness lookup response.
type VerifyResult struct {
	Verified      bool   `json:"verified"`
	Status        string `json:"status"`
	DocumentHash  string `json:"documentHash"`
	SignerDid     string `json:"signerDid,omitempty"`
	SignedAt      string `json:"signedAt,omitempty"`
	SignatureHash string `json:"signatureHash,omitempty"`
}

// Token resolves a bearer token: the provided one, a cached exchange, or a fresh client-credentials exchange.
//
// An exchanged token is served from the cache until min(60s, expires_in/10) before the expiry the
// gateway reported in `expires_in`, then exchanged again. A response without a numeric `expires_in`
// is cached for the life of the Client (the pre-refresh behaviour); a 401 from the gateway on such a
// token is what invalidates it (see doJSON).
func (c *Client) Token(ctx context.Context) (string, error) {
	if c.opts.Token != "" {
		return c.opts.Token, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cachedToken != "" && (c.cachedExpiry.IsZero() || c.now().Before(c.cachedExpiry.Add(-c.cachedMargin))) {
		return c.cachedToken, nil
	}
	if c.opts.ClientID == "" || c.opts.ClientSecret == "" {
		return "", fmt.Errorf("provide Token, or ClientID + ClientSecret")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.opts.GatewayURL+"/oauth/token", nil)
	if err != nil {
		return "", err
	}
	req.SetBasicAuth(c.opts.ClientID, c.opts.ClientSecret)
	res, err := c.http.Do(req)
	if err != nil {
		return "", &GatewayUnreachableError{Err: err}
	}
	defer res.Body.Close()
	// A body that cannot be read came from a gateway that did answer: a plain error, never
	// GatewayUnreachableError, so it is not routed offline (the reference decides it the same way).
	body, err := io.ReadAll(res.Body)
	if err != nil {
		return "", err
	}
	// A refused exchange is a verdict from a reachable gateway, like any other non-2xx answer — a
	// revoked key must never read as an outage that RequireApproval may answer offline.
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return "", &GatewayRefusedError{StatusCode: res.StatusCode, Body: string(body),
			message: fmt.Sprintf("token exchange failed: %d %s", res.StatusCode, string(body))}
	}
	var data struct {
		AccessToken string `json:"access_token"`
		// Decoded separately below so a missing or non-numeric value means "no expiry known" rather
		// than failing the whole exchange.
		ExpiresIn json.RawMessage `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &data); err != nil {
		return "", err
	}
	c.cachedToken = data.AccessToken
	c.cachedExpiry = time.Time{}
	c.cachedMargin = 0
	var expiresIn float64
	if len(data.ExpiresIn) > 0 && json.Unmarshal(data.ExpiresIn, &expiresIn) == nil && expiresIn > 0 {
		ttl := time.Duration(expiresIn * float64(time.Second))
		c.cachedExpiry = c.now().Add(ttl)
		c.cachedMargin = refreshMargin(ttl)
	}
	return data.AccessToken, nil
}

// invalidateToken drops the cached token if it is still the one the caller saw fail. A token that
// another goroutine has already replaced is left alone, so a stale 401 cannot discard a fresh exchange.
func (c *Client) invalidateToken(failed string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cachedToken == failed {
		c.cachedToken = ""
		c.cachedExpiry = time.Time{}
		c.cachedMargin = 0
	}
}

// Authorize creates an approval challenge and returns its nonce and initial status.
func (c *Client) Authorize(ctx context.Context, actionDescription string, opts AuthorizeOptions) (AuthorizeResponse, error) {
	var out AuthorizeResponse
	params := opts.Params
	if params == nil {
		params = map[string]interface{}{}
	}
	if strings.TrimSpace(opts.Target) == "" {
		return out, errors.New("intyga: AuthorizeOptions.Target is required (DIV Target Isolation): " +
			"name the relying party / execution environment this approval is bound to")
	}
	body := map[string]interface{}{
		"target":            opts.Target,
		"actionDescription": actionDescription,
		"params":            params,
	}
	if opts.ActionType != "" {
		body["actionType"] = opts.ActionType
	}
	if opts.AgentContext != nil {
		body["agentContext"] = opts.AgentContext
	}
	if opts.TimeoutSeconds > 0 {
		body["timeout"] = opts.TimeoutSeconds
	}
	if err := c.doJSON(ctx, http.MethodPost, "/authorize", body, &out); err != nil {
		return out, err
	}
	return out, nil
}

// Consume performs execution-time re-binding: after APPROVED, call this immediately before running the
// action so the gateway confirms the approved signature matches the exact instruction and marks it single-use.
//
// target is REQUIRED by the gateway's authorizationConsume schema. Omitting it was a 400 on every
// call, which made single-use redemption unreachable from this SDK entirely: the challenge stayed
// APPROVED rather than CONSUMED, and stayed replayable by any holder of the same token until it
// expired naturally.
//
// A refused redemption is a 409, returned as a *GatewayRefusedError whose Refusal names the cause
// (already_used, withdrawn, action_mismatch, …; see AuthorizationRefusals).
func (c *Client) Consume(ctx context.Context, nonce, target, actionType string, params map[string]interface{}) (ConsumeResult, error) {
	var out ConsumeResult
	if params == nil {
		params = map[string]interface{}{}
	}
	if strings.TrimSpace(target) == "" {
		return out, errors.New("intyga: Consume requires the same target the approval was bound to")
	}
	body := map[string]interface{}{
		"nonce":      nonce,
		"target":     target,
		"actionType": actionType,
		"params":     params,
	}
	if err := c.doJSON(ctx, http.MethodPost, "/authorize/verify", body, &out); err != nil {
		return out, err
	}
	return out, nil
}

// ReportDispatched (DEWP §4.7) reports that the consumed action was sent to its target and how long
// an evidence source has to confirm it. Call after Consume succeeded. Idempotent for the same window;
// never affects the approval.
func (c *Client) ReportDispatched(ctx context.Context, nonce string, evidenceWithinSeconds int) (DispatchResult, error) {
	var out DispatchResult
	body := map[string]interface{}{"evidenceWithinSeconds": evidenceWithinSeconds}
	err := c.doJSON(ctx, http.MethodPost, "/authorize/"+url.PathEscape(nonce)+"/dispatched", body, &out)
	return out, err
}

// SubmitEvidence (DEWP §4.7) relays a statement an evidence source signed. The gateway accepts it
// only from a source the tenant registered; this service relays, it cannot author one.
func (c *Client) SubmitEvidence(ctx context.Context, nonce, statement, signature string) (EvidenceResult, error) {
	var out EvidenceResult
	body := map[string]interface{}{"statement": statement, "signature": signature}
	err := c.doJSON(ctx, http.MethodPost, "/authorize/"+url.PathEscape(nonce)+"/evidence", body, &out)
	return out, err
}

// Status polls a challenge's current state (non-blocking).
func (c *Client) Status(ctx context.Context, nonce string) (ApprovalResult, error) {
	var out ApprovalResult
	if err := c.doJSON(ctx, http.MethodGet, "/authorize/"+url.PathEscape(nonce), nil, &out); err != nil {
		return out, err
	}
	return out, nil
}

// RequireApprovalOptions extends AuthorizeOptions with polling controls.
type RequireApprovalOptions struct {
	AuthorizeOptions
	// Timeout is the total wait window. Defaults to 120s. It is also sent to the gateway as the challenge
	// TTL so the challenge cannot outlive the wait.
	Timeout time.Duration
	// Interval is the poll interval. Defaults to 2s.
	Interval time.Duration
	// Offline opts in to the OFFLINE APPROVAL fallback (DIV §5a) for THIS call. Nil means no
	// fallback, ever — and there is deliberately no client-wide default: set it only at the specific
	// call sites permitted to run under an offline approval, or every gated action in the service
	// would accept an out-of-band approval, which is the difference between an emergency mechanism
	// and a hole.
	//
	// The fallback runs only when the gateway could not be ASKED: a connection failure or timeout
	// (GatewayUnreachableError) or a 5xx raising the challenge, or maxPollErrors consecutive polling
	// failures of those kinds. A 4xx (or any other non-2xx below 500), DENIED, EXPIRED or WITHDRAWN is
	// a human, the requester or the gateway having answered, and is returned as is — a polling streak
	// containing one returns it. A local error (blank Target, missing credentials, an unreadable body)
	// never falls back, and neither does a request carrying AgentContext. A completed fallback returns
	// StatusOfflineApproved, never StatusApproved. See UseOfflineApproval.
	Offline *OfflineApprovalOptions
}

// maxPollErrors is how many back-to-back polling failures before RequireApproval declares the gateway unreachable.
const maxPollErrors = 5

// RequireApproval is the core zero-trust gate: call it immediately before a high-risk action. It creates
// the challenge and blocks until the human approves/denies with their passkey (or it times out or ctx is done).
//
// With opts.Offline set, a gateway that cannot be asked is answered by an offline approval instead
// (DIV §5a), reported as StatusOfflineApproved; see RequireApprovalOptions.Offline. A non-2xx answer
// from the gateway is returned as a *GatewayRefusedError.
func (c *Client) RequireApproval(ctx context.Context, actionDescription string, opts RequireApprovalOptions) (ApprovalResult, error) {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	interval := opts.Interval
	if interval <= 0 {
		interval = 2 * time.Second
	}

	// Forward the caller's options wholesale and override only the timeout. Rebuilding this struct
	// field-by-field silently drops anything added to AuthorizeOptions later — which is how Target
	// would have gone missing here even after being made required.
	authOpts := opts.AuthorizeOptions
	authOpts.TimeoutSeconds = int((timeout + time.Second - 1) / time.Second) // ceil to seconds

	deadline := time.Now().Add(timeout)
	authRes, err := c.Authorize(ctx, actionDescription, authOpts)
	if err != nil {
		// Could not even raise the challenge — the clearest "gateway is unreachable" signal there is,
		// unless the gateway in fact answered (a refusal), the caller gave up (ctx), or the failure is
		// local (a missing Target or credentials): none of those is routed offline.
		if opts.Offline == nil || ctx.Err() != nil || !couldNotAsk(err) {
			return ApprovalResult{}, err
		}
		return c.offlineFallback(ctx, fmt.Sprintf("could not reach Intyga to request approval: %v", err), err, actionDescription, opts)
	}
	nonce := authRes.Nonce

	expired := func() ApprovalResult {
		return ApprovalResult{Status: StatusExpired, Nonce: nonce, AgentContext: authRes.AgentContext, ExpiresAt: authRes.ExpiresAt}
	}
	consecutiveErrors := 0
	// streakRefusal is the first error in the current streak of failures that was NOT "could not ask"
	// (a 4xx refusal, a local error). If the streak reaches maxPollErrors it is returned and nothing
	// routes offline, whatever the later errors were: a gateway that answered 404 once and then went
	// quiet was reached, and its answer was not an outage. A successful poll resets the streak.
	var streakRefusal error
	for {
		if !time.Now().Before(deadline) {
			return expired(), nil
		}
		// A human approval can outlast a transient 502 or socket hangup — don't discard the whole wait
		// over one bad poll. Only give up once the gateway looks genuinely unreachable.
		r, err := c.Status(ctx, nonce)
		if ctx.Err() != nil {
			return ApprovalResult{}, ctx.Err()
		}
		if !time.Now().Before(deadline) {
			return expired(), nil
		}
		if err != nil {
			if streakRefusal == nil && !couldNotAsk(err) {
				streakRefusal = err
			}
			consecutiveErrors++
			if consecutiveErrors >= maxPollErrors {
				if streakRefusal != nil {
					return ApprovalResult{}, streakRefusal
				}
				pollErr := fmt.Errorf("polling failed after %d consecutive errors: %w", maxPollErrors, err)
				// The gateway went away mid-wait: the same situation as failing to raise the challenge,
				// so the same fallback applies — and, as there, only because we could not ASK. Without
				// the opt-in the typed error (GatewayUnreachableError or a 5xx GatewayRefusedError) is
				// wrapped in pollErr.
				if opts.Offline == nil {
					return ApprovalResult{}, pollErr
				}
				return c.offlineFallback(ctx, pollErr.Error(), pollErr, actionDescription, opts)
			}
		} else {
			consecutiveErrors = 0
			streakRefusal = nil
			if r.Status != StatusPending {
				r.Nonce = nonce
				r.AgentContext = authRes.AgentContext
				if authRes.ExpiresAt != "" {
					r.ExpiresAt = authRes.ExpiresAt
				}
				return r, nil
			}
		}

		if time.Now().After(deadline) {
			return expired(), nil
		}
		select {
		case <-ctx.Done():
			return ApprovalResult{}, ctx.Err()
		case <-time.After(min(interval, time.Until(deadline))):
		}
	}
}

// Verify is the public witness lookup: has this document hash been signed, by whom, and when?
func (c *Client) Verify(ctx context.Context, documentHash string) (VerifyResult, error) {
	var out VerifyResult
	if err := c.doJSON(ctx, http.MethodGet, "/verify/"+url.PathEscape(documentHash), nil, &out); err != nil {
		return out, err
	}
	return out, nil
}

// doJSON performs an authenticated JSON request and decodes the response into out.
//
// A 401 on an exchanged token (never on an explicit ClientOptions.Token) invalidates the cache and
// retries exactly once with a fresh exchange — this covers clock skew against the proactive refresh
// and a gateway that shortened its token lifetime under a running client. A second 401 is returned.
func (c *Client) doJSON(ctx context.Context, method, path string, body interface{}, out interface{}) error {
	var buf []byte
	if body != nil {
		var err error
		buf, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	retried := false
	for {
		var token string
		var err error
		if !strings.HasPrefix(path, "/verify/") {
			token, err = c.Token(ctx)
			if err != nil {
				return err
			}
		}
		var reader io.Reader
		if body != nil {
			reader = bytes.NewReader(buf)
		}
		req, err := http.NewRequestWithContext(ctx, method, c.opts.GatewayURL+path, reader)
		if err != nil {
			return err
		}
		if token != "" {
			req.Header.Set("authorization", "Bearer "+token)
		}
		if body != nil {
			req.Header.Set("content-type", "application/json")
		}
		res, err := c.http.Do(req)
		if err != nil {
			return &GatewayUnreachableError{Err: err}
		}
		respBody, readErr := io.ReadAll(res.Body)
		res.Body.Close()
		if readErr != nil {
			return readErr
		}
		if res.StatusCode == http.StatusUnauthorized && token != "" && c.opts.Token == "" && !retried {
			retried = true
			c.invalidateToken(token)
			continue
		}
		if res.StatusCode < 200 || res.StatusCode >= 300 {
			return &GatewayRefusedError{StatusCode: res.StatusCode, Body: string(respBody),
				Refusal: refusalFromHeader(res.Header),
				message: fmt.Sprintf("%s %s failed: %d %s", method, path, res.StatusCode, string(respBody))}
		}
		if out == nil {
			return nil
		}
		return json.Unmarshal(respBody, out)
	}
}
