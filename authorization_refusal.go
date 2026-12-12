package intyga

// Refused redemptions and withdrawals: the closed code the gateway names in the x-intyga-refusal
// response header, and the requester taking a challenge back before it is redeemed. The contract is
// packages/mcp-schemas/vectors/authorization-refusal-vectors.json, which every SDK runs.

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
)

// authorizationRefusalHeader is the response header a refused Consume or Withdraw names its cause in.
const authorizationRefusalHeader = "x-intyga-refusal"

// authorizationRefusals and withdrawReasons are the lists the SDK itself checks against. The exported
// slices below are copies, so a caller editing one cannot change what a header may say or which
// reason is sent.
var (
	authorizationRefusals = [...]string{
		"unknown_nonce",
		"not_redeemable",
		"already_used",
		"not_approved",
		"withdrawn",
		"tenant_mismatch",
		"expired",
		"not_signable",
		"action_mismatch",
		"standing_lost",
		"discovery_stale",
		"not_withdrawable",
	}
	withdrawReasons = [...]WithdrawReason{WithdrawNotNeeded, WithdrawExecutionRefused, WithdrawSuperseded}
)

// AuthorizationRefusals is every code GatewayRefusedError.Refusal can hold: why the gateway refused a
// Consume or a Withdraw. The list is closed, and unknown_nonce deliberately covers both a nonce that
// does not exist and one another principal requested.
//
// It mirrors authorizationRefusal in packages/mcp-schemas/src/index.ts, and all five SDKs (TypeScript,
// Python, Go, Rust, Java) carry the same list: change them together.
var AuthorizationRefusals = append([]string(nil), authorizationRefusals[:]...)

// WithdrawReason is why a requester withdraws a challenge. Closed, because it is written to the
// ledger: a requester-chosen sentence there would be requester-authored evidence.
type WithdrawReason string

const (
	WithdrawNotNeeded WithdrawReason = "not_needed"
	// WithdrawExecutionRefused is the one a receiving system uses when its own pre-execution check (a
	// standing check, a budget, a changed order) said no after the person had already signed.
	WithdrawExecutionRefused WithdrawReason = "execution_refused"
	WithdrawSuperseded       WithdrawReason = "superseded"
)

// WithdrawReasons is every reason Withdraw accepts.
//
// It mirrors authorizationWithdrawReason in packages/mcp-schemas/src/index.ts, and all five SDKs
// (TypeScript, Python, Go, Rust, Java) carry the same list: change them together.
var WithdrawReasons = append([]WithdrawReason(nil), withdrawReasons[:]...)

// WithdrawResult is returned by Withdraw.
type WithdrawResult struct {
	OK bool `json:"ok"`
	// Status is StatusWithdrawn once the gateway has taken the challenge back.
	Status ApprovalStatus `json:"status"`
}

// refusalFromHeader reads the refusal code from a non-2xx answer. Only a single header value that is
// exactly one of authorizationRefusals counts (case-sensitive); anything else reads as no stated
// cause, so a code this SDK does not know is never passed on as if it were one.
func refusalFromHeader(header http.Header) string {
	values := header.Values(authorizationRefusalHeader)
	if len(values) != 1 {
		return ""
	}
	for _, code := range authorizationRefusals {
		if values[0] == code {
			return code
		}
	}
	return ""
}

// Withdraw takes a challenge you requested back before it is redeemed: PENDING or APPROVED becomes
// WITHDRAWN, the gateway refuses any later Consume, and the ledger records that you stood down and
// why. Use it when your own pre-execution check says no after the person signed, so the approval does
// not stay redeemable until its expiry.
//
// It records what the requester said; it is not the approver changing their mind. A receipt you
// already fetched still verifies offline until its signed expiry, so a relying party that verifies
// offline keeps its own used-nonce record. Idempotent.
//
// reason must be one of WithdrawReasons; anything else is refused here, before any request is made.
// A refused withdrawal is a 409, returned as a *GatewayRefusedError whose Refusal names the cause
// (already_used, not_withdrawable, …; see AuthorizationRefusals). As with Consume, check OK on the
// result.
func (c *Client) Withdraw(ctx context.Context, nonce string, reason WithdrawReason) (WithdrawResult, error) {
	var out WithdrawResult
	known := false
	for _, allowed := range withdrawReasons {
		if reason == allowed {
			known = true
			break
		}
	}
	if !known {
		return out, fmt.Errorf("intyga: Withdraw reason must be one of not_needed, execution_refused, superseded (got %q)", string(reason))
	}
	body := map[string]interface{}{"reason": string(reason)}
	err := c.doJSON(ctx, http.MethodPost, "/authorize/"+url.PathEscape(nonce)+"/withdraw", body, &out)
	return out, err
}
