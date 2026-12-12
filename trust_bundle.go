package intyga

// Offline trust bundle (docs/DIV.md §5a.4) — the relying party's local answer to "whose signature
// counts, and what does policy require?" Ported from packages/sdk/src/trust-bundle.ts.
//
// Offline verification needs two things the network normally supplies: the approver public keys (DIV
// Invariant 3 forbids taking them from the proof under verification) and the approval REQUIREMENT.
// The relying party builds its own offline challenge, so if it also invented the quorum it would be
// setting its own policy and the resulting proof would attest to nothing but that host's
// configuration. The bundle is the offline projection of the tenant's real policy, exported while
// the gateway was reachable, as a compact JWS signed with the gateway's OIDC key. The verifying key
// is PINNED at export: fetching it at incident time is both impossible (offline) and pointless.

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	verify "github.com/intyga-dev/sdk-go/v2/verify"
)

// DivTrustBundleType is the bundle's `type` discriminator, inside the signed JWS payload.
const DivTrustBundleType = "div-trust-bundle-v1"

// MaxTrustBundleAgeDays is the hard ceiling on bundle age, enforced regardless of the `expiresAt` the
// gateway wrote. A stale bundle is a stale approver set: a revoked approver stays trusted, and a
// tightened quorum stays loose. Exactly 30 days is accepted.
const MaxTrustBundleAgeDays = 30

const (
	trustBundleFile   = "trust-bundle.jws"
	gatewayKeyFile    = "gateway-key.jwk.json"
	pqTrustBundleFile = "trust-bundle-pq.jws"
	gatewayPQKeyFile  = "gateway-pq-key.jwk.json"
)

// ADR 032 / DIV §5a.4 refusal texts for the `pqSignature` co-signature. Identical in every SDK.
const (
	PQKeyMalformedReason       = `pinned gateway ML-DSA-65 key must be a public JWK with kty "AKP", alg "ML-DSA-65" and a 1952-byte pub`
	PQUnsupportedReason        = "a gateway ML-DSA-65 key is pinned, but this runtime has no ML-DSA-65 support — refusing the bundle"
	PQSignatureMissingReason   = "trust bundle has no pqSignature, but a gateway ML-DSA-65 key is pinned"
	PQSignatureMalformedReason = "trust bundle pqSignature is not a compact JWS"
	PQSignatureHeaderReason    = "trust bundle pqSignature header is not a JSON object"
	PQSignaturePayloadReason   = "trust bundle pqSignature covers a different payload than the RS256 signature"
	PQSignatureInvalidReason   = "trust bundle pqSignature does not verify against the pinned gateway ML-DSA-65 key"
)

// strictUnpaddedBase64URL is RFC 7515 §2 base64url with no padding: the only spelling of an AKP pub.
var strictUnpaddedBase64URL = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// pqKeySPKIFromJWK returns the pinned AKP JWK as an ML-DSA-65 SPKI, or nil when it is not exactly that
// shape: a JSON object with kty "AKP", alg "ML-DSA-65", a pub of unpadded base64url decoding to the
// raw 1952-byte key, and no priv member (a private key in the pinned file is a provisioning error).
func pqKeySPKIFromJWK(raw json.RawMessage) []byte {
	var k map[string]interface{}
	if err := json.Unmarshal(raw, &k); err != nil || k == nil {
		return nil
	}
	pub, ok := k["pub"].(string)
	if _, hasPriv := k["priv"]; k["kty"] != "AKP" || k["alg"] != verify.MLDSA65 || !ok || hasPriv {
		return nil
	}
	if !strictUnpaddedBase64URL.MatchString(pub) {
		return nil
	}
	key, err := base64.RawURLEncoding.DecodeString(pub)
	if err != nil || len(key) != verify.MLDSA65PublicKeyLength || base64.RawURLEncoding.EncodeToString(key) != pub {
		return nil
	}
	prefix, _ := hex.DecodeString(verify.MLDSA65SPKIPrefixHex)
	return append(prefix, key...)
}

// pqSignatureProblem is DIV §5a.4 / ADR 032 decision 5: the ML-DSA-65 co-signature, checked only after
// RS256 verified. Header alg exactly "ML-DSA-65" (kid informational, never selects a key); payload
// segment byte-identical to the RS256 JWS's; pure ML-DSA-65, empty context, over the co-signature's
// own JWS signing input (RFC 9964). "" when it verifies.
func pqSignatureProblem(pqSignature string, gatewayPQJWK json.RawMessage, payloadB64 string) string {
	if !verify.MLDSASupported() {
		return PQUnsupportedReason
	}
	spki := pqKeySPKIFromJWK(gatewayPQJWK)
	if spki == nil {
		return PQKeyMalformedReason
	}
	if pqSignature == "" {
		return PQSignatureMissingReason
	}
	parts := strings.Split(jsTrim(pqSignature), ".")
	if len(parts) != 3 {
		return PQSignatureMalformedReason
	}
	headerBytes, err := decodeStrictBase64URL(parts[0])
	if err != nil {
		return PQSignatureHeaderReason
	}
	// A concrete type: a non-object header fails to decode, and JSON null decodes to a nil map.
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(headerBytes, &fields); err != nil || fields == nil {
		return PQSignatureHeaderReason
	}
	var alg string
	isString := false
	if raw, present := fields["alg"]; present && json.Unmarshal(raw, &alg) == nil && len(raw) > 0 && raw[0] == '"' {
		isString = true
	}
	if !isString || alg != verify.MLDSA65 {
		shown := "(none)"
		if isString {
			shown = alg
		}
		return "trust bundle pqSignature alg must be ML-DSA-65, got " + shown
	}
	if parts[1] != payloadB64 {
		return PQSignaturePayloadReason
	}
	signature, err := decodeStrictBase64URL(parts[2])
	if err != nil || !verify.VerifyMLDSA65SPKI(spki, []byte(parts[0]+"."+parts[1]), signature) {
		return PQSignatureInvalidReason
	}
	return ""
}

// BundleApprover is one approver and every public key bound to them at export time.
type BundleApprover struct {
	DID string `json:"did"`
	// PublicKeys are base64 SPKI (raw P-256) and/or base64 COSE (WebAuthn credential) keys. All of them
	// are this ONE approver.
	PublicKeys []string `json:"publicKeys"`
	// OfflinePublicKeys are base64 SPKI offline signing keys (DIV §5a.4). They count ONLY toward a
	// div-offline-intent — never a delegation or an ordinary intent — so they are kept apart from
	// PublicKeys rather than merged into it. See ApproverAnchor.
	OfflinePublicKeys []string `json:"offlinePublicKeys,omitempty"`
}

// BundleAnchorPurpose says what an anchor built from a bundle will verify.
type BundleAnchorPurpose string

const (
	// BundleAnchorOrdinary admits PublicKeys only. It is what a delegation or an ordinary intent is
	// verified against, and the default.
	BundleAnchorOrdinary BundleAnchorPurpose = "ordinary"
	// BundleAnchorOfflineIntent also admits OfflinePublicKeys. Use it ONLY to verify a
	// div-offline-intent proof.
	BundleAnchorOfflineIntent BundleAnchorPurpose = "offline-intent"
)

// BundlePolicy is the approval requirement in force for one action pattern, as the gateway resolved
// it. Mirrors the gateway's TrustBundlePolicyEntry (apps/gateway/src/approvalMatch.ts).
type BundlePolicy struct {
	PolicyRule
	// SignerClass is "human", the only class defined (DIV §4.3.2).
	SignerClass string `json:"signerClass"`
	// SelectionRank and SelectionKey are signed, informational rule-selection metadata. Selection
	// never reads them; they are kept verbatim.
	SelectionRank json.RawMessage `json:"selectionRank,omitempty"`
	SelectionKey  json.RawMessage `json:"selectionKey,omitempty"`
}

// TrustBundle is the verified payload of a div-trust-bundle-v1 JWS.
type TrustBundle struct {
	// V is 3 exactly when some policy entry carries RequirePostQuantum; otherwise 2 exactly when some
	// entry carries RequireEnrolledDevice; otherwise 1 (DIV §5a.4, ADR 032).
	V         int              `json:"v"`
	Type      string           `json:"type"`
	TenantID  string           `json:"tenantId"`
	WebAuthn  *BundleWebAuthn  `json:"webauthn,omitempty"`
	Approvers []BundleApprover `json:"approvers"`
	Policy    []BundlePolicy   `json:"policy"`
	// UnmatchedActionPolicy is "DENY" or "BASELINE".
	UnmatchedActionPolicy string               `json:"unmatchedActionPolicy"`
	IssuedAt              string               `json:"issuedAt"`
	ExpiresAt             string               `json:"expiresAt"`
	RequesterControllers  *map[string][]string `json:"requesterControllers,omitempty"`
	// ControllerKeys are signed key facts for exclusions only: they let a verifier refuse a known
	// key of an excluded identity (DIV §4.4.6) and never expand eligible approvers or their keys.
	ControllerKeys *map[string][]string `json:"controllerKeys,omitempty"`
}

// BundleWebAuthn carries expectations pinned by the bundle signature, never by the receipt.
type BundleWebAuthn struct {
	Origin string `json:"origin"`
	RpID   string `json:"rpId"`
}

// TrustBundleFiles is what SaveTrustBundle writes: the bundle JWS and the key it must be verified
// against.
type TrustBundleFiles struct {
	// JWS is the compact JWS produced by the gateway.
	JWS string
	// GatewayJWK is the gateway public key as JWK JSON, PINNED when the bundle was exported.
	GatewayJWK json.RawMessage
	// PQSignature is the optional ML-DSA-65 co-signature (`pqSignature`, a compact JWS over the same
	// payload, ADR 032). Written as `trust-bundle-pq.jws` when non-empty.
	PQSignature string
	// GatewayPQJWK is the optional pinned gateway ML-DSA-65 key (JWK kty "AKP"). When saved, loading
	// REQUIRES and verifies PQSignature in addition to RS256. Written as `gateway-pq-key.jwk.json`.
	GatewayPQJWK json.RawMessage
}

// TrustBundlePQ carries the ADR 032 co-signature inputs for VerifyTrustBundleWithPQ.
type TrustBundlePQ struct {
	// Signature is the bundle's `pqSignature` compact JWS ("" when absent).
	Signature string
	// GatewayJWK is the PINNED gateway ML-DSA-65 key (AKP JWK). Non-nil makes Signature mandatory.
	GatewayJWK json.RawMessage
}

// ResolvedRequirement is the approval requirement RequirementFor resolved for one action.
type ResolvedRequirement struct {
	Requirement verify.ApprovalRequirement `json:"requirement"`
	// ApproverDids are the approvers eligible for this action, per the selected rule.
	ApproverDids []string `json:"approverDids"`
}

// VerifyTrustBundle verifies a compact JWS bundle against a PINNED gateway key (JWK JSON) and returns
// its payload. asOf overrides "now" for the freshness check; the zero time means time.Now().
//
// Only RS256 is accepted, and the header's `alg` is checked against that fixed expectation rather
// than used to select an algorithm: trusting the token's own `alg` is the classic JWS confusion bug
// (`none` would skip verification; an HMAC alg would verify a MAC keyed with the public key).
func VerifyTrustBundle(jws string, gatewayJWK json.RawMessage, asOf time.Time) (*TrustBundle, error) {
	return VerifyTrustBundleWithPQ(jws, gatewayJWK, asOf, nil)
}

// VerifyTrustBundleWithPQ is VerifyTrustBundle with the ADR 032 ML-DSA-65 co-signature. With a nil pq
// or a nil pq.GatewayJWK, behaviour is exactly VerifyTrustBundle's (an unpinned pq.Signature is
// ignored). With a pinned key the co-signature is REQUIRED and verified after RS256 has passed and
// before the payload is read; a build without ML-DSA (Go < 1.27) refuses with PQUnsupportedReason.
func VerifyTrustBundleWithPQ(jws string, gatewayJWK json.RawMessage, asOf time.Time, pq *TrustBundlePQ) (*TrustBundle, error) {
	parts := strings.Split(jws, ".")
	if len(parts) != 3 {
		return nil, errors.New("trust bundle is not a compact JWS")
	}
	// Strict base64url, as the reference decodes every JWS segment: a character outside the alphabet
	// is refused, never skipped.
	headerBytes, err := decodeStrictBase64URL(parts[0])
	if err != nil || !json.Valid(headerBytes) {
		return nil, errors.New("trust bundle header is not JSON")
	}
	var fields map[string]interface{}
	if err := json.Unmarshal(headerBytes, &fields); err != nil || fields == nil {
		return nil, errors.New("invalid trust bundle header")
	}
	if alg, present := fields["alg"]; alg != "RS256" {
		shown := "(none)"
		if present && alg != nil {
			shown = jsDisplay(alg)
		}
		return nil, fmt.Errorf("trust bundle alg must be RS256, got %s", shown)
	}

	key, err := rsaKeyFromJWK(gatewayJWK)
	if err != nil {
		return nil, err
	}
	sig, err := decodeStrictBase64URL(parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err != nil || rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig) != nil {
		return nil, errors.New("trust bundle signature does not verify against the pinned gateway key")
	}
	// ADR 032: with a pinned ML-DSA-65 key the co-signature is required, after RS256 has passed.
	if pq != nil && pq.GatewayJWK != nil {
		if why := pqSignatureProblem(pq.Signature, pq.GatewayJWK, parts[1]); why != "" {
			return nil, errors.New(why)
		}
	}

	payload, err := decodeStrictBase64URL(parts[1])
	if err != nil || !json.Valid(payload) {
		return nil, errors.New("trust bundle payload is not JSON")
	}
	var obj map[string]interface{}
	if err := json.Unmarshal(payload, &obj); err != nil || obj == nil {
		return nil, errors.New("invalid trust bundle payload")
	}
	bundle, err := trustBundleFromJSON(obj)
	if err != nil {
		return nil, err
	}

	if err := ValidateExactApprovalPolicy(policyRules(bundle.Policy)); err != nil {
		var conflict *ApprovalPolicyConflict
		if errors.As(err, &conflict) {
			return nil, fmt.Errorf("trust bundle has invalid exact-action policy: %s", strings.Join(conflict.Fields, ", "))
		}
		return nil, err
	}
	if bundle.UnmatchedActionPolicy == "BASELINE" && !hasBaseline(bundle.Policy) {
		return nil, errors.New("trust bundle has no baseline for unknown actions")
	}
	if err := CheckTrustBundleFreshness(bundle, asOf); err != nil {
		return nil, err
	}
	return bundle, nil
}

// CheckTrustBundleFreshness rechecks a verified bundle — after an out-of-band signing ceremony, say —
// without changing its trust keys. It refuses when now is after `expiresAt`, or when now − `issuedAt`
// exceeds MaxTrustBundleAgeDays. The zero asOf means time.Now().
//
// Two independent checks: the gateway's own `expiresAt` can be set generously, so the local age cap
// is what actually bounds drift.
func CheckTrustBundleFreshness(bundle *TrustBundle, asOf time.Time) error {
	if bundle == nil {
		return errors.New("no trust bundle")
	}
	now := nowOr(asOf).UnixMilli()
	expiry, ok := parseTimestampMillis(bundle.ExpiresAt)
	if !ok {
		return errors.New("trust bundle expiresAt is not a valid RFC3339 timestamp")
	}
	if now > expiry {
		return fmt.Errorf("trust bundle expired at %s — export a fresh one", bundle.ExpiresAt)
	}
	issued, ok := parseTimestampMillis(bundle.IssuedAt)
	if !ok {
		return errors.New("trust bundle issuedAt is not a valid RFC3339 timestamp")
	}
	const dayMillis = 86_400_000
	if age := now - issued; age > MaxTrustBundleAgeDays*dayMillis {
		return fmt.Errorf("trust bundle is %s days old, over the %d-day maximum — export a fresh one",
			jsToFixed1(float64(age)/dayMillis), MaxTrustBundleAgeDays)
	}
	return nil
}

// SaveTrustBundle writes a bundle and its pinned verification key into dir (`trust-bundle.jws` and
// `gateway-key.jwk.json`, private files in a private directory), for use during a later outage.
func SaveTrustBundle(dir string, files TrustBundleFiles) error {
	var jwk bytes.Buffer
	if err := json.Indent(&jwk, files.GatewayJWK, "", "  "); err != nil {
		return fmt.Errorf("gateway key is not JSON: %w", err)
	}
	jwk.WriteString("\n")
	if err := ensurePrivateDir(dir); err != nil {
		return err
	}
	if err := writePrivateFile(filepath.Join(dir, trustBundleFile), []byte(files.JWS)); err != nil {
		return err
	}
	if err := writePrivateFile(filepath.Join(dir, gatewayKeyFile), jwk.Bytes()); err != nil {
		return err
	}
	if files.PQSignature != "" {
		if err := writePrivateFile(filepath.Join(dir, pqTrustBundleFile), []byte(files.PQSignature)); err != nil {
			return err
		}
	}
	if files.GatewayPQJWK != nil {
		var pqJWK bytes.Buffer
		if err := json.Indent(&pqJWK, files.GatewayPQJWK, "", "  "); err != nil {
			return fmt.Errorf("gateway ML-DSA-65 key is not JSON: %w", err)
		}
		pqJWK.WriteString("\n")
		return writePrivateFile(filepath.Join(dir, gatewayPQKeyFile), pqJWK.Bytes())
	}
	return nil
}

// LoadTrustBundle loads and verifies the bundle saved in dir. The zero asOf means time.Now().
//
// It fails closed and LOUDLY: there is deliberately no "continue without a bundle" path, because the
// fallback would be an unverified approver set — the one thing DIV Invariant 3 forbids.
func LoadTrustBundle(dir string, asOf time.Time) (*TrustBundle, error) {
	// ADR 032: a pinned ML-DSA-65 key file makes the co-signature mandatory; the co-signature file
	// alone (no pinned key) is ignored. Read first, as in the reference, so its refusal comes first.
	var pq *TrustBundlePQ
	pqKeyPath := filepath.Join(dir, gatewayPQKeyFile)
	if _, err := os.Stat(pqKeyPath); err == nil {
		raw, err := os.ReadFile(pqKeyPath)
		if err != nil || !json.Valid(raw) {
			return nil, errors.New(PQKeyMalformedReason)
		}
		pq = &TrustBundlePQ{GatewayJWK: raw}
		if sig, err := os.ReadFile(filepath.Join(dir, pqTrustBundleFile)); err == nil {
			pq.Signature = jsTrim(string(sig))
		}
	}
	bundlePath := filepath.Join(dir, trustBundleFile)
	jws, err := os.ReadFile(bundlePath)
	if err != nil {
		return nil, fmt.Errorf("no trust bundle at %s — export one with `intyga trust-bundle export` while the gateway is reachable", bundlePath)
	}
	keyPath := filepath.Join(dir, gatewayKeyFile)
	jwk, err := os.ReadFile(keyPath)
	if err != nil || !json.Valid(jwk) {
		return nil, fmt.Errorf("no pinned gateway key at %s", keyPath)
	}
	return VerifyTrustBundleWithPQ(jsTrim(string(jws)), jwk, asOf, pq)
}

// ApproverAnchor builds a DID-mode trust anchor from the bundle.
//
// DID mode, not PublicKeys mode, and that is load-bearing: quorum must count distinct APPROVERS, and
// a delegation (DIV §5a.6) names identities that cannot be enforced against an unverified signerDid.
// Flattening every key into one allowlist would let one approver holding a software key and two
// passkeys satisfy a 3-of-N quorum alone.
//
// limitToDids narrows the eligible set; nil means every approver for BundleAnchorOrdinary (an empty,
// non-nil slice narrows to nobody). BundleAnchorOfflineIntent requires an explicit DID restriction, so
// every offline key in a tenant bundle cannot become eligible for one action merely because its caller
// omitted the action's approver set.
//
// Eligibility is limitToDids alone, but the resolver knows the keys of EVERY bundle approver, so the
// verifier can refuse a witness that reuses an excluded identity's key under an eligible alias
// (DIV §4.4.6). excludedDids are the identities the signed requirement bars (excludedSignerDids, and
// under requesterCannotApprove the requester and its credential issuer): their ControllerKeys facts
// are merged into what the resolver returns for them, never into an eligible approver's keys.
//
// ApproverAnchor FAILS CLOSED: where ApproverAnchorChecked returns an error — an offline-intent
// anchor without a DID restriction, or malformed ControllerKeys — it returns an empty anchor that
// trusts nobody. Prefer ApproverAnchorChecked, which reports why.
func ApproverAnchor(bundle *TrustBundle, limitToDids []string, purpose BundleAnchorPurpose, excludedDids ...string) verify.ApproverTrustAnchor {
	anchor, err := ApproverAnchorChecked(bundle, limitToDids, purpose, excludedDids...)
	if err != nil {
		return verify.ApproverTrustAnchor{ResolveKeys: func(string) []string { return nil }}
	}
	return anchor
}

// ApproverAnchorChecked is ApproverAnchor with the refusals the reference throws returned as errors,
// with the reference's messages: "offline-intent anchors require an explicit eligible DID restriction"
// (checked first), and "Malformed controller key facts" whenever ControllerKeys is present and
// malformed, whichever DIDs are excluded.
func ApproverAnchorChecked(bundle *TrustBundle, limitToDids []string, purpose BundleAnchorPurpose, excludedDids ...string) (verify.ApproverTrustAnchor, error) {
	if purpose == BundleAnchorOfflineIntent && limitToDids == nil {
		return verify.ApproverTrustAnchor{}, errors.New("offline-intent anchors require an explicit eligible DID restriction")
	}
	var order []string
	byDID := map[string][]string{}
	if bundle != nil {
		for _, a := range bundle.Approvers {
			keys := append([]string(nil), a.PublicKeys...)
			if purpose == BundleAnchorOfflineIntent {
				keys = append(keys, a.OfflinePublicKeys...)
			}
			// A DID listed twice resolves to its LAST entry's keys, as the reference's Map does.
			byDID[a.DID] = keys
			if limitToDids != nil && !containsString(limitToDids, a.DID) {
				continue
			}
			if !containsString(order, a.DID) {
				order = append(order, a.DID)
			}
		}
		if bundle.ControllerKeys != nil {
			if !validControllerKeys(*bundle.ControllerKeys) {
				return verify.ApproverTrustAnchor{}, errors.New("Malformed controller key facts")
			}
			for _, did := range excludedDids {
				facts, ok := (*bundle.ControllerKeys)[did]
				if !ok || facts == nil {
					continue
				}
				// The union, deduplicated as the reference's Set is — the existing keys included.
				byDID[did] = uniqueStrings(append(append([]string(nil), byDID[did]...), facts...))
			}
		}
	}
	return verify.ApproverTrustAnchor{
		DIDs: order,
		ResolveKeys: func(did string) []string {
			keys, ok := byDID[did]
			if !ok {
				return nil
			}
			return append([]string{}, keys...)
		},
	}, nil
}

// RequirementFor resolves the approval requirement for an action from the bundle's offline policy
// projection, with the exact-ID selection of approval policy version 3 (SelectExactApprovalRule).
//
// display is accepted for parity with the other SDKs and is never read: display text does not select
// a rule. It reports false — a refusal, with no default to fall back on — when the bundle is not a
// valid v1 bundle, the action is unmatched, the policy conflicts, the rule names fewer distinct
// approvers than its quorum, or the rule uses a control an offline ceremony cannot reproduce
// (requireAttestedRequester, allowedIssuers, escalation, an auto-approve requester). A rule with
// requesterCannotApprove also reports false unless exactly one requester DID is given and the
// bundle's signed requesterControllers has an entry for it (DIV §5a.4).
func RequirementFor(bundle *TrustBundle, actionType, display string, requesterDID ...string) (ResolvedRequirement, bool) {
	_ = display // never an authorization input
	if bundle == nil || (bundle.V != 1 && bundle.V != 2 && bundle.V != 3) || bundle.Type != DivTrustBundleType ||
		(bundle.UnmatchedActionPolicy != "DENY" && bundle.UnmatchedActionPolicy != "BASELINE") {
		return ResolvedRequirement{}, false
	}
	for _, p := range bundle.Policy {
		if !validBundlePolicy(p, bundle.V) {
			return ResolvedRequirement{}, false
		}
	}
	i, err := SelectExactApprovalRule(policyRules(bundle.Policy), actionType, bundle.UnmatchedActionPolicy)
	if err != nil || i < 0 {
		return ResolvedRequirement{}, false
	}
	winner := bundle.Policy[i]
	if int64(len(distinctStrings(winner.ApproverDids))) < winner.RequiredApprovals ||
		winner.RequireAttestedRequester ||
		len(winner.AllowedIssuers) > 0 ||
		(winner.EscalateAfterSeconds != nil && *winner.EscalateAfterSeconds != 0) ||
		truthy(winner.AutoApproveRequesterDid) {
		return ResolvedRequirement{}, false
	}
	aaguids := append([]string{}, winner.AllowedAaguids...)
	// Sorted and deduplicated, as in the reference: the SET is the policy.
	var policyExcluded *[]string
	if winner.ExcludedSignerDIDs != nil {
		excluded := uniqueStrings(append([]string{}, (*winner.ExcludedSignerDIDs)...))
		sort.Slice(excluded, func(i, j int) bool { return utf16Less(excluded[i], excluded[j]) })
		policyExcluded = &excluded
	}
	approvers := append([]string{}, winner.ApproverDids...)
	resolved := ResolvedRequirement{
		Requirement: verify.ApprovalRequirement{
			// Fits an int: it is at most the number of distinct approvers, checked above.
			RequiredApprovals:      int(max(1, winner.RequiredApprovals)),
			RequireHardwareKey:     winner.RequireHardwareKey,
			AllowedAaguids:         aaguids,
			RequesterCannotApprove: winner.RequesterCannotApprove,
			SignerClass:            "human",
			ExcludedSignerDIDs:     policyExcluded,
			// Carried, never dropped: the offline ceremony refuses it explicitly (DIV §5a.3 step 4)
			// and a relying party's step-3d floor built from this requirement keeps demanding it.
			RequireEnrolledDevice: winner.RequireEnrolledDevice,
			RequirePostQuantum:    winner.RequirePostQuantum,
		},
		ApproverDids: approvers,
	}
	if resolved.Requirement.RequesterCannotApprove {
		// DIV §5a.4: a four-eyes requirement is incomplete without the requester's controllers, so it
		// is refused when no requester is given, exactly as when its controller entry is missing —
		// the rule's own exclusions alone would be the requester-only fallback the spec rules out.
		if len(requesterDID) != 1 || bundle.RequesterControllers == nil {
			return ResolvedRequirement{}, false
		}
		for requester, controllers := range *bundle.RequesterControllers {
			if !validBundleDID(requester) || !allBundleDIDs(controllers) {
				return ResolvedRequirement{}, false
			}
		}
		controllers, present := (*bundle.RequesterControllers)[requesterDID[0]]
		if !present {
			return ResolvedRequirement{}, false
		}
		excluded := append([]string{}, controllers...)
		if resolved.Requirement.ExcludedSignerDIDs != nil {
			excluded = append(excluded, (*resolved.Requirement.ExcludedSignerDIDs)...)
		}
		excluded = uniqueStrings(excluded)
		sort.Slice(excluded, func(i, j int) bool { return utf16Less(excluded[i], excluded[j]) })
		resolved.Requirement.ExcludedSignerDIDs = &excluded
	}
	return resolved, true
}

// validBundlePolicy is the typed form of the reference's validBundlePolicy: a typed entry always has
// every field, so what remains is the value constraints. A typed entry carries RequireEnrolledDevice
// only as true, which version 1 never admits (DIV §5a.4).
func validBundlePolicy(p BundlePolicy, version int) bool {
	if p.RequireEnrolledDevice && version != 2 && version != 3 {
		return false
	}
	// ADR 032: version 3 only, and never with a hardware requirement no dual witness meets.
	if p.RequirePostQuantum && (version != 3 || p.RequireHardwareKey || len(p.AllowedAaguids) > 0) {
		return false
	}
	if p.SignerClass != "human" || jsTrim(p.ActionPattern) == "" ||
		p.RequiredApprovals < 1 || p.RequiredApprovals > maxSafeInteger {
		return false
	}
	for _, list := range [][]string{p.ApproverDids, p.AllowedAaguids, p.AllowedIssuers, p.EscalationApproverDids} {
		for _, v := range list {
			if v == "" {
				return false
			}
		}
	}
	if p.ExcludedSignerDIDs != nil && !allBundleDIDs(*p.ExcludedSignerDIDs) {
		return false
	}
	if p.EscalateAfterSeconds != nil && (*p.EscalateAfterSeconds < 1 || *p.EscalateAfterSeconds > maxSafeInteger) {
		return false
	}
	return p.AutoApproveDayOfWeek == nil || (*p.AutoApproveDayOfWeek >= 0 && *p.AutoApproveDayOfWeek <= 6)
}

// trustBundleFromJSON validates a decoded payload exactly as the reference does — field by field, on
// the JSON value itself, so a field that is absent is told apart from one that is false or empty —
// and only then builds the typed bundle from the validated values. Building it from the generic value
// rather than decoding the bytes a second time matters: encoding/json matches keys
// case-insensitively, so a second decode could read a "Policy" that the checks never saw.
func trustBundleFromJSON(obj map[string]interface{}) (*TrustBundle, error) {
	// DIV §5a.4: version 2 exists only to carry requireEnrolledDevice and version 3 only to carry
	// requirePostQuantum, so a version 2 bundle with no device entry (or with a post-quantum entry) and
	// a version 3 bundle with no post-quantum entry are unsupported versions — one policy has one form,
	// and the refusal (and its order) stays exactly what a version 1 reader reports for any unknown one.
	deviceRule, pqRule := false, false
	if entries, ok := obj["policy"].([]interface{}); ok {
		for _, entry := range entries {
			if m, ok := entry.(map[string]interface{}); ok {
				if m["requireEnrolledDevice"] == true {
					deviceRule = true
				}
				if m["requirePostQuantum"] == true {
					pqRule = true
				}
			}
		}
	}
	v, ok := obj["v"].(float64)
	if obj["type"] != DivTrustBundleType || !ok || (v != 1 && !(v == 2 && deviceRule && !pqRule) && !(v == 3 && pqRule)) {
		return nil, errors.New("unsupported trust bundle type or version")
	}
	version := int(v)
	tenantID, ok := obj["tenantId"].(string)
	if !ok || tenantID == "" {
		return nil, errors.New("trust bundle tenantId must be a non-empty string")
	}
	var webauthn *BundleWebAuthn
	if raw, present := obj["webauthn"]; present {
		pins, _ := raw.(map[string]interface{})
		origin, _ := pins["origin"].(string)
		rpID, _ := pins["rpId"].(string)
		if origin == "" || rpID == "" {
			return nil, errors.New("invalid trust bundle WebAuthn expectations")
		}
		webauthn = &BundleWebAuthn{Origin: origin, RpID: rpID}
	}
	unmatched, _ := obj["unmatchedActionPolicy"].(string)
	if unmatched != "DENY" && unmatched != "BASELINE" {
		return nil, errors.New("trust bundle has no valid unmatched-action decision")
	}
	rawApprovers, ok := obj["approvers"].([]interface{})
	if !ok || len(rawApprovers) == 0 {
		return nil, errors.New("trust bundle names no approvers")
	}
	approvers := make([]BundleApprover, 0, len(rawApprovers))
	for _, ra := range rawApprovers {
		a, ok := approverFromJSON(ra)
		if !ok {
			return nil, errors.New("invalid bundle approver keys")
		}
		approvers = append(approvers, a)
	}
	// A key listed as both ordinary and offline-only would undo the split the second list exists for.
	// Compared by alias identity (ADR 032): a dual key and its P-256 component, or two dual keys
	// sharing one, are the same key here, as are two encodings of one P-256 key.
	ordinary := map[string]bool{}
	for _, a := range approvers {
		for _, k := range a.PublicKeys {
			ordinary[verify.SigningKeyAliasIdentity(k)] = true
		}
	}
	for _, a := range approvers {
		for _, k := range a.OfflinePublicKeys {
			if ordinary[verify.SigningKeyAliasIdentity(k)] {
				return nil, errors.New("trust bundle lists an offline signing key as an ordinary key")
			}
		}
	}
	var controllerKeys *map[string][]string
	if raw, present := obj["controllerKeys"]; present {
		mapping, ok := raw.(map[string]interface{})
		if !ok {
			return nil, errors.New("trust bundle carries malformed controller key facts")
		}
		parsed := map[string][]string{}
		for did, value := range mapping {
			keys, ok := nonEmptyStrings(value)
			if !ok || !validBundleDID(did) {
				return nil, errors.New("trust bundle carries malformed controller key facts")
			}
			parsed[did] = keys
		}
		controllerKeys = &parsed
	}
	var requesterControllers *map[string][]string
	if raw, present := obj["requesterControllers"]; present {
		mapping, ok := raw.(map[string]interface{})
		if !ok {
			return nil, errors.New("trust bundle carries malformed requester controllers")
		}
		parsed := map[string][]string{}
		for requester, value := range mapping {
			if !validBundleDID(requester) {
				return nil, errors.New("trust bundle carries malformed requester controllers")
			}
			controllers, ok := nonEmptyStrings(value)
			if !ok || !allBundleDIDs(controllers) {
				return nil, errors.New("trust bundle carries malformed requester controllers")
			}
			parsed[requester] = controllers
		}
		requesterControllers = &parsed
	}
	rawPolicy, ok := obj["policy"].([]interface{})
	if !ok {
		return nil, errors.New("trust bundle carries invalid or incomplete policy")
	}
	policy := make([]BundlePolicy, 0, len(rawPolicy))
	for _, rp := range rawPolicy {
		p, ok := bundlePolicyFromJSON(rp, version)
		if !ok {
			return nil, errors.New("trust bundle carries invalid or incomplete policy")
		}
		policy = append(policy, p)
	}
	issuedAt, _ := obj["issuedAt"].(string)
	expiresAt, _ := obj["expiresAt"].(string)
	return &TrustBundle{
		V:                     version,
		Type:                  DivTrustBundleType,
		TenantID:              tenantID,
		WebAuthn:              webauthn,
		Approvers:             approvers,
		Policy:                policy,
		UnmatchedActionPolicy: unmatched,
		IssuedAt:              issuedAt,
		ExpiresAt:             expiresAt,
		RequesterControllers:  requesterControllers,
		ControllerKeys:        controllerKeys,
	}, nil
}

// validControllerKeys mirrors the reference: every DID valid and every key a non-empty string.
func validControllerKeys(mapping map[string][]string) bool {
	for did, keys := range mapping {
		if !validBundleDID(did) {
			return false
		}
		for _, key := range keys {
			if key == "" {
				return false
			}
		}
	}
	return true
}

func validBundleDID(value string) bool {
	if len(value) > 4096 || !utf8.ValidString(value) || !strings.HasPrefix(value, "did:") || len(value) == 4 {
		return false
	}
	for _, r := range value {
		if r <= 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func allBundleDIDs(values []string) bool {
	for _, value := range values {
		if !validBundleDID(value) {
			return false
		}
	}
	return true
}

func approverFromJSON(raw interface{}) (BundleApprover, bool) {
	a, ok := raw.(map[string]interface{})
	if !ok {
		return BundleApprover{}, false
	}
	did, ok := a["did"].(string)
	if !ok || did == "" {
		return BundleApprover{}, false
	}
	keys, ok := nonEmptyStrings(a["publicKeys"])
	if !ok || len(keys) == 0 {
		return BundleApprover{}, false
	}
	out := BundleApprover{DID: did, PublicKeys: keys}
	if rawOffline, present := a["offlinePublicKeys"]; present {
		offline, ok := nonEmptyStrings(rawOffline)
		if !ok {
			return BundleApprover{}, false
		}
		out.OfflinePublicKeys = offline
	}
	return out, true
}

// bundlePolicyFromJSON is the reference's validBundlePolicy on the JSON value, plus the conversion.
// Every field of a v1 entry is required; the nullable ones must be present as null.
func bundlePolicyFromJSON(raw interface{}, version int) (BundlePolicy, bool) {
	p, ok := raw.(map[string]interface{})
	if !ok || p["signerClass"] != "human" {
		return BundlePolicy{}, false
	}
	var out BundlePolicy
	out.SignerClass = "human"
	// DIV §5a.4: version 2 admits `requireEnrolledDevice: true` and nothing else under that key; a
	// version 1 bundle never carries it, so an older reader cannot meet it read as weaker.
	if value, present := p["requireEnrolledDevice"]; present {
		if (version != 2 && version != 3) || value != true {
			return BundlePolicy{}, false
		}
		out.RequireEnrolledDevice = true
	}
	// ADR 032: version 3 only, only `true`, and never with a hardware requirement no dual witness meets.
	if value, present := p["requirePostQuantum"]; present {
		aaguids, _ := p["allowedAaguids"].([]interface{})
		if version != 3 || value != true || p["requireHardwareKey"] == true || len(aaguids) > 0 {
			return BundlePolicy{}, false
		}
		out.RequirePostQuantum = true
	}
	pattern, ok := p["actionPattern"].(string)
	if !ok || jsTrim(pattern) == "" {
		return BundlePolicy{}, false
	}
	out.ActionPattern = pattern
	required, ok := safeInteger(p["requiredApprovals"])
	if !ok || required < 1 {
		return BundlePolicy{}, false
	}
	out.RequiredApprovals = required
	for field, dst := range map[string]*bool{
		"requireHardwareKey":       &out.RequireHardwareKey,
		"requesterCannotApprove":   &out.RequesterCannotApprove,
		"requireAttestedRequester": &out.RequireAttestedRequester,
	} {
		v, ok := p[field].(bool)
		if !ok {
			return BundlePolicy{}, false
		}
		*dst = v
	}
	for field, dst := range map[string]*[]string{
		"approverDids":           &out.ApproverDids,
		"allowedAaguids":         &out.AllowedAaguids,
		"allowedIssuers":         &out.AllowedIssuers,
		"escalationApproverDids": &out.EscalationApproverDids,
	} {
		v, ok := nonEmptyStrings(p[field])
		if !ok {
			return BundlePolicy{}, false
		}
		*dst = v
	}
	if rawExcluded, present := p["excludedSignerDids"]; present {
		excluded, ok := nonEmptyStrings(rawExcluded)
		// A set: a repeated DID is accepted, as in the reference, and deduplicated when signed.
		if !ok || !allBundleDIDs(excluded) {
			return BundlePolicy{}, false
		}
		out.ExcludedSignerDIDs = &excluded
	}
	escalate, present := p["escalateAfterSeconds"]
	if !present {
		return BundlePolicy{}, false
	}
	if escalate != nil {
		seconds, ok := safeInteger(escalate)
		if !ok || seconds < 1 {
			return BundlePolicy{}, false
		}
		out.EscalateAfterSeconds = &seconds
	}
	for field, dst := range map[string]**string{
		"autoApproveRequesterDid": &out.AutoApproveRequesterDid,
		"autoApproveWindowStart":  &out.AutoApproveWindowStart,
		"autoApproveWindowEnd":    &out.AutoApproveWindowEnd,
	} {
		v, present := p[field]
		if !present {
			return BundlePolicy{}, false
		}
		if v != nil {
			s, ok := v.(string)
			if !ok {
				return BundlePolicy{}, false
			}
			*dst = &s
		}
	}
	day, present := p["autoApproveDayOfWeek"]
	if !present {
		return BundlePolicy{}, false
	}
	if day != nil {
		d, ok := day.(float64)
		if !ok || d != math.Trunc(d) || d < 0 || d > 6 {
			return BundlePolicy{}, false
		}
		dow := int(d)
		out.AutoApproveDayOfWeek = &dow
	}
	// Not validated by the reference either, but read when present: LostApprovalConstraints compares
	// them, and the gateway's own rule shape carries them.
	for field, dst := range map[string]*[]string{
		"approverGroupIds":   &out.ApproverGroupIds,
		"escalationGroupIds": &out.EscalationGroupIds,
	} {
		if v, present := p[field]; present && v != nil {
			list, ok := nonEmptyStrings(v)
			if !ok {
				return BundlePolicy{}, false
			}
			*dst = list
		}
	}
	for field, dst := range map[string]*json.RawMessage{
		"selectionRank": &out.SelectionRank,
		"selectionKey":  &out.SelectionKey,
	} {
		if v, present := p[field]; present {
			b, err := json.Marshal(v)
			if err != nil {
				return BundlePolicy{}, false
			}
			*dst = b
		}
	}
	return out, true
}

// nonEmptyStrings accepts a JSON array whose every element is a non-empty string.
func nonEmptyStrings(raw interface{}) ([]string, bool) {
	list, ok := raw.([]interface{})
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(list))
	for _, v := range list {
		s, ok := v.(string)
		if !ok || s == "" {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// safeInteger is Number.isSafeInteger on a decoded JSON value.
func safeInteger(raw interface{}) (int64, bool) {
	f, ok := raw.(float64)
	if !ok || f != math.Trunc(f) || math.Abs(f) > maxSafeInteger {
		return 0, false
	}
	return int64(f), true
}

func rsaKeyFromJWK(raw json.RawMessage) (*rsa.PublicKey, error) {
	// RS256 means an RSA key. A pinned EC key would otherwise have the KEY choose the algorithm —
	// the confusion the alg check exists to prevent. Checked on the generic value, as the reference
	// reads `kty`: a key that is not even an object is "not an RSA JWK", like one with another kty.
	var generic map[string]interface{}
	if err := json.Unmarshal(raw, &generic); err != nil || generic["kty"] != "RSA" {
		return nil, errors.New("pinned gateway key must be an RSA JWK")
	}
	var jwk struct {
		N string `json:"n"`
		E string `json:"e"`
	}
	if err := json.Unmarshal(raw, &jwk); err != nil {
		return nil, errors.New("pinned gateway key is unusable: not a JSON Web Key")
	}
	n, err := decodeBase64URL(jwk.N)
	if err != nil || len(n) == 0 {
		return nil, errors.New("pinned gateway key is unusable: modulus n is not base64url")
	}
	e, err := decodeBase64URL(jwk.E)
	if err != nil || len(e) == 0 || len(e) > 4 {
		return nil, errors.New("pinned gateway key is unusable: exponent e is not a valid base64url integer")
	}
	exponent := new(big.Int).SetBytes(e).Int64()
	if exponent < 3 || exponent > math.MaxInt32 {
		return nil, errors.New("pinned gateway key is unusable: exponent e is out of range")
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(exponent)}, nil
}

// decodeBase64URL decodes a JWS segment or JWK member: base64url or base64, padded or not — the
// leniency of the reference's Buffer.from(s.replace(-→+, _→/), "base64") for these signed or pinned
// inputs, short of its silently skipping invalid characters. Envelopes use decodeStrictBase64URL.
func decodeBase64URL(s string) ([]byte, error) {
	s = strings.TrimRight(s, "=")
	s = strings.NewReplacer("-", "+", "_", "/").Replace(s)
	return base64.RawStdEncoding.DecodeString(s)
}

// strictBase64URL is the envelope alphabet: base64url, optionally padded. A character outside it is
// refused rather than skipped — Go's decoder would otherwise drop CR and LF, and the reference's
// decoder drops anything — so a paste with stray text never decodes to something other than was sent.
var strictBase64URL = regexp.MustCompile(`^[A-Za-z0-9_-]*={0,2}$`)

// decodeStrictBase64URL decodes the payload of a DIV1: or SIG1: envelope.
func decodeStrictBase64URL(s string) ([]byte, error) {
	if !strictBase64URL.MatchString(s) {
		return nil, errors.New("not base64url")
	}
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// rfc3339DateTime is RFC 3339 §5.6 date-time, strictly — the DIV §6.2 grammar every port applies:
// four-digit year, uppercase T and Z, seconds present, a 1–9 digit fraction and an explicit zone.
// It mirrors parseSignedTime in verify-go (unexported there) and parseRfc3339Ms in @intyga/verify;
// change them together.
var rfc3339DateTime = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-]([0-9]{2}):([0-9]{2}))$`)

// parseTimestampMillis parses a strict RFC 3339 timestamp (DIV §6.2) to epoch milliseconds, the
// resolution of the reference. A bare date, a zone-less time, a date that does not exist, hour 24, a
// leap second and an offset beyond ±23:59 are all refused. time.RFC3339 alone accepts several of
// those, which the other ports refuse.
func parseTimestampMillis(s string) (int64, bool) {
	m := rfc3339DateTime.FindStringSubmatch(s)
	if m == nil {
		return 0, false
	}
	if m[3] != "" {
		h, _ := strconv.Atoi(m[3])
		mi, _ := strconv.Atoi(m[4])
		if h > 23 || mi > 59 {
			return 0, false
		}
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return 0, false
	}
	return t.UnixMilli(), true
}

// isoMillis formats t exactly as JavaScript's Date.prototype.toISOString: UTC, three fractional digits
// always, `Z`. time.RFC3339Nano would trim trailing zeros, and the signed bytes must not depend on
// whether the clock happened to land on a whole second.
func isoMillis(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}

func nowOr(asOf time.Time) time.Time {
	if asOf.IsZero() {
		return time.Now()
	}
	return asOf
}

func policyRules(policy []BundlePolicy) []PolicyRule {
	rules := make([]PolicyRule, len(policy))
	for i, p := range policy {
		rules[i] = p.PolicyRule
	}
	return rules
}

func hasBaseline(policy []BundlePolicy) bool {
	for _, p := range policy {
		if p.ActionPattern == "*" {
			return true
		}
	}
	return false
}

func containsString(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

func distinctStrings(list []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range list {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// jsDisplay renders a decoded JSON value as JavaScript's String(value) does, for refusal text that
// must read the same in every SDK: numbers in JavaScript's Number#toString form, arrays joined with
// commas, objects as "[object Object]".
func jsDisplay(v interface{}) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case string:
		return x
	case bool:
		if x {
			return "true"
		}
		return "false"
	case float64:
		return jsNumber(x)
	case []interface{}:
		parts := make([]string, len(x))
		for i, e := range x {
			if e != nil {
				parts[i] = jsDisplay(e)
			}
		}
		return strings.Join(parts, ",")
	case map[string]interface{}:
		return "[object Object]"
	}
	return fmt.Sprint(v)
}

// jsNumber is Number.prototype.toString for a finite double: plain digits in [1e-6, 1e21), the
// shortest round-trip exponent form outside it.
func jsNumber(f float64) string {
	if f == 0 {
		return "0"
	}
	if abs := math.Abs(f); abs >= 1e21 || abs < 1e-6 {
		s := strconv.FormatFloat(f, 'e', -1, 64)
		mantissa, exp, _ := strings.Cut(s, "e")
		sign := exp[:1]
		digits := strings.TrimLeft(exp[1:], "0")
		if digits == "" {
			digits = "0"
		}
		return mantissa + "e" + sign + digits
	}
	return strconv.FormatFloat(f, 'f', -1, 64)
}

// jsToFixed1 is Number.prototype.toFixed(1): the exact binary value rounded to one decimal, a tie
// going to the larger digit — not fmt's round-half-even, which prints 30.25 as "30.2" where the
// reference prints "30.3".
func jsToFixed1(x float64) string {
	neg := x < 0
	r := new(big.Rat).SetFloat64(math.Abs(x))
	if r == nil {
		return jsNumber(x)
	}
	r.Mul(r, big.NewRat(10, 1))
	r.Add(r, big.NewRat(1, 2))
	n := new(big.Int).Quo(r.Num(), r.Denom()) // floor: both are positive
	tenths := new(big.Int)
	whole, _ := new(big.Int).QuoRem(n, big.NewInt(10), tenths)
	out := whole.String() + "." + tenths.String()
	if neg && n.Sign() != 0 {
		out = "-" + out
	}
	return out
}
