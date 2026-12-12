package intyga

// The Go SDK against the shared offline-approval conformance vectors
// (packages/mcp-schemas/vectors/offline-approval-vectors.json, docs/OFFLINE-APPROVAL-SDK.md), run
// section by section the way the reference harness packages/sdk/src/offline-vectors.test.ts runs them.
// It reads the COMMITTED file, so a reference change that is not regenerated and ported fails here.

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	verify "github.com/intyga-dev/sdk-go/v2/verify"
)

const offlineVectorsPath = "vectors/offline-approval-vectors.json"

type vectorKey struct {
	Seed string `json:"seed"`
	SPKI string `json:"spki"`
}

type vectorPerson struct {
	DID  string               `json:"did"`
	Keys map[string]vectorKey `json:"keys"`
}

type offlineVectors struct {
	KeyDerivation string                  `json:"keyDerivation"`
	People        map[string]vectorPerson `json:"people"`
	GatewayJWK    json.RawMessage         `json:"gatewayJwk"`
	Bundle        json.RawMessage         `json:"bundle"`
	BundleJWS     string                  `json:"bundleJws"`
	TrustBundle   []struct {
		Name         string          `json:"name"`
		JWS          string          `json:"jws"`
		AsOf         string          `json:"asOf"`
		OK           bool            `json:"ok"`
		Bundle       json.RawMessage `json:"bundle"`
		Reason       *string         `json:"reason"`
		ReasonPrefix *string         `json:"reasonPrefix"`
		// GatewayJWK, when present, replaces the top-level pinned key for this case.
		GatewayJWK json.RawMessage `json:"gatewayJwk"`
		// ADR 032: the co-signature and the pinned ML-DSA-65 key (present exactly when pinned).
		PQSignature  string          `json:"pqSignature"`
		GatewayPQJWK json.RawMessage `json:"gatewayPqJwk"`
	} `json:"trustBundle"`
	BundleAnchor []struct {
		Name           string               `json:"name"`
		Purpose        BundleAnchorPurpose  `json:"purpose"`
		LimitToDids    []string             `json:"limitToDids"`
		ExcludedDids   []string             `json:"excludedDids"`
		Approvers      []BundleApprover     `json:"approvers"`
		ControllerKeys *map[string][]string `json:"controllerKeys"`
		OK             bool                 `json:"ok"`
		Reason         *string              `json:"reason"`
		ReasonPrefix   *string              `json:"reasonPrefix"`

		Expect struct {
			DIDs []string            `json:"dids"`
			Keys map[string][]string `json:"keys"`
		} `json:"expect"`
	} `json:"bundleAnchor"`
	RequirementFor []struct {
		Name                  string               `json:"name"`
		Policy                []BundlePolicy       `json:"policy"`
		UnmatchedActionPolicy string               `json:"unmatchedActionPolicy"`
		ActionType            string               `json:"actionType"`
		Display               string               `json:"display"`
		RequesterDID          *string              `json:"requesterDid"`
		RequesterControllers  *map[string][]string `json:"requesterControllers"`
		BundleVersion         *int                 `json:"bundleVersion"` // sets the bundle's v (DIV §5a.4)
		Expect                json.RawMessage      `json:"expect"`
	} `json:"requirementFor"`
	TrustAnchorFile []struct {
		Name         string             `json:"name"`
		Text         string             `json:"text"`
		Purpose      TrustAnchorPurpose `json:"purpose"`
		OK           bool               `json:"ok"`
		Expect       json.RawMessage    `json:"expect"`
		Reason       *string            `json:"reason"`
		ReasonPrefix *string            `json:"reasonPrefix"`
	} `json:"trustAnchorFile"`
	CreateChallenge []struct {
		Name  string `json:"name"`
		Input struct {
			Target                     string                   `json:"target"`
			ActionType                 string                   `json:"actionType"`
			Display                    string                   `json:"display"`
			Params                     map[string]interface{}   `json:"params"`
			BundleTenantID             json.RawMessage          `json:"bundleTenantId"`
			BundleRequesterControllers json.RawMessage          `json:"bundleRequesterControllers"`
			BundleVersion              *int                     `json:"bundleVersion"` // replaces the base bundle's v (DIV §5a.4)
			BundlePolicy               []BundlePolicy           `json:"bundlePolicy"`  // replaces the base bundle's policy
			WindowMinutes              *float64                 `json:"windowMinutes"`
			Nonce                      *string                  `json:"nonce"`
			Requester                  verify.RequesterIdentity `json:"requester"`
			AsOf                       string                   `json:"asOf"`
			Delegation                 *struct {
				DelegatedTo     []string `json:"delegatedTo"`
				DelegatedQuorum int      `json:"delegatedQuorum"`
				Nonce           string   `json:"nonce"`
				TenantID        string   `json:"tenantId"`
			} `json:"delegation"`
		} `json:"input"`
		OK           bool                       `json:"ok"`
		Expect       map[string]json.RawMessage `json:"expect"`
		Reason       *string                    `json:"reason"`
		ReasonPrefix *string                    `json:"reasonPrefix"`
	} `json:"createChallenge"`
	ChallengeEnvelope []struct {
		Name         string          `json:"name"`
		Envelope     string          `json:"envelope"`
		OK           bool            `json:"ok"`
		Expect       json.RawMessage `json:"expect"`
		Reason       *string         `json:"reason"`
		ReasonPrefix *string         `json:"reasonPrefix"`
	} `json:"challengeEnvelope"`
	SignatureEnvelope struct {
		Encode []struct {
			Witness  verify.ApprovalWitness `json:"witness"`
			Envelope string                 `json:"envelope"`
		} `json:"encode"`
		Decode []struct {
			Name         string          `json:"name"`
			Envelope     string          `json:"envelope"`
			OK           bool            `json:"ok"`
			Witness      json.RawMessage `json:"witness"`
			Reason       *string         `json:"reason"`
			ReasonPrefix *string         `json:"reasonPrefix"`
		} `json:"decode"`
	} `json:"signatureEnvelope"`
	SignChallenge []struct {
		Name     string `json:"name"`
		Envelope string `json:"envelope"`
		Signer   struct {
			Person  string `json:"person"`
			Key     string `json:"key"`
			DualKey string `json:"dualKey"` // ADR 032: names a dualKeys entry
		} `json:"signer"`
		SignerDID    string  `json:"signerDid"`
		AsOf         string  `json:"asOf"`
		OK           bool    `json:"ok"`
		Reason       *string `json:"reason"`
		ReasonPrefix *string `json:"reasonPrefix"`

		Expect struct {
			SignerDID       string `json:"signerDid"`
			SignerPublicKey string `json:"signerPublicKey"`
			SigAlg          string `json:"sigAlg"`
		} `json:"expect"`
	} `json:"signChallenge"`
	Delegations     map[string]json.RawMessage `json:"delegations"`
	RequesterDID    string                     `json:"requesterDid"`
	OfflineApproval []struct {
		Name   string `json:"name"`
		Action struct {
			Target     string                 `json:"target"`
			ActionType string                 `json:"actionType"`
			Display    string                 `json:"display"`
			Params     map[string]interface{} `json:"params"`
		} `json:"action"`
		Signers []struct {
			Raw      *string `json:"raw"`
			Person   string  `json:"person"`
			Key      string  `json:"key"`
			ClaimDid string  `json:"claimDid"`
			DualKey  string  `json:"dualKey"`
		} `json:"signers"`
		GatewayJWK          json.RawMessage   `json:"gatewayJwk"`
		PQSignature         *string           `json:"pqSignature"`
		GatewayPQJWK        json.RawMessage   `json:"gatewayPqJwk"`
		Delegation          string            `json:"delegation"`
		RequesterDID        string            `json:"requesterDid"`
		DelegationArtifacts []json.RawMessage `json:"delegationArtifacts"`
		BufferFailure       bool              `json:"bufferFailure"`
		BundleJWS           string            `json:"bundleJws"`
		AsOf                string            `json:"asOf"`
		OK                  bool              `json:"ok"`
		Reason              *string           `json:"reason"`
		ReasonPrefix        *string           `json:"reasonPrefix"`

		Expect struct {
			Signers       []string `json:"signers"`
			ViaDelegation *string  `json:"viaDelegation"`
		} `json:"expect"`
	} `json:"offlineApproval"`
	// DualKeys are ADR 032 dual offline keys: P-256 from p256Seed (keyDerivation), ML-DSA-65 from
	// xi = SHA-256(UTF-8(mlDsaSeed)); publicKey is the 2065-byte dual encoding.
	DualKeys map[string]vectorDualKey `json:"dualKeys"`
}

type vectorDualKey struct {
	DID       string `json:"did"`
	P256Seed  string `json:"p256Seed"`
	MLDSASeed string `json:"mlDsaSeed"`
	PublicKey string `json:"publicKey"`
}

func (v *offlineVectors) dualKey(t *testing.T, id string) vectorDualKey {
	t.Helper()
	k, ok := v.DualKeys[id]
	if !ok {
		t.Fatalf("no dual key %s", id)
	}
	return k
}

// dualKeyPEM is the dual key as the two-block PEM a dual offline key file holds: P-256 PKCS#8, then
// the ML-DSA-65 seed-only PKCS#8 (RFC 9881 `seed [0]`) carrying xi = SHA-256(UTF-8(mlDsaSeed)).
// Building it needs no ML-DSA implementation.
func dualKeyPEM(t *testing.T, k vectorDualKey) string {
	t.Helper()
	ecDER, err := x509.MarshalPKCS8PrivateKey(keyFromSeed(t, k.P256Seed))
	if err != nil {
		t.Fatal(err)
	}
	xi := sha256.Sum256([]byte(k.MLDSASeed))
	prefix, _ := hex.DecodeString("3034020100300b060960864801650304031204228020")
	mlDER := append(prefix, xi[:]...)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER})) +
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: mlDER}))
}

// dualWitnessEnvelope signs payload with a vector dual key. Without ML-DSA (Go < 1.27) the ML-DSA half
// is zero bytes: the witness is then well-formed and must be refused as unsupported, never counted.
func (v *offlineVectors) dualWitnessEnvelope(t *testing.T, id, payload string) string {
	t.Helper()
	k := v.dualKey(t, id)
	var sig string
	if ml := mlDsaSignerFromSeed(t, k.MLDSASeed); ml != nil {
		var err error
		if sig, err = verify.SignDual(payload, keyFromSeed(t, k.P256Seed), ml); err != nil {
			t.Fatal(err)
		}
	} else {
		ec, _ := base64.StdEncoding.DecodeString(signES256(t, keyFromSeed(t, k.P256Seed), payload))
		sig = base64.StdEncoding.EncodeToString(append(ec, make([]byte, verify.MLDSA65SignatureLength)...))
	}
	alg := verify.DualSigAlg
	return EncodeSignatureEnvelope(verify.ApprovalWitness{SignerDID: k.DID, SignerPublicKey: k.PublicKey, Signature: sig, SigAlg: &alg})
}

func loadOfflineVectors(t *testing.T) *offlineVectors {
	t.Helper()
	data, err := os.ReadFile(offlineVectorsPath)
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var v offlineVectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	return &v
}

var p256Order, _ = new(big.Int).SetString("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)

// keyFromSeed derives an approver key as keyDerivation states:
// d = (uint256_be(SHA-256(utf8(seed))) mod (n − 1)) + 1.
func keyFromSeed(t *testing.T, seed string) *ecdsa.PrivateKey {
	t.Helper()
	h := sha256.Sum256([]byte(seed))
	d := new(big.Int).SetBytes(h[:])
	d.Mod(d, new(big.Int).Sub(p256Order, big.NewInt(1)))
	d.Add(d, big.NewInt(1))
	ek, err := ecdh.P256().NewPrivateKey(d.FillBytes(make([]byte, 32)))
	if err != nil {
		t.Fatalf("derive %q: %v", seed, err)
	}
	point := ek.PublicKey().Bytes() // 0x04 ‖ X ‖ Y
	return &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(point[1:33]),
			Y:     new(big.Int).SetBytes(point[33:]),
		},
		D: d,
	}
}

func (v *offlineVectors) key(t *testing.T, person, kind string) vectorKey {
	t.Helper()
	k, ok := v.People[person].Keys[kind]
	if !ok {
		t.Fatalf("%s has no %s key", person, kind)
	}
	return k
}

// signES256 signs payload as the vectors' signers do: ES256, IEEE P1363 (r‖s), base64.
func signES256(t *testing.T, key *ecdsa.PrivateKey, payload string) string {
	t.Helper()
	digest := sha256.Sum256([]byte(payload))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	return base64.StdEncoding.EncodeToString(raw)
}

func (v *offlineVectors) bundle(t *testing.T) *TrustBundle {
	t.Helper()
	var b TrustBundle
	if err := json.Unmarshal(v.Bundle, &b); err != nil {
		t.Fatalf("parse bundle: %v", err)
	}
	return &b
}

// wholeMinutes converts a JSON window to the int CreateOfflineChallenge takes, refusing a fractional
// one as the reference does (Number.isSafeInteger).
func wholeMinutes(f *float64) (*int, error) {
	if f == nil {
		return nil, nil
	}
	if *f != math.Trunc(*f) || math.Abs(*f) > maxSafeInteger {
		return nil, errors.New("windowMinutes must be a whole number of minutes")
	}
	w := int(*f)
	return &w, nil
}

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	tm, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t.Fatalf("parse time %q: %v", s, err)
	}
	return tm
}

// sameJSON compares a Go value with expected JSON the way assert.deepEqual compares parsed objects:
// both sides are reduced to generic JSON values first.
func sameJSON(t *testing.T, got interface{}, want json.RawMessage) bool {
	t.Helper()
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	// Generic on purpose: this compares arbitrary JSON values of test fixtures, never input to the SDK.
	// nosemgrep: go.lang.security.deserialization.unsafe-deserialization-interface.go-unsafe-deserialization-interface
	var g, w interface{}
	if err := json.Unmarshal(encoded, &g); err != nil {
		t.Fatalf("unmarshal got: %v", err)
	}
	if err := json.Unmarshal(want, &w); err != nil {
		t.Fatalf("unmarshal want: %v", err)
	}
	return reflect.DeepEqual(g, w)
}

// assertReason checks a refusal against the reference text: `reason` exactly, or `reasonPrefix` where
// the reference embeds a platform library's own message. A refusal vector must carry one of them.
func assertReason(t *testing.T, name string, reason, prefix *string, err error) {
	t.Helper()
	got := ""
	if err != nil {
		got = err.Error()
	}
	switch {
	case reason != nil:
		if want := localizedReason(t, *reason); got != want {
			t.Errorf("%s: reason\n got %q\nwant %q", name, got, want)
		}
	case prefix != nil:
		if want := localizedReason(t, *prefix); !strings.HasPrefix(got, want) {
			t.Errorf("%s: reason %q lacks prefix %q", name, got, want)
		}
	default:
		t.Errorf("%s: a refusal vector must carry reason or reasonPrefix", name)
	}
}

// localizedReason rewrites the TypeScript API names in an expected reason into Go's, from
// packages/mcp-schemas/vectors/api-name-hints.json: every token, longest first, becomes a
// placeholder, then every placeholder becomes the Go spelling (a single pass). The Go map must name
// exactly the listed tokens.
func localizedReason(t *testing.T, text string) string {
	t.Helper()
	data, err := os.ReadFile("vectors/api-name-hints.json")
	if err != nil {
		t.Fatalf("read api-name hints: %v", err)
	}
	var hints struct {
		Tokens []string          `json:"tokens"`
		Go     map[string]string `json:"go"`
	}
	if err := json.Unmarshal(data, &hints); err != nil {
		t.Fatalf("parse api-name hints: %v", err)
	}
	if len(hints.Go) != len(hints.Tokens) {
		t.Fatalf("api-name hints: go map has %d entries for %d tokens", len(hints.Go), len(hints.Tokens))
	}
	order := append([]string(nil), hints.Tokens...)
	for _, token := range order {
		if _, ok := hints.Go[token]; !ok {
			t.Fatalf("api-name hints: go map lacks %q", token)
		}
	}
	sort.SliceStable(order, func(i, j int) bool { return len(order[i]) > len(order[j]) })
	for i, token := range order {
		text = strings.ReplaceAll(text, token, fmt.Sprintf("\x00%d\x00", i))
	}
	for i, token := range order {
		text = strings.ReplaceAll(text, fmt.Sprintf("\x00%d\x00", i), hints.Go[token])
	}
	return text
}

func TestOfflineVectors(t *testing.T) {
	V := loadOfflineVectors(t)
	gatewayJWK := V.GatewayJWK
	cases := 0
	// unsupportedRefusals counts ADR 032 cases refused as unsupported on a build without ML-DSA.
	unsupportedRefusals := 0

	t.Run("derives every published dual key from its seeds", func(t *testing.T) {
		if len(V.DualKeys) == 0 {
			t.Fatal("no dualKeys in the vector file")
		}
		for id, k := range V.DualKeys {
			cases++
			raw, err := base64.StdEncoding.DecodeString(k.PublicKey)
			if err != nil || len(raw) != verify.DualPublicKeyLength {
				t.Fatalf("%s: malformed dual key", id)
			}
			ecSPKI, _ := x509.MarshalPKIXPublicKey(&keyFromSeed(t, k.P256Seed).PublicKey)
			if base64.StdEncoding.EncodeToString(raw[:verify.P256SPKILength]) != base64.StdEncoding.EncodeToString(ecSPKI) {
				t.Errorf("%s: P-256 half does not derive from p256Seed", id)
			}
			ml := mlDsaSignerFromSeed(t, k.MLDSASeed)
			if ml == nil {
				continue // the ML-DSA half needs Go 1.27+
			}
			got, err := verify.EncodeDualPublicKey(&keyFromSeed(t, k.P256Seed).PublicKey, ml.Public())
			if err != nil || got != k.PublicKey {
				t.Errorf("%s: derived %s… (%v), published %s…", id, got[:min(len(got), 40)], err, k.PublicKey[:40])
			}
			// The two-block PEM reads back to the same dual key.
			if dual, why := readDualPrivateKey(dualKeyPEM(t, k)); why != "" || dual == nil || dual.publicKey != k.PublicKey {
				t.Errorf("%s: dual PEM does not read back (%s)", id, why)
			}
		}
	})

	t.Run("derives every published key from its seed", func(t *testing.T) {
		for id, p := range V.People {
			for kind, k := range p.Keys {
				spki, err := x509.MarshalPKIXPublicKey(&keyFromSeed(t, k.Seed).PublicKey)
				if err != nil {
					t.Fatal(err)
				}
				if got := base64.StdEncoding.EncodeToString(spki); got != k.SPKI {
					t.Errorf("%s/%s: derived %s, published %s", id, kind, got, k.SPKI)
				}
				cases++
			}
		}
	})

	t.Run("trustBundle", func(t *testing.T) {
		for _, c := range V.TrustBundle {
			cases++
			jwk := gatewayJWK
			if len(c.GatewayJWK) > 0 {
				jwk = c.GatewayJWK
			}
			var pq *TrustBundlePQ
			if c.GatewayPQJWK != nil {
				pq = &TrustBundlePQ{Signature: c.PQSignature, GatewayJWK: c.GatewayPQJWK}
			}
			b, err := VerifyTrustBundleWithPQ(c.JWS, jwk, mustTime(t, c.AsOf), pq)
			// A build without ML-DSA refuses every bundle under a pinned ML-DSA-65 key, after RS256.
			if pq != nil && !verify.MLDSASupported() && (c.Reason == nil || *c.Reason != "trust bundle signature does not verify against the pinned gateway key") {
				if err == nil || err.Error() != PQUnsupportedReason {
					t.Errorf("%s: want %q on a build without ML-DSA, got %v", c.Name, PQUnsupportedReason, err)
				}
				unsupportedRefusals++
				continue
			}
			if (err == nil) != c.OK {
				t.Errorf("%s: ok=%v want %v (%v)", c.Name, err == nil, c.OK, err)
				continue
			}
			if err != nil {
				assertReason(t, c.Name, c.Reason, c.ReasonPrefix, err)
			}
			if c.OK && !sameJSON(t, b, c.Bundle) {
				got, _ := json.Marshal(b)
				t.Errorf("%s: bundle differs\n got %s\nwant %s", c.Name, got, c.Bundle)
			}
		}
	})

	t.Run("bundleAnchor", func(t *testing.T) {
		for i, c := range V.BundleAnchor {
			cases++
			bundle := V.bundle(t)
			if c.Approvers != nil {
				bundle.Approvers = c.Approvers
			}
			if c.ControllerKeys != nil {
				bundle.ControllerKeys = c.ControllerKeys
			}
			anchor, err := ApproverAnchorChecked(bundle, c.LimitToDids, c.Purpose, c.ExcludedDids...)
			if (err == nil) != c.OK {
				t.Errorf("%s: ok=%v want %v (%v)", c.Name, err == nil, c.OK, err)
				continue
			}
			if !c.OK {
				assertReason(t, c.Name, c.Reason, c.ReasonPrefix, err)
				// The legacy form fails closed on the same input: an anchor that trusts nobody.
				anchor = ApproverAnchor(bundle, c.LimitToDids, c.Purpose, c.ExcludedDids...)
				if len(anchor.DIDs) != 0 {
					t.Errorf("%s: refused anchor admitted %v", c.Name, anchor.DIDs)
				}
				for _, approver := range bundle.Approvers {
					if keys := anchor.ResolveKeys(approver.DID); len(keys) != 0 {
						t.Errorf("%s: refused anchor resolved %s to %v", c.Name, approver.DID, keys)
					}
				}
				continue
			}
			if len(anchor.DIDs) != len(c.Expect.DIDs) ||
				(len(anchor.DIDs) > 0 && !reflect.DeepEqual(anchor.DIDs, c.Expect.DIDs)) {
				t.Errorf("case %d: dids %v want %v", i, anchor.DIDs, c.Expect.DIDs)
			}
			for did, keys := range c.Expect.Keys {
				if got := anchor.ResolveKeys(did); !reflect.DeepEqual(got, keys) {
					t.Errorf("case %d: %s keys %v want %v", i, did, got, keys)
				}
			}
		}
	})

	t.Run("requirementFor", func(t *testing.T) {
		for _, c := range V.RequirementFor {
			cases++
			bundle := V.bundle(t)
			if c.BundleVersion != nil {
				bundle.V = *c.BundleVersion
			}
			bundle.Policy = c.Policy
			bundle.UnmatchedActionPolicy = c.UnmatchedActionPolicy
			if c.RequesterControllers != nil {
				bundle.RequesterControllers = c.RequesterControllers
			}
			var requester []string
			if c.RequesterDID != nil {
				requester = []string{*c.RequesterDID}
			}
			got, ok := RequirementFor(bundle, c.ActionType, c.Display, requester...)
			if string(c.Expect) == "null" {
				if ok {
					t.Errorf("%s: resolved %+v, want a refusal", c.Name, got)
				}
				continue
			}
			if !ok || !sameJSON(t, got, c.Expect) {
				encoded, _ := json.Marshal(got)
				t.Errorf("%s: ok=%v got %s want %s", c.Name, ok, encoded, c.Expect)
			}
		}
	})

	t.Run("trustAnchorFile", func(t *testing.T) {
		for _, c := range V.TrustAnchorFile {
			cases++
			parsed, err := ParseTrustAnchorFile(c.Text, c.Purpose)
			if (err == nil) != c.OK {
				t.Errorf("%s: ok=%v want %v (%v)", c.Name, err == nil, c.OK, err)
				continue
			}
			if err != nil {
				assertReason(t, c.Name, c.Reason, c.ReasonPrefix, err)
			}
			if !c.OK {
				continue
			}
			anchor := TrustAnchorApprovers(parsed, nil)
			keys := map[string][]string{}
			for _, did := range anchor.DIDs {
				keys[did] = anchor.ResolveKeys(did)
			}
			got := map[string]interface{}{
				"purpose": parsed.Purpose,
				"epoch":   parsed.Epoch,
				"dids":    anchor.DIDs,
				"keys":    keys,
			}
			if parsed.TenantID != "" {
				got["tenantId"] = parsed.TenantID
			}
			// Carried exactly when the parsed file lists at least one (DIV §4.3.2).
			if keys := TrustAnchorEnrolledDeviceKeys(parsed); len(keys) > 0 {
				got["enrolledDeviceKeys"] = keys
			}
			if !sameJSON(t, got, c.Expect) {
				encoded, _ := json.Marshal(got)
				t.Errorf("%s: got %s want %s", c.Name, encoded, c.Expect)
			}
		}
	})

	t.Run("createChallenge", func(t *testing.T) {
		bundle := V.bundle(t)
		for _, c := range V.CreateChallenge {
			cases++
			in := c.Input
			caseBundle := *bundle
			if in.BundleVersion != nil {
				caseBundle.V = *in.BundleVersion
			}
			if in.BundlePolicy != nil {
				caseBundle.Policy = in.BundlePolicy
			}
			if in.BundleTenantID != nil {
				if string(in.BundleTenantID) == "null" {
					caseBundle.TenantID = ""
				} else if err := json.Unmarshal(in.BundleTenantID, &caseBundle.TenantID); err != nil {
					t.Fatalf("%s: invalid bundleTenantId vector input: %v", c.Name, err)
				}
			}
			if in.BundleRequesterControllers != nil {
				if string(in.BundleRequesterControllers) == "null" {
					caseBundle.RequesterControllers = nil
				} else {
					var controllers map[string][]string
					if err := json.Unmarshal(in.BundleRequesterControllers, &controllers); err != nil {
						t.Fatalf("%s: invalid bundleRequesterControllers vector input: %v", c.Name, err)
					}
					caseBundle.RequesterControllers = &controllers
				}
			}
			// WindowMinutes is an int in Go, so a fractional window (2.5) cannot reach
			// CreateOfflineChallenge at all: it is refused where the JSON number becomes an int. The
			// reference checks the window after the tenant, target, rule and hardware checks, so those
			// are run first (with no window, nonce or delegation to fault) to keep the reported order.
			window, windowErr := wholeMinutes(in.WindowMinutes)
			if windowErr != nil {
				safe := "off_vector-window-probe"
				_, err := CreateOfflineChallenge(OfflineChallengeInput{
					Bundle: &caseBundle, Target: in.Target, ActionType: in.ActionType, Display: in.Display,
					Params: in.Params, Requester: in.Requester, AsOf: mustTime(t, in.AsOf), Nonce: &safe,
				})
				if err == nil {
					err = windowErr
				}
				if c.OK {
					t.Errorf("%s: %v", c.Name, err)
				} else {
					assertReason(t, c.Name, c.Reason, c.ReasonPrefix, err)
				}
				continue
			}
			input := OfflineChallengeInput{
				Bundle:        &caseBundle,
				Target:        in.Target,
				ActionType:    in.ActionType,
				Display:       in.Display,
				Params:        in.Params,
				Requester:     in.Requester,
				WindowMinutes: window,
				AsOf:          mustTime(t, in.AsOf),
				Nonce:         in.Nonce,
			}
			if in.Delegation != nil {
				input.Delegation = &verify.VerifiedDelegation{
					TenantID:        in.Delegation.TenantID,
					DelegatedTo:     in.Delegation.DelegatedTo,
					DelegatedQuorum: in.Delegation.DelegatedQuorum,
					Nonce:           in.Delegation.Nonce,
					Target:          in.Target,
					ActionType:      in.ActionType,
					Params:          in.Params,
					Signers:         []string{},
				}
			}
			ch, err := CreateOfflineChallenge(input)
			if (err == nil) != c.OK {
				t.Errorf("%s: ok=%v want %v (%v)", c.Name, err == nil, c.OK, err)
				continue
			}
			if err != nil {
				assertReason(t, c.Name, c.Reason, c.ReasonPrefix, err)
			}
			if !c.OK {
				continue
			}
			encoded, _ := json.Marshal(ch)
			var fields map[string]json.RawMessage
			_ = json.Unmarshal(encoded, &fields)
			for field, want := range c.Expect {
				if !sameJSON(t, fields[field], want) {
					t.Errorf("%s.%s: got %s want %s", c.Name, field, fields[field], want)
				}
			}
		}
	})

	t.Run("challengeEnvelope", func(t *testing.T) {
		for _, c := range V.ChallengeEnvelope {
			cases++
			got, err := DecodeChallengeEnvelope(c.Envelope)
			if (err == nil) != c.OK {
				t.Errorf("%s: ok=%v want %v (%v)", c.Name, err == nil, c.OK, err)
				continue
			}
			if err != nil {
				assertReason(t, c.Name, c.Reason, c.ReasonPrefix, err)
			}
			if c.OK && !sameJSON(t, got, c.Expect) {
				encoded, _ := json.Marshal(got)
				t.Errorf("%s: got %s want %s", c.Name, encoded, c.Expect)
			}
		}
	})

	t.Run("signatureEnvelope", func(t *testing.T) {
		for i, c := range V.SignatureEnvelope.Encode {
			cases++
			if got := EncodeSignatureEnvelope(c.Witness); got != c.Envelope {
				t.Errorf("encode %d: got %s want %s", i, got, c.Envelope)
			}
		}
		for _, c := range V.SignatureEnvelope.Decode {
			cases++
			w, err := DecodeSignatureEnvelope(c.Envelope)
			if (err == nil) != c.OK {
				t.Errorf("%s: ok=%v want %v (%v)", c.Name, err == nil, c.OK, err)
				continue
			}
			if err != nil {
				assertReason(t, c.Name, c.Reason, c.ReasonPrefix, err)
			}
			if c.OK && !sameJSON(t, w, c.Witness) {
				encoded, _ := json.Marshal(w)
				t.Errorf("%s: got %s want %s", c.Name, encoded, c.Witness)
			}
		}
	})

	t.Run("signChallenge", func(t *testing.T) {
		for _, c := range V.SignChallenge {
			cases++
			if c.Signer.DualKey != "" {
				k := V.dualKey(t, c.Signer.DualKey)
				var key interface{} = dualKeyPEM(t, k)
				if ml := mlDsaSignerFromSeed(t, k.MLDSASeed); ml != nil {
					key = DualPrivateKey{P256: keyFromSeed(t, k.P256Seed), MLDSA: ml}
				}
				signed, err := SignChallengeEnvelope(c.Envelope, SignChallengeOptions{PrivateKey: key, SignerDID: c.SignerDID, AsOf: mustTime(t, c.AsOf)})
				if !verify.MLDSASupported() {
					if err == nil || err.Error() != DualKeyUnsupportedReason {
						t.Errorf("%s: want %q on a build without ML-DSA, got %v", c.Name, DualKeyUnsupportedReason, err)
					}
					unsupportedRefusals++
					continue
				}
				if (err == nil) != c.OK {
					t.Errorf("%s: ok=%v want %v (%v)", c.Name, err == nil, c.OK, err)
					continue
				}
				if err != nil {
					assertReason(t, c.Name, c.Reason, c.ReasonPrefix, err)
					continue
				}
				w, err := DecodeSignatureEnvelope(signed.Envelope)
				if err != nil {
					t.Fatalf("%s: %v", c.Name, err)
				}
				if w.SignerDID != c.Expect.SignerDID || w.SignerPublicKey != c.Expect.SignerPublicKey ||
					w.SigAlg == nil || *w.SigAlg != c.Expect.SigAlg {
					t.Errorf("%s: witness %+v want %+v", c.Name, w, c.Expect)
				}
				decoded, err := DecodeChallengeEnvelope(c.Envelope)
				if err != nil {
					t.Fatalf("%s: %v", c.Name, err)
				}
				if !verify.VerifyDualSignature(c.Expect.SignerPublicKey, decoded.CanonicalPayload, w.Signature) {
					t.Errorf("%s: dual signature does not verify", c.Name)
				}
				continue
			}
			signed, err := SignChallengeEnvelope(c.Envelope, SignChallengeOptions{
				PrivateKey: keyFromSeed(t, V.key(t, c.Signer.Person, c.Signer.Key).Seed),
				SignerDID:  c.SignerDID,
				AsOf:       mustTime(t, c.AsOf),
			})
			if (err == nil) != c.OK {
				t.Errorf("%s: ok=%v want %v (%v)", c.Name, err == nil, c.OK, err)
				continue
			}
			if err != nil {
				assertReason(t, c.Name, c.Reason, c.ReasonPrefix, err)
			}
			if !c.OK {
				continue
			}
			w, err := DecodeSignatureEnvelope(signed.Envelope)
			if err != nil {
				t.Fatalf("%s: %v", c.Name, err)
			}
			if w.SignerDID != c.Expect.SignerDID || w.SignerPublicKey != c.Expect.SignerPublicKey ||
				w.SigAlg == nil || *w.SigAlg != c.Expect.SigAlg {
				t.Errorf("%s: witness %+v want %+v", c.Name, w, c.Expect)
			}
			decoded, err := DecodeChallengeEnvelope(c.Envelope)
			if err != nil {
				t.Fatalf("%s: %v", c.Name, err)
			}
			pubDER, _ := base64.StdEncoding.DecodeString(c.Expect.SignerPublicKey)
			pub, err := x509.ParsePKIXPublicKey(pubDER)
			if err != nil {
				t.Fatalf("%s: %v", c.Name, err)
			}
			sig, _ := base64.StdEncoding.DecodeString(w.Signature)
			digest := sha256.Sum256([]byte(decoded.CanonicalPayload))
			if len(sig) != 64 || !ecdsa.Verify(pub.(*ecdsa.PublicKey), digest[:],
				new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
				t.Errorf("%s: signature does not verify", c.Name)
			}
		}
	})

	t.Run("offlineApproval", func(t *testing.T) {
		for _, c := range V.OfflineApproval {
			cases++
			c := c
			dir := t.TempDir()
			bundleJWS := V.BundleJWS
			if c.BundleJWS != "" {
				bundleJWS = c.BundleJWS
			}
			if err := os.WriteFile(filepath.Join(dir, "trust-bundle.jws"), []byte(bundleJWS), 0o600); err != nil {
				t.Fatal(err)
			}
			caseJWK := V.GatewayJWK
			if len(c.GatewayJWK) > 0 {
				caseJWK = c.GatewayJWK
			}
			if err := os.WriteFile(filepath.Join(dir, "gateway-key.jwk.json"), caseJWK, 0o600); err != nil {
				t.Fatal(err)
			}
			if c.PQSignature != nil {
				if err := os.WriteFile(filepath.Join(dir, "trust-bundle-pq.jws"), []byte(*c.PQSignature), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if c.GatewayPQJWK != nil {
				if err := os.WriteFile(filepath.Join(dir, "gateway-pq-key.jwk.json"), c.GatewayPQJWK, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			usesPQ := c.GatewayPQJWK != nil
			for _, s := range c.Signers {
				usesPQ = usesPQ || s.DualKey != ""
			}
			delegationDir := ""
			if c.Delegation != "" || len(c.DelegationArtifacts) > 0 {
				delegationDir = filepath.Join(dir, "delegations")
				if err := os.Mkdir(delegationDir, 0o700); err != nil {
					t.Fatal(err)
				}
				for i, artifact := range c.DelegationArtifacts {
					name := fmt.Sprintf("00-invalid-%02d.json", i)
					if err := os.WriteFile(filepath.Join(delegationDir, name), artifact, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				if c.Delegation != "" {
					if err := os.WriteFile(filepath.Join(delegationDir, c.Delegation+".json"), V.Delegations[c.Delegation], 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			bufferDir := ""
			if c.BufferFailure {
				bufferDir = filepath.Join(dir, "not-a-directory")
				if err := os.WriteFile(bufferDir, []byte("buffer failure"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			requesterDID := c.RequesterDID
			if requesterDID == "" {
				requesterDID = V.RequesterDID
			}
			r, err := UseOfflineApproval(context.Background(), OfflineAction{
				Target:     c.Action.Target,
				ActionType: c.Action.ActionType,
				Display:    c.Action.Display,
				Params:     c.Action.Params,
			}, OfflineApprovalOptions{
				BundleDir:     dir,
				BufferDir:     bufferDir,
				DelegationDir: delegationDir,
				RequesterDID:  requesterDID,
				AsOf:          mustTime(t, c.AsOf),
				Warn:          func(string) {},
				CollectSignatures: func(_ context.Context, ch *OfflineChallenge) ([]string, error) {
					out := make([]string, 0, len(c.Signers))
					for _, s := range c.Signers {
						if s.Raw != nil {
							out = append(out, *s.Raw)
							continue
						}
						if s.DualKey != "" {
							out = append(out, V.dualWitnessEnvelope(t, s.DualKey, ch.CanonicalPayload))
							continue
						}
						claim := s.Person
						if s.ClaimDid != "" {
							claim = s.ClaimDid
						}
						k := V.key(t, s.Person, s.Key)
						alg := "ES256"
						out = append(out, EncodeSignatureEnvelope(verify.ApprovalWitness{
							SignerDID:       V.People[claim].DID,
							SignerPublicKey: k.SPKI,
							Signature:       signES256(t, keyFromSeed(t, k.Seed), ch.CanonicalPayload),
							SigAlg:          &alg,
						}))
					}
					return out, nil
				},
			})
			// A build without ML-DSA refuses a pinned ML-DSA-65 bundle key and never counts a dual witness.
			if usesPQ && !verify.MLDSASupported() {
				if err == nil || !(strings.Contains(err.Error(), PQUnsupportedReason) || strings.Contains(err.Error(), verify.MLDSAUnsupportedReason)) {
					t.Errorf("%s: want an ML-DSA unsupported refusal, got %v", c.Name, err)
				}
				unsupportedRefusals++
				continue
			}
			if (err == nil) != c.OK {
				t.Errorf("%s: ok=%v want %v (%v)", c.Name, err == nil, c.OK, err)
				continue
			}
			if c.BufferFailure {
				if err == nil || !strings.Contains(err.Error(), "could not buffer") {
					t.Fatalf("expected persistence refusal: %v", err)
				}
				entries, readErr := os.ReadDir(filepath.Join(dir, ".redeemed"))
				if readErr != nil || len(entries) != 0 {
					t.Fatalf("redeemed after persistence failure: %v %v", entries, readErr)
				}
			}
			if err != nil {
				assertReason(t, c.Name, c.Reason, c.ReasonPrefix, err)
			}
			if !c.OK {
				continue
			}
			signers := append([]string(nil), r.Signers...)
			sort.Strings(signers)
			if !reflect.DeepEqual(signers, c.Expect.Signers) {
				t.Errorf("%s: signers %v want %v", c.Name, signers, c.Expect.Signers)
			}
			want := ""
			if c.Expect.ViaDelegation != nil {
				want = *c.Expect.ViaDelegation
			}
			if r.ViaDelegation != want {
				t.Errorf("%s: viaDelegation %q want %q", c.Name, r.ViaDelegation, want)
			}
		}
	})

	// Every section must have run, so a renamed key in the vector file cannot pass by matching nothing.
	sections := map[string]int{
		"trustBundle":       len(V.TrustBundle),
		"bundleAnchor":      len(V.BundleAnchor),
		"requirementFor":    len(V.RequirementFor),
		"trustAnchorFile":   len(V.TrustAnchorFile),
		"createChallenge":   len(V.CreateChallenge),
		"challengeEnvelope": len(V.ChallengeEnvelope),
		"signatureEnvelope": len(V.SignatureEnvelope.Encode) + len(V.SignatureEnvelope.Decode),
		"signChallenge":     len(V.SignChallenge),
		"offlineApproval":   len(V.OfflineApproval),
	}
	for name, n := range sections {
		if n == 0 {
			t.Errorf("vector section %s is empty — the file shape changed", name)
		}
	}
	if !verify.MLDSASupported() {
		if unsupportedRefusals == 0 {
			t.Error("no ADR 032 case was refused as unsupported on a build without ML-DSA")
		}
		t.Logf("build without ML-DSA: %d ADR 032 case(s) refused as unsupported", unsupportedRefusals)
	}
	t.Logf("ran %d offline-approval vector cases", cases)
}
