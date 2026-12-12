package verify

// ADR 032 / DIV §4.4.2a: the INTYGA hybrid witness `ES256+ML-DSA-65`. Two standard primitives over
// one tagged message, both of which MUST verify. ML-DSA-65 comes from the standard library's
// crypto/mldsa (Go 1.27+), used only in files built with the go1.27 tag (mldsa_go127.go); an older
// toolchain builds mldsa_fallback.go instead, and then every dual witness and ML-DSA-65 anchor is
// REFUSED with MLDSAUnsupportedReason — never skipped, never counted. go.mod keeps its floor.
//
// Byte contract (normative, identical in every port):
//
//	M         = ASCII("INTYGA-DUAL-SIG-V1:ES256+ML-DSA-65") ‖ 0x00 ‖ UTF-8(signed payload)
//	publicKey = P-256 SPKI (91 bytes, uncompressed point) ‖ ML-DSA-65 SPKI (1974 bytes) = 2065 bytes
//	signature = ECDSA r ‖ s (IEEE P1363, 64 bytes) ‖ ML-DSA-65 signature (3309 bytes) = 3373 bytes
//
// The ES256 half is ECDSA P-256 / SHA-256 over M; the ML-DSA half is pure ML-DSA-65 with an EMPTY
// context over M. DER is never accepted inside the dual layout.

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math/big"
)

const (
	// DualSigAlg is the `sigAlg` label of a dual witness. Recognised: verified as dual or refused,
	// never retried as ES256 (the label match is case-sensitive; any other spelling is unrecognised).
	DualSigAlg = "ES256+ML-DSA-65"
	// MLDSA65 is the DEWP anchor algorithm label for a pure ML-DSA-65 anchor signature.
	MLDSA65 = "ML-DSA-65"
	// DualSigTag is the domain tag; DualSignatureMessage appends the 0x00 that never occurs in JCS.
	DualSigTag = "INTYGA-DUAL-SIG-V1:ES256+ML-DSA-65"

	P256SPKIPrefixHex       = "3059301306072a8648ce3d020106082a8648ce3d030107034200"
	MLDSA65SPKIPrefixHex    = "308207b2300b0609608648016503040312038207a100"
	P256SPKILength          = 91
	MLDSA65SPKILength       = 1974
	MLDSA65PublicKeyLength  = 1952
	DualPublicKeyLength     = P256SPKILength + MLDSA65SPKILength // 2065
	MLDSA65SignatureLength  = 3309
	DualSignatureLength     = 64 + MLDSA65SignatureLength // 3373
	dualSignatureMismatch   = "ES256+ML-DSA-65 dual signature does not verify against the trusted signer key"
	mlDsa65RawKeyFromPrefix = MLDSA65SPKILength - MLDSA65PublicKeyLength // 22 bytes; gitleaks:allow — a byte length, not a key
)

var (
	p256SPKIPrefix, _    = hex.DecodeString(P256SPKIPrefixHex)
	mlDsa65SPKIPrefix, _ = hex.DecodeString(MLDSA65SPKIPrefixHex)
)

// MLDSAUnsupportedReason is the reason a build without ML-DSA gives for a dual witness, a dual DEWP
// leaf (not_checked) or an ML-DSA-65 anchor.
const MLDSAUnsupportedReason = "ES256+ML-DSA-65 is unsupported: this build has no ML-DSA-65 implementation (Go 1.27 or later is required)"

// MLDSASupported reports whether this build implements ML-DSA-65 (built with Go 1.27 or later). A
// build without it reports a dual witness as unsupported — never verified, never silently skipped.
func MLDSASupported() bool { return mlDsaSupported }

// strictBase64 is RFC 4648 §4 base64, standard alphabet, padded, canonical: the only spelling ADR 032
// defines for the dual key and signature. Go's decoder skips CR/LF and (outside Strict) tolerates
// non-zero trailing bits, so the re-encoding must reproduce the input exactly.
func strictBase64(value string) ([]byte, bool) {
	b, err := base64.StdEncoding.DecodeString(value)
	if err != nil || base64.StdEncoding.EncodeToString(b) != value {
		return nil, false
	}
	return b, true
}

// DualSignatureMessage is M = tag ‖ 0x00 ‖ UTF-8(payload).
func DualSignatureMessage(payload string) []byte {
	m := make([]byte, 0, len(DualSigTag)+1+len(payload))
	m = append(m, DualSigTag...)
	m = append(m, 0x00)
	return append(m, payload...)
}

// DualPublicKeyParts are the two components of a decoded dual key, both still as SPKI DER.
type DualPublicKeyParts struct {
	P256SPKI    []byte
	MLDSA65SPKI []byte
}

// ParseDualPublicKeyBytes splits a decoded 2065-byte dual key after checking the length, both fixed
// prefixes byte for byte, the uncompressed-point byte and that the P-256 point is on the curve.
func ParseDualPublicKeyBytes(b []byte) (DualPublicKeyParts, bool) {
	if len(b) != DualPublicKeyLength {
		return DualPublicKeyParts{}, false
	}
	p256, ml := b[:P256SPKILength], b[P256SPKILength:]
	if !bytes.Equal(p256[:len(p256SPKIPrefix)], p256SPKIPrefix) || !bytes.Equal(ml[:len(mlDsa65SPKIPrefix)], mlDsa65SPKIPrefix) {
		return DualPublicKeyParts{}, false
	}
	if p256[len(p256SPKIPrefix)] != 0x04 {
		return DualPublicKeyParts{}, false
	}
	if _, err := parseSpkiP256(p256); err != nil { // off-curve points are refused here
		return DualPublicKeyParts{}, false
	}
	return DualPublicKeyParts{P256SPKI: p256, MLDSA65SPKI: ml}, true
}

// ParseDualPublicKey parses a base64 dual key (strict standard alphabet, padded).
func ParseDualPublicKey(publicKeyB64 string) (DualPublicKeyParts, bool) {
	b, ok := strictBase64(publicKeyB64)
	if !ok {
		return DualPublicKeyParts{}, false
	}
	return ParseDualPublicKeyBytes(b)
}

// IsDualPublicKey reports whether publicKeyB64 is a well-formed dual key by layout.
func IsDualPublicKey(publicKeyB64 string) bool {
	_, ok := ParseDualPublicKey(publicKeyB64)
	return ok
}

// dualKeyP256Point returns the uncompressed P-256 point of a dual key's ES256 component, or nil.
// Used ONLY for distinct-key counting (quorum, DIV §4.4.6), where a dual key and its P-256 component
// are the same key. Never a trust decision. Needs no ML-DSA implementation.
func dualKeyP256Point(publicKeyB64 string) []byte {
	parts, ok := ParseDualPublicKey(publicKeyB64)
	if !ok {
		return nil
	}
	pub, err := parseSpkiP256(parts.P256SPKI)
	if err != nil {
		return nil
	}
	return elliptic.Marshal(elliptic.P256(), pub.X, pub.Y)
}

// VerifyDualSignature verifies an `ES256+ML-DSA-65` dual signature over payload (the canonical
// payload, or a DEWP leaf's signedPayload) under a TRUSTED dual key. Both halves must verify; any
// other outcome — including a build without ML-DSA — is false.
func VerifyDualSignature(publicKeyB64, payload, signatureB64 string) bool {
	parts, ok := ParseDualPublicKey(publicKeyB64)
	if !ok {
		return false
	}
	sig, ok := strictBase64(signatureB64)
	if !ok || len(sig) != DualSignatureLength {
		return false
	}
	pub, err := parseSpkiP256(parts.P256SPKI)
	if err != nil {
		return false
	}
	message := DualSignatureMessage(payload)
	digest := sha256.Sum256(message)
	// IEEE P1363 only inside the layout: r ‖ s, 32 bytes each.
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:64])
	ecOK := ecdsa.Verify(pub, digest[:], r, s)
	mlOK := verifyMLDSA65Raw(parts.MLDSA65SPKI[mlDsa65RawKeyFromPrefix:], message, sig[64:])
	return ecOK && mlOK
}

// VerifyMLDSA65SPKI verifies a pure ML-DSA-65 signature (empty context) over message under an exact
// ML-DSA-65 SPKI. Another parameter set (ML-DSA-44/87), any other key type, trailing bytes or a
// signature that is not exactly 3309 bytes is refused. False on a build without ML-DSA.
func VerifyMLDSA65SPKI(spki, message, signature []byte) bool {
	if len(spki) != MLDSA65SPKILength || !bytes.Equal(spki[:len(mlDsa65SPKIPrefix)], mlDsa65SPKIPrefix) {
		return false
	}
	return verifyMLDSA65Raw(spki[mlDsa65RawKeyFromPrefix:], message, signature)
}

// enrolledKeyIdentity is the exact key identity for the enrolled-device list (DIV §4.3.2, ADR 032).
// Unlike signingKeyIdentity it does NOT alias a dual key with its P-256 component: an enrolled dual
// key matches only a witness verified under that dual key, and an enrolled P-256 key only a witness
// verified under P-256.
func enrolledKeyIdentity(key string) string {
	if b, ok := strictBase64(key); ok {
		if _, dual := ParseDualPublicKeyBytes(b); dual {
			h := sha256.Sum256(b)
			return "dual:" + hex.EncodeToString(h[:])
		}
	}
	return signingKeyIdentity(key)
}

// SigningKeyAliasIdentity is the distinct-key identity of a key string (DIV §4.4.6, ADR 032): the
// P-256 point for an SPKI, a COSE_Key or a dual key's P-256 component, so encodings of one key — and
// a dual key and its P-256 component, or two dual keys sharing one — compare equal; otherwise the
// decoded bytes. For duplicate and aliasing checks only, never a trust decision.
func SigningKeyAliasIdentity(key string) string { return signingKeyIdentity(key) }

// EncodeDualPublicKey encodes a dual public key from its P-256 and ML-DSA-65 public keys (any value
// x509.MarshalPKIXPublicKey accepts; an ML-DSA key needs a Go 1.27+ build). The result is checked
// against the 2065-byte layout.
func EncodeDualPublicKey(p256Public, mlDsaPublic crypto.PublicKey) (string, error) {
	ec, err := x509.MarshalPKIXPublicKey(p256Public)
	if err != nil {
		return "", errors.New("the first key is not a P-256 public key")
	}
	ml, err := x509.MarshalPKIXPublicKey(mlDsaPublic)
	if err != nil {
		return "", errors.New("the second key is not an ML-DSA-65 public key")
	}
	encoded := append(append([]byte{}, ec...), ml...)
	if _, ok := ParseDualPublicKeyBytes(encoded); !ok {
		return "", errors.New("keys do not form an ES256+ML-DSA-65 dual key")
	}
	return base64.StdEncoding.EncodeToString(encoded), nil
}

// SignDual produces an `ES256+ML-DSA-65` dual signature over payload, base64 (a helper for producers
// and tests; a relying party never needs it). p256 must be a P-256 signer generated for this pair and
// never used for a plain ES256 witness (ADR 032); mlDsa an ML-DSA-65 signer (for example a
// *mldsa.PrivateKey), which is asked for a pure signature with an empty context (crypto.Hash(0)).
func SignDual(payload string, p256, mlDsa crypto.Signer) (string, error) {
	if pub, ok := p256.Public().(*ecdsa.PublicKey); !ok || pub.Curve != elliptic.P256() {
		return "", errors.New("the first signer is not a P-256 key")
	}
	mlSPKI, err := x509.MarshalPKIXPublicKey(mlDsa.Public())
	if err != nil || len(mlSPKI) != MLDSA65SPKILength || !bytes.Equal(mlSPKI[:len(mlDsa65SPKIPrefix)], mlDsa65SPKIPrefix) {
		return "", errors.New("the second signer is not an ML-DSA-65 key")
	}
	message := DualSignatureMessage(payload)
	digest := sha256.Sum256(message)
	der, err := p256.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return "", err
	}
	var rs struct{ R, S *big.Int }
	if rest, err := asn1.Unmarshal(der, &rs); err != nil || len(rest) != 0 || rs.R == nil || rs.S == nil ||
		rs.R.Sign() <= 0 || rs.S.Sign() <= 0 || rs.R.BitLen() > 256 || rs.S.BitLen() > 256 {
		return "", errors.New("P-256 signer returned a malformed ECDSA signature")
	}
	out := make([]byte, 64, DualSignatureLength)
	rs.R.FillBytes(out[:32])
	rs.S.FillBytes(out[32:64])
	ml, err := mlDsa.Sign(rand.Reader, message, crypto.Hash(0))
	if err != nil {
		return "", err
	}
	if len(ml) != MLDSA65SignatureLength {
		return "", errors.New("ML-DSA-65 signer returned a signature of the wrong length")
	}
	return base64.StdEncoding.EncodeToString(append(out, ml...)), nil
}
