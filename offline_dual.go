package intyga

// Dual offline signing keys (ADR 032, DIV §4.4.2a / §5a): a P-256 key and an ML-DSA-65 key generated
// for the pair, which sign an `ES256+ML-DSA-65` dual witness — never plain ES256 with the P-256 half.
// ML-DSA comes from the standard library's crypto/mldsa (Go 1.27+); the pieces that need the package
// itself live in offline_dual_go127.go, with a refusing fallback for older toolchains.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"strings"

	verify "github.com/intyga-dev/sdk-go/v2/verify"
)

// Refusal texts for dual offline keys. Identical in every SDK.
const (
	DualKeyPEMReason         = "a dual offline key file must hold exactly two PRIVATE KEY (PKCS#8) blocks: the P-256 key, then the ML-DSA-65 key"
	DualKeyUnsupportedReason = "this is a dual ES256+ML-DSA-65 key, but this runtime has no ML-DSA-65 support — refusing rather than signing with one half"
)

// DualPrivateKey is a dual offline signing key: a P-256 signer and an ML-DSA-65 signer generated for
// the pair (for example an *ecdsa.PrivateKey and a *mldsa.PrivateKey). Pass it, or a PEM with exactly
// two PKCS#8 blocks (P-256 first), as SignChallengeOptions.PrivateKey to sign a dual witness.
type DualPrivateKey struct {
	P256  crypto.Signer
	MLDSA crypto.Signer
}

type loadedDualKey struct {
	DualPrivateKey
	publicKey string
}

// OfflineSigningKeyProofMessage is the proof-of-possession message an offline signing key signs at
// registration (DIV §5a).
func OfflineSigningKeyProofMessage(did string) string {
	return "intyga-offline-signing-key:v1:" + did
}

// OfflineSigningKeyProof is the registration proof of possession for an offline signing key (DIV §5a,
// ADR 032): for a dual key (DualPrivateKey or a two-block PEM) the base64 dual signature over the
// §4.4.2a-tagged proof message, algorithm "ES256+ML-DSA-65"; for a P-256 key a base64 DER ES256
// signature (what `openssl dgst -sha256 -sign` prints), algorithm "ES256". publicKey is the 2065-byte
// dual encoding or the P-256 SPKI, base64.
func OfflineSigningKeyProof(privateKey interface{}, did string) (publicKey, proof, algorithm string, err error) {
	message := OfflineSigningKeyProofMessage(did)
	dual, why := readDualPrivateKey(privateKey)
	if why != "" {
		return "", "", "", errors.New(why)
	}
	if dual != nil {
		sig, err := verify.SignDual(message, dual.P256, dual.MLDSA)
		if err != nil {
			return "", "", "", err
		}
		return dual.publicKey, sig, verify.DualSigAlg, nil
	}
	signer, err := p256Signer(privateKey)
	if err != nil {
		return "", "", "", err
	}
	spki, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		return "", "", "", err
	}
	digest := sha256.Sum256([]byte(message))
	der, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return "", "", "", err
	}
	return base64.StdEncoding.EncodeToString(spki), base64.StdEncoding.EncodeToString(der), "ES256", nil
}

// readDualPrivateKey recognises a dual private key: a DualPrivateKey (or pointer), or PEM text with
// more than one block. It returns (nil, "") for a single-key input (the ES256 path), the loaded key,
// or a refusal reason.
func readDualPrivateKey(input interface{}) (*loadedDualKey, string) {
	var pair DualPrivateKey
	switch k := input.(type) {
	case DualPrivateKey:
		pair = k
	case *DualPrivateKey:
		if k == nil {
			return nil, DualKeyPEMReason
		}
		pair = *k
	case string, []byte:
		var text string
		if s, ok := k.(string); ok {
			text = s
		} else {
			text = string(k.([]byte))
		}
		if !strings.Contains(text, "-----BEGIN") {
			return nil, ""
		}
		blocks := pemBlocks([]byte(text))
		if len(blocks) <= 1 {
			return nil, ""
		}
		if len(blocks) != 2 || blocks[0].Type != "PRIVATE KEY" || blocks[1].Type != "PRIVATE KEY" {
			return nil, DualKeyPEMReason
		}
		if !verify.MLDSASupported() {
			return nil, DualKeyUnsupportedReason
		}
		ec, err := x509.ParsePKCS8PrivateKey(blocks[0].Bytes)
		if err != nil {
			return nil, DualKeyPEMReason
		}
		ecSigner, ok := ec.(crypto.Signer)
		if !ok {
			return nil, DualKeyPEMReason
		}
		ml, err := parseMLDSA65PKCS8(blocks[1].Bytes)
		if err != nil {
			return nil, DualKeyPEMReason
		}
		pair = DualPrivateKey{P256: ecSigner, MLDSA: ml}
	default:
		return nil, ""
	}
	if pair.P256 == nil || pair.MLDSA == nil {
		return nil, DualKeyPEMReason
	}
	if !verify.MLDSASupported() {
		return nil, DualKeyUnsupportedReason
	}
	if pub, ok := pair.P256.Public().(*ecdsa.PublicKey); !ok || pub.Curve != elliptic.P256() {
		return nil, DualKeyPEMReason
	}
	publicKey, err := verify.EncodeDualPublicKey(pair.P256.Public(), pair.MLDSA.Public())
	if err != nil {
		return nil, DualKeyPEMReason
	}
	return &loadedDualKey{DualPrivateKey: pair, publicKey: publicKey}, ""
}

// pemBlocks decodes every PEM KEY block in data, in order. Only "...PRIVATE KEY" blocks count:
// `openssl ecparam -genkey` writes an "EC PARAMETERS" block before its one "EC PRIVATE KEY", and
// that ordinary single-key file must keep taking the ES256 path.
func pemBlocks(data []byte) []*pem.Block {
	var out []*pem.Block
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			return out
		}
		if strings.HasSuffix(block.Type, "PRIVATE KEY") {
			out = append(out, block)
		}
		data = rest
	}
}
