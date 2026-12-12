//go:build go1.27

package verify

import "crypto/mldsa"

// mlDsaSupported: this file is built only by Go 1.27+, whose standard library has crypto/mldsa.
const mlDsaSupported = true

// verifyMLDSA65Raw verifies pure ML-DSA-65 (FIPS 204 §5.2, EMPTY context) over message under the raw
// 1952-byte public key. The signature must be exactly 3309 bytes.
func verifyMLDSA65Raw(rawKey, message, signature []byte) bool {
	if len(rawKey) != MLDSA65PublicKeyLength || len(signature) != MLDSA65SignatureLength {
		return false
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), rawKey)
	if err != nil {
		return false
	}
	// nil options = empty context.
	return mldsa.Verify(pub, message, signature, nil) == nil
}
