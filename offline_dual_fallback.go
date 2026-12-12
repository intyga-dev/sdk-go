//go:build !go1.27

package intyga

import (
	"crypto"
	"errors"
)

// parseMLDSA65PKCS8: a toolchain older than Go 1.27 has no crypto/mldsa, so a dual offline key is
// refused (readDualPrivateKey reports DualKeyUnsupportedReason before reaching here).
func parseMLDSA65PKCS8(der []byte) (crypto.Signer, error) {
	return nil, errors.New(DualKeyUnsupportedReason)
}

// GenerateDualOfflineKey needs ML-DSA-65 (Go 1.27 or later); this build refuses.
func GenerateDualOfflineKey() (privatePEM string, publicKey string, err error) {
	return "", "", errors.New(DualKeyUnsupportedReason)
}
