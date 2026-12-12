//go:build go1.27

package intyga

import (
	"crypto"
	"crypto/mldsa"
	"crypto/sha256"
	"testing"
)

// mlDsaSignerFromSeed is the vectors' ML-DSA-65 key: FIPS 204 ML-DSA.KeyGen from the 32-byte seed
// xi = SHA-256(UTF-8(seed)).
func mlDsaSignerFromSeed(t *testing.T, seed string) crypto.Signer {
	t.Helper()
	xi := sha256.Sum256([]byte(seed))
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), xi[:])
	if err != nil {
		t.Fatal(err)
	}
	return k
}
