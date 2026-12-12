//go:build go1.27

package intyga

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha3"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"

	verify "github.com/intyga-dev/sdk-go/v2/verify"
)

// oidMLDSA65 is id-ml-dsa-65 (2.16.840.1.101.3.4.3.18).
var oidMLDSA65 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}

// mlDsa65ExpandedKeyLength is the FIPS 204 skEncode length for ML-DSA-65.
const mlDsa65ExpandedKeyLength = 4032

// parseMLDSA65PKCS8 reads an ML-DSA-65 PKCS#8 private key in the RFC 9881 seed-only form (`seed [0]`,
// what every SDK writes) or the seed+expanded ("both") form. x509.ParsePKCS8PrivateKey takes only the
// seed-only form (Go 1.27 refuses "both" and expanded-only outright), so "both" is parsed here: the
// key is derived from the seed, and the expanded key's first 128 bytes — rho, K and tr, the parts a
// public API can recompute — must match it. The expanded-only form carries no seed and is refused.
func parseMLDSA65PKCS8(der []byte) (crypto.Signer, error) {
	if key, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		ml, ok := key.(*mldsa.PrivateKey)
		if !ok || ml.PublicKey().Parameters() != mldsa.MLDSA65() {
			return nil, errors.New("not an ML-DSA-65 private key")
		}
		return ml, nil
	}
	var info struct {
		Version    int
		Algo       pkix.AlgorithmIdentifier
		PrivateKey []byte
	}
	if rest, err := asn1.Unmarshal(der, &info); err != nil || len(rest) != 0 || info.Version != 0 ||
		!info.Algo.Algorithm.Equal(oidMLDSA65) || len(info.Algo.Parameters.FullBytes) != 0 {
		return nil, errors.New("not an ML-DSA-65 PKCS#8 key")
	}
	var both struct{ Seed, Expanded []byte }
	if rest, err := asn1.Unmarshal(info.PrivateKey, &both); err != nil || len(rest) != 0 ||
		len(both.Seed) != mldsa.PrivateKeySize || len(both.Expanded) != mlDsa65ExpandedKeyLength {
		return nil, errors.New("ML-DSA-65 key carries no usable seed")
	}
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), both.Seed)
	if err != nil {
		return nil, err
	}
	// FIPS 204 Algorithm 6: (rho, rho', K) = H(xi ‖ k ‖ l, 128) with k=6, l=5 for ML-DSA-65;
	// sk = rho ‖ K ‖ tr ‖ …, tr = H(pk, 64).
	h := sha3.NewSHAKE256()
	h.Write(both.Seed)
	h.Write([]byte{6, 5})
	expanded := make([]byte, 128)
	h.Read(expanded)
	tr := sha3.SumSHAKE256(ml.PublicKey().Bytes(), 64)
	if !bytes.Equal(both.Expanded[:32], expanded[:32]) || !bytes.Equal(both.Expanded[32:64], expanded[96:128]) ||
		!bytes.Equal(both.Expanded[64:128], tr) {
		return nil, errors.New("ML-DSA-65 expanded key does not match its seed")
	}
	return ml, nil
}

// GenerateDualOfflineKey generates a dual offline signing key (ADR 032), the Go counterpart of
// `intyga keygen --offline --pq`. The private PEM holds exactly two PKCS#8 blocks, P-256 first; the
// ML-DSA-65 block is the SEED-ONLY form (RFC 9881 `seed [0]`, 54 bytes DER), which every SDK's reader
// accepts. publicKey is the 2065-byte dual encoding, base64. Register it with OfflineSigningKeyProof.
func GenerateDualOfflineKey() (privatePEM string, publicKey string, err error) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	ml, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return "", "", err
	}
	ecDER, err := x509.MarshalPKCS8PrivateKey(ec)
	if err != nil {
		return "", "", err
	}
	mlDER, err := x509.MarshalPKCS8PrivateKey(ml)
	if err != nil {
		return "", "", err
	}
	publicKey, err = verify.EncodeDualPublicKey(&ec.PublicKey, ml.PublicKey())
	if err != nil {
		return "", "", err
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER})
	out = append(out, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: mlDER})...)
	return string(out), publicKey, nil
}
