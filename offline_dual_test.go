package intyga

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	verify "github.com/intyga-dev/sdk-go/v2/verify"
)

// TestDualKeyPEMShape: a multi-block PEM is a dual key file only with exactly two PRIVATE KEY blocks;
// anything else is refused with the shared text, and a single block stays on the ES256 path.
func TestDualKeyPEMShape(t *testing.T) {
	k := keyFromSeed(t, "intyga-go-sdk-test/dual-pem")
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	block := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if dual, why := readDualPrivateKey(block); dual != nil || why != "" {
		t.Fatalf("single block taken as a dual key: %q", why)
	}
	// `openssl ecparam -name prime256v1 -genkey`: EC PARAMETERS, then the SEC1 key. One key, ES256 path.
	sec1, _ := x509.MarshalECPrivateKey(k)
	ecparam := "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n" +
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1}))
	if dual, why := readDualPrivateKey(ecparam); dual != nil || why != "" {
		t.Fatalf("openssl ecparam output taken as a dual key: %q", why)
	}
	for name, text := range map[string]string{
		"three blocks": block + block + block,
		"wrong type":   block + strings.ReplaceAll(block, "PRIVATE KEY", "EC PRIVATE KEY"),
	} {
		if _, why := readDualPrivateKey(text); why != DualKeyPEMReason {
			t.Errorf("%s: %q", name, why)
		}
	}
	if _, why := readDualPrivateKey(DualPrivateKey{P256: k}); why != DualKeyPEMReason {
		t.Errorf("half a DualPrivateKey: %q", why)
	}
	// Two blocks: on a build without ML-DSA, refused as unsupported before any parsing.
	if !verify.MLDSASupported() {
		if _, why := readDualPrivateKey(block + block); why != DualKeyUnsupportedReason {
			t.Errorf("two blocks without ML-DSA: %q", why)
		}
		if _, _, err := GenerateDualOfflineKey(); err == nil || err.Error() != DualKeyUnsupportedReason {
			t.Errorf("GenerateDualOfflineKey without ML-DSA: %v", err)
		}
	} else if _, why := readDualPrivateKey(block + block); why != DualKeyPEMReason {
		// Two P-256 keys are not a dual key.
		t.Errorf("two P-256 blocks: %q", why)
	}
}

// TestOfflineSigningKeyProofES256 keeps the ES256 proof of possession: DER over the proof message.
func TestOfflineSigningKeyProofES256(t *testing.T) {
	k := keyFromSeed(t, "intyga-go-sdk-test/proof")
	pub, proof, alg, err := OfflineSigningKeyProof(k, "did:intyga:alice")
	if err != nil || alg != "ES256" {
		t.Fatalf("%v %s", err, alg)
	}
	der, _ := base64.StdEncoding.DecodeString(pub)
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := base64.StdEncoding.DecodeString(proof)
	digest := sha256.Sum256([]byte(OfflineSigningKeyProofMessage("did:intyga:alice")))
	if !ecdsa.VerifyASN1(key.(*ecdsa.PublicKey), digest[:], sig) {
		t.Fatal("ES256 proof of possession does not verify")
	}
	if OfflineSigningKeyProofMessage("did:intyga:alice") != "intyga-offline-signing-key:v1:did:intyga:alice" {
		t.Fatal("proof message")
	}
}

// TestTrustBundlePQFiles: a pinned ML-DSA-65 key file makes the co-signature mandatory (its refusal
// comes before any other file is read); the co-signature file alone is ignored.
func TestTrustBundlePQFiles(t *testing.T) {
	V := loadOfflineVectors(t)
	dir := t.TempDir()
	if err := SaveTrustBundle(dir, TrustBundleFiles{JWS: V.BundleJWS, GatewayJWK: V.GatewayJWK, PQSignature: "not-a-jws"}); err != nil {
		t.Fatal(err)
	}
	asOf, _ := time.Parse(time.RFC3339, "2026-10-06T12:00:00.123Z")
	if _, err := LoadTrustBundle(dir, asOf); err != nil {
		t.Fatalf("co-signature file without a pinned key must be ignored: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "gateway-pq-key.jwk.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTrustBundle(t.TempDir(), asOf); err == nil || !strings.Contains(err.Error(), "no trust bundle") {
		t.Fatalf("empty dir: %v", err)
	}
	if _, err := LoadTrustBundle(dir, asOf); err == nil || err.Error() != PQKeyMalformedReason {
		t.Fatalf("malformed pinned key: %v", err)
	}
	pinned, _ := json.Marshal(map[string]string{"kty": "AKP", "alg": "ML-DSA-65", "pub": strings.Repeat("A", 2603)})
	if err := os.WriteFile(filepath.Join(dir, "gateway-pq-key.jwk.json"), pinned, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadTrustBundle(dir, asOf)
	want := PQSignatureMalformedReason // the saved co-signature is "not-a-jws"
	if !verify.MLDSASupported() {
		want = PQUnsupportedReason
	}
	if err == nil || err.Error() != want {
		t.Fatalf("pinned key, bad co-signature: %v (want %q)", err, want)
	}
}
