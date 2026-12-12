//go:build go1.27

package intyga

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"os"
	"strings"
	"testing"

	verify "github.com/intyga-dev/sdk-go/v2/verify"
)

// TestGenerateDualOfflineKey: two PKCS#8 blocks, P-256 first, the ML-DSA-65 block seed-only (54 bytes
// DER); the PEM reads back to the published dual key and signs a verifying dual witness.
func TestGenerateDualOfflineKey(t *testing.T) {
	privatePEM, publicKey, err := GenerateDualOfflineKey()
	if err != nil {
		t.Fatal(err)
	}
	blocks := pemBlocks([]byte(privatePEM))
	if len(blocks) != 2 || blocks[0].Type != "PRIVATE KEY" || blocks[1].Type != "PRIVATE KEY" || len(blocks[1].Bytes) != 54 {
		t.Fatalf("PEM shape: %d blocks", len(blocks))
	}
	seedOnlyPrefix, _ := hex.DecodeString("3034020100300b060960864801650304031204228020")
	if !bytes.HasPrefix(blocks[1].Bytes, seedOnlyPrefix) {
		t.Errorf("ML-DSA-65 block is not the RFC 9881 seed-only form: %x", blocks[1].Bytes[:24])
	}
	dual, why := readDualPrivateKey(privatePEM)
	if why != "" || dual.publicKey != publicKey || !verify.IsDualPublicKey(publicKey) {
		t.Fatalf("read back: %q", why)
	}
	// Proof of possession: a dual signature over the proof message.
	pub, proof, alg, err := OfflineSigningKeyProof(privatePEM, "did:intyga:alice")
	if err != nil || alg != verify.DualSigAlg || pub != publicKey {
		t.Fatalf("proof: %v %s", err, alg)
	}
	if !verify.VerifyDualSignature(publicKey, OfflineSigningKeyProofMessage("did:intyga:alice"), proof) {
		t.Fatal("dual proof of possession does not verify")
	}
	// The P-256 half alone never yields a plain ES256 proof that the dual key accepts.
	if verify.VerifyDualSignature(publicKey, OfflineSigningKeyProofMessage("did:intyga:bob"), proof) {
		t.Fatal("proof verified for another DID")
	}
}

// TestParseMLDSA65PKCS8BothForm: the seed+expanded ("both") PKCS#8 that Node and OpenSSL export is
// accepted (x509.ParsePKCS8PrivateKey alone refuses it), the key derives from the seed, and an
// expanded key that does not match its seed is refused. The fixture was exported by Node 24 from
// xi = SHA-256("intyga-go-sdk-test/mldsa-both-form").
func TestParseMLDSA65PKCS8BothForm(t *testing.T) {
	der, err := os.ReadFile("testdata/mldsa65-both.pkcs8.der")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		t.Log("note: x509.ParsePKCS8PrivateKey now accepts the both form itself")
	}
	signer, err := parseMLDSA65PKCS8(der)
	if err != nil {
		t.Fatalf("both form refused: %v", err)
	}
	spki, _ := os.ReadFile("testdata/mldsa65-both.spki.b64")
	got, _ := x509.MarshalPKIXPublicKey(signer.Public())
	if base64.StdEncoding.EncodeToString(got) != strings.TrimSpace(string(spki)) {
		t.Fatal("both form derived a different key than Node")
	}
	xi := sha256.Sum256([]byte("intyga-go-sdk-test/mldsa-both-form"))
	want, _ := mldsa.NewPrivateKey(mldsa.MLDSA65(), xi[:])
	if !want.Equal(signer) {
		t.Fatal("both form did not use its seed")
	}
	for _, at := range []int{len(der) - 4032 + 3, len(der) - 4032 + 40, len(der) - 4032 + 100} {
		bad := append([]byte{}, der...)
		bad[at] ^= 0x01
		if _, err := parseMLDSA65PKCS8(bad); err == nil {
			t.Errorf("expanded key altered at %d accepted", at)
		}
	}
	// A dual PEM whose ML-DSA block is the both form reads.
	ecDER, _ := x509.MarshalPKCS8PrivateKey(keyFromSeed(t, "intyga-go-sdk-test/both-pair"))
	text := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER})) + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if dual, why := readDualPrivateKey(text); why != "" || dual == nil {
		t.Fatalf("dual PEM with a both-form ML-DSA block: %q", why)
	}
	// ML-DSA first, P-256 second: refused.
	swapped := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})) + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER}))
	if _, why := readDualPrivateKey(swapped); why != DualKeyPEMReason {
		t.Fatalf("swapped blocks: %q", why)
	}
	// An ML-DSA-44 key in the second block: refused.
	ml44, _ := mldsa.GenerateKey(mldsa.MLDSA44())
	der44, _ := x509.MarshalPKCS8PrivateKey(ml44)
	wrong := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER})) + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der44}))
	if _, why := readDualPrivateKey(wrong); why != DualKeyPEMReason {
		t.Fatalf("ML-DSA-44 block: %q", why)
	}
}
