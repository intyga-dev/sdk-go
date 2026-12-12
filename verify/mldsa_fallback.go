//go:build !go1.27

package verify

// mlDsaSupported: built by a toolchain older than Go 1.27, which has no crypto/mldsa. Every dual
// witness, dual DEWP leaf and ML-DSA-65 anchor is refused with MLDSAUnsupportedReason (ADR 032
// decision 9): never skipped, never counted. Rebuild with Go 1.27+ to verify them.
const mlDsaSupported = false

func verifyMLDSA65Raw(rawKey, message, signature []byte) bool { return false }
