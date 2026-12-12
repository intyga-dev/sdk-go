//go:build !go1.27

package intyga

import (
	"crypto"
	"testing"
)

// mlDsaSignerFromSeed: a toolchain older than Go 1.27 has no ML-DSA; the harness then expects every
// ADR 032 case to be refused as unsupported.
func mlDsaSignerFromSeed(t *testing.T, seed string) crypto.Signer { return nil }
