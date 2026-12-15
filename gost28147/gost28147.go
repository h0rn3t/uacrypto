// Package gost28147 is the former name of [dstu9311], kept so that existing
// imports still build. Every name here is the same as in dstu9311;
// `go fix` rewrites callers to it.
//
// Deprecated: use [github.com/h0rn3t/uacrypto/dstu9311].
package gost28147

import (
	"crypto/cipher"
	"hash"

	"github.com/h0rn3t/uacrypto/dstu9311"
)

// Sizes, as in [dstu9311].
const (
	//go:fix inline
	BlockSize = dstu9311.BlockSize
	//go:fix inline
	KeySize = dstu9311.KeySize
)

// Sbox is [dstu9311.Sbox].
//
//go:fix inline
type Sbox = dstu9311.Sbox

// Mode is [dstu9311.Mode].
//
//go:fix inline
type Mode = dstu9311.Mode

// Modes, as in [dstu9311].
const (
	//go:fix inline
	CTR = dstu9311.CTR
	//go:fix inline
	CFB = dstu9311.CFB
)

// ErrMACMismatch is [dstu9311.ErrMACMismatch], the same value.
var ErrMACMismatch = dstu9311.ErrMACMismatch

// NewCipher is [dstu9311.NewCipher].
//
//go:fix inline
func NewCipher(key []byte, sbox dstu9311.Sbox) (cipher.Block, error) {
	return dstu9311.NewCipher(key, sbox)
}

// NewCTR is [dstu9311.NewCTR].
//
//go:fix inline
func NewCTR(block cipher.Block, iv []byte) (cipher.Stream, error) { return dstu9311.NewCTR(block, iv) }

// NewMAC is [dstu9311.NewMAC].
//
//go:fix inline
func NewMAC(key []byte, sbox dstu9311.Sbox, size int) (hash.Hash, error) {
	return dstu9311.NewMAC(key, sbox, size)
}

// Destroy is [dstu9311.Destroy].
//
//go:fix inline
func Destroy(v any) { dstu9311.Destroy(v) }

// MACBits is [dstu9311.MACBits].
//
//go:fix inline
func MACBits(key []byte, sbox dstu9311.Sbox, msg []byte, msgBits, macBits int) ([]byte, error) {
	return dstu9311.MACBits(key, sbox, msg, msgBits, macBits)
}

// MAC9311 is [dstu9311.MAC9311].
//
//go:fix inline
func MAC9311(key []byte, sbox dstu9311.Sbox, msg []byte, macBits int) ([]byte, error) {
	return dstu9311.MAC9311(key, sbox, msg, macBits)
}

// VerifyMAC9311 is [dstu9311.VerifyMAC9311].
//
//go:fix inline
func VerifyMAC9311(key []byte, sbox dstu9311.Sbox, msg []byte, msgBits int, mac []byte, macBits int) error {
	return dstu9311.VerifyMAC9311(key, sbox, msg, msgBits, mac, macBits)
}

// XORKeyStreamBits is [dstu9311.XORKeyStreamBits].
//
//go:fix inline
func XORKeyStreamBits(s cipher.Stream, dst, src []byte, nbits int) {
	dstu9311.XORKeyStreamBits(s, dst, src, nbits)
}

// EncryptWithMAC is [dstu9311.EncryptWithMAC].
//
//go:fix inline
func EncryptWithMAC(key []byte, sbox dstu9311.Sbox, mode dstu9311.Mode, iv, header, plaintext []byte, macBits int) (ciphertext, mac []byte, err error) {
	return dstu9311.EncryptWithMAC(key, sbox, mode, iv, header, plaintext, macBits)
}

// DecryptWithMAC is [dstu9311.DecryptWithMAC].
//
//go:fix inline
func DecryptWithMAC(key []byte, sbox dstu9311.Sbox, mode dstu9311.Mode, iv, header, ciphertext, mac []byte, macBits int) ([]byte, error) {
	return dstu9311.DecryptWithMAC(key, sbox, mode, iv, header, ciphertext, mac, macBits)
}

// DKE1 is [dstu9311.DKE1].
//
//go:fix inline
func DKE1() dstu9311.Sbox { return dstu9311.DKE1() }

// DKE1Appendix is [dstu9311.DKE1Appendix].
//
//go:fix inline
func DKE1Appendix(n int) (dstu9311.Sbox, error) { return dstu9311.DKE1Appendix(n) }

// GOST34311ExampleSbox is [dstu9311.GOST34311ExampleSbox].
//
//go:fix inline
func GOST34311ExampleSbox() dstu9311.Sbox { return dstu9311.GOST34311ExampleSbox() }

// UnpackDKE is [dstu9311.UnpackDKE].
//
//go:fix inline
func UnpackDKE(dke []byte) (dstu9311.Sbox, error) { return dstu9311.UnpackDKE(dke) }

// PackDKE is [dstu9311.PackDKE].
//
//go:fix inline
func PackDKE(s dstu9311.Sbox) []byte { return dstu9311.PackDKE(s) }
