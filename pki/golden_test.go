package pki_test

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"math/big"
	mrand "math/rand/v2"
	"testing"
	"testing/synctest"
	"time"

	"github.com/h0rn3t/uacrypto/pki"
)

// The digests were taken on commit e49bf33, before SignData, SignPAdES and
// the functions of a CA moved onto the signing core they share with other
// keys: with the same key, random bytes and clock they must return the same
// bytes as then.
func TestSignedBytesUnchanged(t *testing.T) {
	key, err := pki.ParsePKCS8PrivateKey(readTestdata(t, "jkurwa-key40a0.der"))
	if err != nil {
		t.Fatal(err)
	}
	spki := certSPKI(t, readTestdata(t, "jkurwa-self-signed-enc-40a0.cer"))
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	root := rootTemplate()
	root.NotBefore, root.NotAfter = start, start.Add(time.Hour)
	der, err := pki.CreateCertificate(mrand.NewChaCha8([32]byte{}), root, root, spki, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	local := time.Local
	time.Local = time.UTC // SignPAdES writes /M in local time
	t.Cleanup(func() { time.Local = local })
	tests := []struct {
		name, want string
		make       func(random *mrand.ChaCha8) ([]byte, error)
	}{
		{"SignData Kupyna", "eb49c6d857939861f7b020698d8ed1c581138ffec4c799d64ba871544b90e421", func(r *mrand.ChaCha8) ([]byte, error) {
			return pki.SignData(r, []byte("content"), key, cert, pki.SignOptions{})
		}},
		{"SignData Kupyna detached", "95797373a8825cc4d1f5296f948ec99c11c7792e3eacc8be8d7f9b8fb7d3d9c7", func(r *mrand.ChaCha8) ([]byte, error) {
			return pki.SignData(r, []byte("content"), key, cert, pki.SignOptions{Detached: true})
		}},
		{"SignData GOST", "d21d0754946d2333e67a6b3ffa5b98427c4605f94cf7b6ad0eda45ac36f40f9d", func(r *mrand.ChaCha8) ([]byte, error) {
			return pki.SignData(r, []byte("content"), key, cert, pki.SignOptions{GOST34311: true})
		}},
		{"SignData GOST detached", "bf7a774d9425d7c75a2794cee346086eaa06d0faade02b94bc1afe1a1f799e0e", func(r *mrand.ChaCha8) ([]byte, error) {
			return pki.SignData(r, []byte("content"), key, cert, pki.SignOptions{GOST34311: true, Detached: true})
		}},
		{"SignPAdES", "1b0d478f1ddc75e081c69a19dea034fb68502b1aa216421a959b4f8b15048ed1", func(r *mrand.ChaCha8) ([]byte, error) {
			return pki.SignPAdES(t.Context(), r, czoTestPDF(t), key, cert, pki.SignOptions{}, nil)
		}},
		{"CreateCertificate", "a4f074a0fc9c3d707634c06162910cb551f699443514ccb7fe61deebe117b805", func(r *mrand.ChaCha8) ([]byte, error) {
			return pki.CreateCertificate(r, root, root, spki, key)
		}},
		{"CreateCertificateRequest", "ddec000598b7fe59cecfc259bdc44f273445e2804276abf621a29a4c9fd21d13", func(r *mrand.ChaCha8) ([]byte, error) {
			return pki.CreateCertificateRequest(r, &x509.CertificateRequest{RawSubject: cert.RawSubject}, key)
		}},
		{"CreateRevocationList", "d8ce8244dcae828dd5003e989a8c2eb7a054d308ecad72e3187f464ae3b1cb15", func(r *mrand.ChaCha8) ([]byte, error) {
			return pki.CreateRevocationList(r, &x509.RevocationList{
				Number: big.NewInt(5), ThisUpdate: time.Now(), NextUpdate: time.Now().Add(time.Hour),
				RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: big.NewInt(7), RevocationTime: time.Now()}},
			}, cert, key)
		}},
		{"CreateOCSPResponse", "74d47f0ed4cbcc36914701737e292d687770f4cbd8918f2077ad12c2b42dca5c", func(r *mrand.ChaCha8) ([]byte, error) {
			return pki.CreateOCSPResponse(r, &pki.OCSPResponseTemplate{
				ProducedAt: time.Now(), Nonce: []byte{4, 1, 9},
				Responses: []pki.OCSPSingleResponse{{CertID: pki.OCSPCertID{HashAlgorithm: oidGOST34311, IssuerNameHash: []byte{1}, IssuerKeyHash: []byte{2}, SerialNumber: big.NewInt(7)}, ThisUpdate: time.Now()}},
			}, cert, key)
		}},
		{"CreateTimeStampResponse", "877e7b27eb1d0a78c854a3095af4098dce33cc23c2c12d361d0d6d7d969d7e78", func(r *mrand.ChaCha8) ([]byte, error) {
			req, err := pki.ParseTimeStampRequest(timeStampRequest(t, nil, big.NewInt(3), true, nil))
			if err != nil {
				return nil, err
			}
			return pki.CreateTimeStampResponse(r, req, &pki.TimeStamp{Time: time.Now(), SerialNumber: big.NewInt(9), Certificate: cert}, key)
		}},
		{"EncodePFX", "2aaa66ce2b4ff0b779242bcfa05e1d90272d7241329882a1bb1bec6c22328684", func(r *mrand.ChaCha8) ([]byte, error) {
			p := &pki.PFX{Certificates: []*x509.Certificate{cert}}
			p.Keys = append(p.Keys, key)
			return pki.EncodePFX(r, p, "password", 10)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { // the clock stands at 2000-01-01
				got, err := tt.make(mrand.NewChaCha8([32]byte{'g', 'o', 'l', 'd', 'e', 'n'}))
				if err != nil {
					t.Fatal(err)
				}
				if sum := sha256.Sum256(got); hex.EncodeToString(sum[:]) != tt.want {
					t.Errorf("SHA-256 of the result = %x, want %s", sum, tt.want)
				}
			})
		})
	}
}
