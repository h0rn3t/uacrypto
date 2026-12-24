package certstore_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/h0rn3t/uacrypto/certstore"
	"github.com/h0rn3t/uacrypto/dstu4145"
	"github.com/h0rn3t/uacrypto/dstu9311"
	"github.com/h0rn3t/uacrypto/pki"
)

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// newCert returns a self-signed certificate of key.
func newCert(t *testing.T, key *ecdsa.PrivateKey, name string, usage x509.KeyUsage) *x509.Certificate {
	t.Helper()
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, KeyUsage: usage,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func open(t *testing.T, dir string) *certstore.Store {
	t.Helper()
	s, err := certstore.Open(dir)
	if err != nil {
		t.Fatalf("Open error = %v", err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("Close error = %v", err)
		}
	})
	return s
}

func aliases(t *testing.T, s *certstore.Store, q certstore.Query) []string {
	t.Helper()
	entries, err := s.Find(q)
	if err != nil {
		t.Fatalf("Find error = %v", err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Alias)
	}
	return out
}

func TestReopen(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "store")
	key := newKey(t)
	sign, agree := newCert(t, key, "підпис", x509.KeyUsageDigitalSignature), newCert(t, key, "узгодження", x509.KeyUsageKeyAgreement)
	other, anyUsage := newCert(t, newKey(t), "інший", x509.KeyUsageDigitalSignature), newCert(t, newKey(t), "будь-який", 0)

	first, err := certstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Import(certstore.Entry{Alias: "підпис", Certificate: sign}); err != nil {
		t.Fatalf("Import(one) error = %v", err)
	}
	if err := first.Import(certstore.Entry{Alias: "узгодження", Certificate: agree}, certstore.Entry{Alias: "інший", Certificate: other},
		certstore.Entry{Alias: "../../інший", Certificate: other}, certstore.Entry{Alias: "будь-який", Certificate: anyUsage}); err != nil {
		t.Fatalf("Import(batch) error = %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	s := open(t, dir)
	for alias, want := range map[string]*x509.Certificate{"підпис": sign, "узгодження": agree, "інший": other, "../../інший": other, "будь-який": anyUsage} {
		if got, err := s.ByAlias(alias); err != nil || !got.Equal(want) {
			t.Errorf("ByAlias(%q) = %v, %v, want %s", alias, got, err, want.Subject)
		}
	}
	for _, alias := range []string{"", "Підпис", "../index.json", "certs"} {
		if got, err := s.ByAlias(alias); !errors.Is(err, certstore.ErrNotFound) {
			t.Errorf("ByAlias(%q) = %v, %v, want ErrNotFound", alias, got, err)
		}
	}
	spki := sign.RawSubjectPublicKeyInfo
	for _, tt := range []struct {
		name string
		q    certstore.Query
		want []string
	}{
		{"key", certstore.Query{PublicKey: spki}, []string{"підпис", "узгодження"}},
		{"key and signature", certstore.Query{PublicKey: spki, KeyUsage: x509.KeyUsageDigitalSignature}, []string{"підпис"}},
		{"key and agreement", certstore.Query{PublicKey: spki, KeyUsage: x509.KeyUsageKeyAgreement}, []string{"узгодження"}},
		{"key and both", certstore.Query{PublicKey: spki, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyAgreement}, nil},
		{"usage", certstore.Query{KeyUsage: x509.KeyUsageKeyAgreement}, []string{"узгодження", "будь-який"}},
		{"another key", certstore.Query{PublicKey: newCert(t, newKey(t), "x", 0).RawSubjectPublicKeyInfo}, nil},
		{"all", certstore.Query{}, []string{"підпис", "узгодження", "інший", "../../інший", "будь-який"}},
	} {
		if got := aliases(t, s, tt.q); !slices.Equal(got, tt.want) {
			t.Errorf("Find(%s) = %q, want %q", tt.name, got, tt.want)
		}
	}
	if _, err := s.Find(certstore.Query{PublicKey: []byte{1}}); err == nil {
		t.Error("Find(malformed key) error = nil")
	}

	// a self-signed certificate in the store is no trust anchor
	entries, err := s.Find(certstore.Query{})
	if err != nil {
		t.Fatal(err)
	}
	var stored []*x509.Certificate
	for _, e := range entries {
		stored = append(stored, e.Certificate)
	}
	if path, err := pki.VerifyCertificate(sign, pki.VerifyOptions{Intermediates: stored}); !errors.Is(err, pki.ErrUntrusted) {
		t.Errorf("VerifyCertificate with the store as intermediates = %d certificates, %v, want ErrUntrusted", len(path), err)
	}
}

// The two certificates have the key in the two forms Ukrainian CAs write.
func TestFindDSTUKeyInAnyForm(t *testing.T) {
	curve, err := dstu4145.NamedCurve(dstu4145.M257)
	if err != nil {
		t.Fatal(err)
	}
	key, err := dstu4145.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dkes := []dstu9311.Sbox{dstu9311.DKE1(), dstu9311.GOST34311ExampleSbox()} // an SPKI without the DKE and one with it
	s := open(t, t.TempDir())
	var spkis [][]byte
	for i, dke := range dkes {
		spki, err := pki.MarshalPublicKey(&pki.PublicKey{Key: key.Public(), DKE: dke})
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 1)), Subject: pkix.Name{CommonName: "x"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
		der, err := pki.CreateCertificate(rand.Reader, tmpl, tmpl, spki, key)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Import(certstore.Entry{Alias: fmt.Sprint("форма ", i), Certificate: cert}); err != nil {
			t.Fatal(err)
		}
		spkis = append(spkis, spki)
	}
	if bytes.Equal(spkis[0], spkis[1]) {
		t.Fatal("the two forms are the same")
	}
	for i, spki := range spkis {
		if got := aliases(t, s, certstore.Query{PublicKey: spki}); len(got) != 2 {
			t.Errorf("Find(form %d) = %q, want both certificates", i, got)
		}
	}
}

func TestImportIsAllOrNothing(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir)
	a, b, c := newCert(t, newKey(t), "a", 0), newCert(t, newKey(t), "b", 0), newCert(t, newKey(t), "c", 0)
	if err := s.Import(certstore.Entry{Alias: "a", Certificate: a}); err != nil {
		t.Fatal(err)
	}
	unchanged := func(when string) {
		t.Helper()
		for name, s := range map[string]*certstore.Store{"open": s, "reopened": open(t, dir)} {
			if got := aliases(t, s, certstore.Query{}); !slices.Equal(got, []string{"a"}) {
				t.Errorf("%s: the %s store has %q, want a alone", when, name, got)
			}
		}
		if got, err := s.ByAlias("a"); err != nil || !got.Equal(a) {
			t.Errorf("%s: a = %v, %v, want the first certificate", when, got, err)
		}
		if _, err := os.Stat(filepath.Join(dir, "writer.lock")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: writer.lock is left: %v", when, err)
		}
	}
	for name, entries := range map[string][]certstore.Entry{
		"conflict with the store": {{Alias: "b", Certificate: b}, {Alias: "a", Certificate: c}},
		"conflict in the batch":   {{Alias: "b", Certificate: b}, {Alias: "b", Certificate: c}},
	} {
		if err := s.Import(entries...); !errors.Is(err, certstore.ErrConflict) {
			t.Errorf("Import(%s) error = %v, want ErrConflict", name, err)
		}
		unchanged(name)
	}
	for name, e := range map[string]certstore.Entry{
		"empty alias": {Certificate: b}, "long alias": {Alias: strings.Repeat("a", 1025), Certificate: b}, "alias not UTF-8": {Alias: "\xff", Certificate: b},
		"nil certificate": {Alias: "x"}, "template": {Alias: "x", Certificate: &x509.Certificate{}},
	} {
		if err := s.Import(certstore.Entry{Alias: "b", Certificate: b}, e); err == nil {
			t.Errorf("Import(%s) error = nil", name)
		}
		unchanged(name)
	}

	// writes that fail: of a certificate, then of the index
	if os.Geteuid() != 0 {
		for _, sub := range []string{"certs", "."} {
			path := filepath.Join(dir, sub)
			if sub == "." {
				// the lock file needs the directory too, so the index itself is made unwritable
				if err := os.Mkdir(filepath.Join(dir, "index.json.tmp"), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "index.json.tmp", "x"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Chmod(path, 0o500); err != nil { //nolint:gosec // G302: a directory needs the x bit
				t.Fatal(err)
			}
			if err := s.Import(certstore.Entry{Alias: "b", Certificate: b}, certstore.Entry{Alias: "c", Certificate: c}); err == nil {
				t.Errorf("Import with %s not writable succeeded", sub)
			}
			unchanged(sub + " not writable")
			if err := os.Chmod(path, 0o700); err != nil { //nolint:gosec // G302: a directory needs the x bit
				t.Fatal(err)
			}
		}
		if err := os.Remove(filepath.Join(dir, "index.json.tmp", "x")); err != nil {
			t.Fatal(err)
		}
	}
	// the same import goes through afterwards, with what the failed ones left behind
	if err := s.Import(certstore.Entry{Alias: "a", Certificate: a}, certstore.Entry{Alias: "b", Certificate: b}, certstore.Entry{Alias: "c", Certificate: c}); err != nil {
		t.Errorf("Import after the failures error = %v", err)
	}
	if got := aliases(t, s, certstore.Query{}); !slices.Equal(got, []string{"a", "b", "c"}) {
		t.Errorf("the store has %q, want a, b, c", got)
	}
}

func TestOneWriter(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "writer.lock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cert := newCert(t, newKey(t), "a", 0)
	if err := s.Import(certstore.Entry{Alias: "a", Certificate: cert}); !errors.Is(err, certstore.ErrLocked) {
		t.Errorf("Import during another error = %v, want ErrLocked", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "writer.lock")); err != nil {
		t.Errorf("the lock of the other import is gone: %v", err)
	}
}

func TestStaysInDirectory(t *testing.T) {
	cert, outsider := newCert(t, newKey(t), "a", 0), newCert(t, newKey(t), "outsider", 0)
	link := func(t *testing.T, target, name string) {
		t.Helper()
		if err := os.Symlink(target, name); err != nil {
			t.Skipf("no symbolic links here: %v", err)
		}
	}
	t.Run("certificates", func(t *testing.T) {
		dir, outside := t.TempDir(), t.TempDir()
		link(t, outside, filepath.Join(dir, "certs"))
		s := open(t, dir)
		if err := s.Import(certstore.Entry{Alias: "a", Certificate: cert}); err == nil {
			t.Error("Import wrote through a symbolic link")
		}
		if files, err := os.ReadDir(outside); err != nil || len(files) != 0 {
			t.Errorf("the directory outside has %d files, %v", len(files), err)
		}
	})
	t.Run("index", func(t *testing.T) {
		dir, outside := t.TempDir(), t.TempDir()
		full := open(t, outside)
		if err := full.Import(certstore.Entry{Alias: "outsider", Certificate: outsider}); err != nil {
			t.Fatal(err)
		}
		link(t, filepath.Join(outside, "index.json"), filepath.Join(dir, "index.json"))
		if s, err := certstore.Open(dir); err == nil {
			t.Errorf("Open read an index outside: %v", s.Close())
		}
	})
	t.Run("one certificate", func(t *testing.T) {
		dir, outside := t.TempDir(), filepath.Join(t.TempDir(), "x.der")
		s := open(t, dir)
		if err := s.Import(certstore.Entry{Alias: "a", Certificate: cert}); err != nil {
			t.Fatal(err)
		}
		files, err := filepath.Glob(filepath.Join(dir, "certs", "*.der"))
		if err != nil || len(files) != 1 {
			t.Fatalf("certificates %v, %v, want one", files, err)
		}
		if err := os.Rename(files[0], outside); err != nil {
			t.Fatal(err)
		}
		link(t, outside, files[0])
		if got, err := s.ByAlias("a"); err == nil {
			t.Errorf("ByAlias followed a link to %s", got.Subject)
		}
	})
	t.Run("changed certificate", func(t *testing.T) {
		dir := t.TempDir()
		s := open(t, dir)
		if err := s.Import(certstore.Entry{Alias: "a", Certificate: cert}); err != nil {
			t.Fatal(err)
		}
		files, err := filepath.Glob(filepath.Join(dir, "certs", "*.der"))
		if err != nil || len(files) != 1 {
			t.Fatalf("certificates %v, %v, want one", files, err)
		}
		if err := os.WriteFile(files[0], outsider.Raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := s.ByAlias("a"); err == nil {
			t.Errorf("ByAlias returned %s for a changed file", got.Subject)
		}
	})
	t.Run("malformed index", func(t *testing.T) {
		for _, content := range []string{"", "{", `{"version":2}`, `{"version":1,"entries":[{"alias":"a","sha256":"../../x"}]}`} {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "index.json"), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if s, err := certstore.Open(dir); err == nil {
				t.Errorf("Open(index %q) error = nil, %v", content, s.Close())
			}
		}
	})
}

// Readers see every batch whole: the entries of a batch share its number.
func TestConcurrentReaders(t *testing.T) {
	const batches, size = 12, 3
	dir := t.TempDir()
	writer := open(t, dir)
	key := newKey(t)
	certs := make([][]certstore.Entry, batches)
	for i := range certs {
		for j := range size {
			certs[i] = append(certs[i], certstore.Entry{Alias: fmt.Sprintf("%d/%d", i, j), Certificate: newCert(t, key, "x", 0)})
		}
	}
	done := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		reader := open(t, dir)
		wg.Go(func() {
			seen := 0
			for {
				entries, err := reader.Find(certstore.Query{})
				if err != nil || len(entries)%size != 0 || len(entries) < seen {
					t.Errorf("Find = %d entries after %d, %v, want whole batches", len(entries), seen, err)
					return
				}
				seen = len(entries)
				select {
				case <-done:
					return
				default:
				}
			}
		})
	}
	for _, batch := range certs {
		if err := writer.Import(batch...); err != nil {
			t.Errorf("Import error = %v", err)
		}
	}
	close(done)
	wg.Wait()
	if got := aliases(t, writer, certstore.Query{}); len(got) != batches*size {
		t.Errorf("%d entries, want %d", len(got), batches*size)
	}
}
