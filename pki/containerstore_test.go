package pki_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // G505: the MAC of a hand-made file
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/h0rn3t/uacrypto/pki"
)

const containerPassword = "пароль" //nolint:gosec // G101: the password of files in testdata

// The openssl-ec-* files hold openssl-ec-key.der as OpenSSL 4.1.1 encrypted
// it, one for each PRF of PBKDF2.
func TestDecryptPKCS8OpenSSL(t *testing.T) {
	want := readTestdata(t, "openssl-ec-key.der")
	for _, file := range []string{"openssl-ec-aes-sha224.p8", "openssl-ec-aes-sha256.p8", "openssl-ec-aes-sha384.p8", "openssl-ec-aes-sha512.p8"} {
		der := readTestdata(t, file)
		if got, err := pki.DecryptPKCS8PrivateKey(der, containerPassword); err != nil || !bytes.Equal(got, want) {
			t.Errorf("DecryptPKCS8PrivateKey(%s) = %x, %v, want %x", file, got, err, want)
		}
		if got, err := pki.DecryptPKCS8PrivateKey(der, "інший"); !errors.Is(err, pki.ErrIncorrectPassword) || got != nil {
			t.Errorf("DecryptPKCS8PrivateKey(%s, wrong password) = %x, %v, want ErrIncorrectPassword", file, got, err)
		}
	}
}

// aesPBES2 mirrors the PBES2 parameters with AES.
type aesPBES2 struct {
	KDF struct {
		Algorithm asn1.ObjectIdentifier
		Params    struct {
			Salt       []byte
			Iterations int
			KeyLength  int `asn1:"optional"`
			PRF        pkix.AlgorithmIdentifier
		}
	}
	Scheme struct {
		Algorithm asn1.ObjectIdentifier
		IV        []byte
	}
}

func TestEncryptPKCS8PrivateKeyAES(t *testing.T) {
	key := readTestdata(t, "openssl-ec-key.der")
	for _, h := range []crypto.Hash{crypto.SHA224, crypto.SHA256, crypto.SHA384, crypto.SHA512} {
		// the length of a PKCS#8 key modulo 16 decides the padding: a whole block of it too
		for _, der := range [][]byte{key, mustMarshal(t, asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: make([]byte, 14)})} {
			encrypted, err := pki.EncryptPKCS8PrivateKeyAES(rand.Reader, der, containerPassword, h, 3)
			if err != nil {
				t.Fatalf("EncryptPKCS8PrivateKeyAES(%v) error = %v", h, err)
			}
			if got, err := pki.DecryptPKCS8PrivateKey(encrypted, containerPassword); err != nil || !bytes.Equal(got, der) {
				t.Errorf("DecryptPKCS8PrivateKey(%v) = %x, %v, want %x", h, got, err, der)
			}
		}
	}
	for name, encrypt := range map[string]func() ([]byte, error){
		"SHA-1": func() ([]byte, error) {
			return pki.EncryptPKCS8PrivateKeyAES(rand.Reader, key, containerPassword, crypto.SHA1, 1)
		},
		"no hash": func() ([]byte, error) {
			return pki.EncryptPKCS8PrivateKeyAES(rand.Reader, key, containerPassword, 0, 1)
		},
		"0 iterations": func() ([]byte, error) {
			return pki.EncryptPKCS8PrivateKeyAES(rand.Reader, key, containerPassword, crypto.SHA256, 0)
		},
		"2^24+1 iterations": func() ([]byte, error) {
			return pki.EncryptPKCS8PrivateKeyAES(rand.Reader, key, containerPassword, crypto.SHA256, 1<<24+1)
		},
	} {
		if got, err := encrypt(); err == nil {
			t.Errorf("EncryptPKCS8PrivateKeyAES(%s) = %x, want an error", name, got)
		}
	}

	edit := func(f func(p *aesPBES2, data *[]byte)) []byte {
		encrypted, err := pki.EncryptPKCS8PrivateKeyAES(rand.Reader, key, containerPassword, crypto.SHA256, 1)
		if err != nil {
			t.Fatal(err)
		}
		var info testEncryptedKey
		if _, err := asn1.Unmarshal(encrypted, &info); err != nil {
			t.Fatal(err)
		}
		var p aesPBES2
		if _, err := asn1.Unmarshal(info.Algorithm.Parameters.FullBytes, &p); err != nil {
			t.Fatal(err)
		}
		f(&p, &info.Data)
		info.Algorithm.Parameters = asn1.RawValue{FullBytes: mustMarshal(t, p)}
		return mustMarshal(t, info)
	}
	if got, err := pki.DecryptPKCS8PrivateKey(edit(func(p *aesPBES2, _ *[]byte) { p.KDF.Params.KeyLength = 32 }), containerPassword); err != nil || !bytes.Equal(got, key) {
		t.Errorf("DecryptPKCS8PrivateKey(explicit key length) = %x, %v", got, err)
	}
	for name, der := range map[string][]byte{
		"IV of 15 bytes":    edit(func(p *aesPBES2, _ *[]byte) { p.Scheme.IV = p.Scheme.IV[:15] }),
		"IV of 17 bytes":    edit(func(p *aesPBES2, _ *[]byte) { p.Scheme.IV = append(p.Scheme.IV, 0) }),
		"key of 16 bytes":   edit(func(p *aesPBES2, _ *[]byte) { p.KDF.Params.KeyLength = 16 }),
		"0 iterations":      edit(func(p *aesPBES2, _ *[]byte) { p.KDF.Params.Iterations = 0 }),
		"2^24+1 iterations": edit(func(p *aesPBES2, _ *[]byte) { p.KDF.Params.Iterations = 1<<24 + 1 }),
		"PRF on SHA-1": edit(func(p *aesPBES2, _ *[]byte) {
			p.KDF.Params.PRF.Algorithm = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 7}
		}),
		"AES-128": edit(func(p *aesPBES2, _ *[]byte) {
			p.Scheme.Algorithm = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
		}),
		"no data":        edit(func(_ *aesPBES2, d *[]byte) { *d = nil }),
		"partial block":  edit(func(_ *aesPBES2, d *[]byte) { *d = (*d)[:len(*d)-1] }),
		"last block cut": edit(func(_ *aesPBES2, d *[]byte) { *d = (*d)[:len(*d)-16] }),
		"last byte":      edit(func(_ *aesPBES2, d *[]byte) { (*d)[len(*d)-1] ^= 1 }),
	} {
		if got, err := pki.DecryptPKCS8PrivateKey(der, containerPassword); err == nil || got != nil {
			t.Errorf("DecryptPKCS8PrivateKey(%s) = %x, %v, want an error", name, got, err)
		}
	}
}

func TestDecodePKCS12OpenSSL(t *testing.T) {
	key := readTestdata(t, "openssl-ec-key.der")
	for _, bits := range []string{"224", "256", "384", "512"} {
		data := readTestdata(t, "openssl-ec-mac-sha"+bits+".p12")
		s, err := pki.DecodePKCS12(data, containerPassword)
		if err != nil {
			t.Fatalf("DecodePKCS12(SHA-%s) error = %v", bits, err)
		}
		if len(s.Entries) != 1 {
			t.Fatalf("DecodePKCS12(SHA-%s) = %d entries, want 1", bits, len(s.Entries))
		}
		e := s.Entries[0]
		if e.Alias != "Ключ "+bits || !bytes.Equal(e.PKCS8, key) || len(e.LocalKeyID) != 20 || !slices.Equal(chainNames(e), []string{"uacrypto test leaf", "uacrypto test CA"}) {
			t.Errorf("DecodePKCS12(SHA-%s) = alias %q, localKeyID %x, chain %v", bits, e.Alias, e.LocalKeyID, chainNames(e))
		}
		if _, err := pki.DecodePKCS12(data, "інший"); !errors.Is(err, pki.ErrIncorrectPassword) {
			t.Errorf("DecodePKCS12(SHA-%s, wrong password) error = %v, want ErrIncorrectPassword", bits, err)
		}
		// any changed byte of the content: the MAC fails before a key is decrypted
		for _, at := range []int{len(data) / 4, len(data) / 2, len(data) - 200} {
			changed := bytes.Clone(data)
			changed[at] ^= 1
			if s, err := pki.DecodePKCS12(changed, containerPassword); err == nil || s != nil {
				t.Errorf("DecodePKCS12(SHA-%s, byte %d changed) = %v, %v, want an error", bits, at, s, err)
			}
		}
	}
}

func chainNames(e pki.KeyStoreEntry) []string {
	var names []string
	for _, c := range e.Chain {
		names = append(names, c.Certificate.Subject.CommonName)
	}
	return names
}

// java-multi.jks was made by keytool of OpenJDK 21; the key under "ключec"
// has a password of its own.
func javaPasswords(alias string) string {
	if alias == "ключec" {
		return "keypass1"
	}
	return "storepass"
}

func TestDecodeJavaStores(t *testing.T) {
	jks, err := pki.DecodeJKSKeyStore(readTestdata(t, "java-multi.jks"), pki.JKSPasswords{Store: "storepass", Key: javaPasswords})
	if err != nil {
		t.Fatalf("DecodeJKSKeyStore(java-multi.jks) error = %v", err)
	}
	got := map[string]pki.KeyStoreEntry{}
	for _, e := range jks.Entries {
		got[e.Alias] = e
		if e.Created.Year() != 2026 {
			t.Errorf("entry %q created %v, want 2026", e.Alias, e.Created)
		}
	}
	if len(jks.Entries) != 3 || !slices.Equal(chainNames(got["ключec"]), []string{"java ec"}) || !slices.Equal(chainNames(got["rsa"]), []string{"java rsa"}) ||
		!got["довірений"].Trusted || got["довірений"].PKCS8 != nil || got["rsa"].Trusted {
		t.Errorf("DecodeJKSKeyStore(java-multi.jks) = %d entries: %v", len(jks.Entries), got)
	}
	ec, rsaEntry := got["ключec"], got["rsa"]
	if s, err := ec.Signer(); err != nil || reflect.TypeOf(s) != reflect.TypeFor[*ecdsa.PrivateKey]() {
		t.Errorf("Signer(ключec) = %T, %v, want *ecdsa.PrivateKey", s, err)
	}
	if s, err := rsaEntry.Signer(); err != nil || reflect.TypeOf(s) != reflect.TypeFor[*rsa.PrivateKey]() {
		t.Errorf("Signer(rsa) = %T, %v, want *rsa.PrivateKey", s, err)
	}
	if _, err := pki.DecodeJKSKeyStore(readTestdata(t, "java-multi.jks"), pki.JKSPasswords{Store: "storepass"}); !errors.Is(err, pki.ErrIncorrectPassword) {
		t.Errorf("DecodeJKSKeyStore without the key password error = %v, want ErrIncorrectPassword", err)
	}

	p12, err := pki.DecodePKCS12(readTestdata(t, "java-multi.p12"), "storepass")
	if err != nil {
		t.Fatalf("DecodePKCS12(java-multi.p12) error = %v", err)
	}
	if len(p12.Entries) != 2 || p12.Entries[0].Alias != "rsa" || !bytes.Equal(p12.Entries[0].PKCS8, rsaEntry.PKCS8) ||
		p12.Entries[1].Alias != "довірений" || !p12.Entries[1].Trusted || !strings.HasPrefix(string(p12.Entries[0].LocalKeyID), "Time ") {
		t.Errorf("DecodePKCS12(java-multi.p12) = %+v", p12.Entries)
	}
}

// newTestStore returns a store with a DSTU 4145 and an ECDSA key under one CA,
// an RSA key and certificates that belong to no key.
func newTestStore(t *testing.T) (*pki.KeyStore, party) {
	t.Helper()
	ca := newParty(t, nil, "ЦСК", pki.DSTU4145GOST34311, nil)
	entry := func(alias string, key crypto.PrivateKey, chain ...*x509.Certificate) pki.KeyStoreEntry {
		e, err := pki.NewKeyEntry(alias, key, chain...)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	dstuKey := newKey(t)
	tmpl := rootTemplate()
	tmpl.Subject.CommonName, tmpl.IsCA, tmpl.MaxPathLenZero = "підписувач", false, false
	der, err := pki.IssueCertificate(t.Context(), rand.Reader, tmpl, ca.cert, marshalKey(t, dstuKey), ca.key, ca.profile)
	if err != nil {
		t.Fatal(err)
	}
	dstuCert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	ec := newParty(t, &ca, "ec", pki.ECDSASHA256, nil)
	r := newParty(t, nil, "rsa", pki.RSASHA256, nil)
	lone := newParty(t, nil, "окремий", pki.ECDSASHA256, nil)
	trusted := pki.NewTrustedCertificateEntry("довірений", readCert(t, "czo-2020.der"))
	s := &pki.KeyStore{Entries: []pki.KeyStoreEntry{
		entry("Мій ключ", dstuKey, dstuCert, ca.cert),
		entry("ec 😀", ec.key, ec.cert, ca.cert),
		entry("", r.key, r.cert),
		{Alias: "окремий", Chain: []pki.KeyStoreCertificate{{Certificate: lone.cert}}},
		trusted,
	}}
	s.Entries[1].LocalKeyID = []byte{1, 2, 3}
	s.Entries[1].Attributes = []pki.CMSAttribute{{Type: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 17, 1}, Values: [][]byte{mustMarshal(t, "provider")}}}
	s.Entries[1].Chain[0].FriendlyName = "сертифікат"
	return s, ca
}

// describe lists what a round trip must keep, without the localKeyID that
// EncodePKCS12 adds.
func describe(s *pki.KeyStore) []string {
	var out []string
	for _, e := range s.Entries {
		line := []string{e.Alias, string(e.PKCS8), strconv.FormatBool(e.Trusted)}
		for _, a := range e.Attributes {
			line = append(line, a.Type.String(), string(bytes.Join(a.Values, nil)))
		}
		for _, c := range e.Chain {
			line = append(line, string(c.Certificate.Raw), c.FriendlyName)
		}
		out = append(out, strings.Join(line, "|"))
	}
	return out
}

func TestPKCS12RoundTrip(t *testing.T) {
	s, _ := newTestStore(t)
	want := describe(s)
	for _, p := range []pki.PKCS12Protection{
		{Iterations: 2},
		{Iterations: 2, EncryptCertificates: true},
		{Hash: crypto.SHA224, MACHash: crypto.SHA224, Iterations: 2, EncryptCertificates: true},
		{Hash: crypto.SHA256, MACHash: crypto.SHA256, Iterations: 2},
		{Hash: crypto.SHA384, MACHash: crypto.SHA384, Iterations: 2, EncryptCertificates: true},
		{Hash: crypto.SHA512, MACHash: crypto.SHA512, Iterations: 2, EncryptCertificates: true},
		{Hash: crypto.SHA512, Iterations: 2}, // AES under the MAC of IIT
	} {
		data, err := pki.EncodePKCS12(rand.Reader, s, containerPassword, p)
		if err != nil {
			t.Fatalf("EncodePKCS12(%+v) error = %v", p, err)
		}
		if visible := bytes.Contains(data, s.Entries[4].Chain[0].Certificate.Raw); visible == p.EncryptCertificates {
			t.Errorf("EncodePKCS12(%+v): certificates in the clear %v", p, visible)
		}
		back, err := pki.DecodePKCS12(data, containerPassword)
		if err != nil {
			t.Fatalf("DecodePKCS12(%+v) error = %v", p, err)
		}
		if got := describe(back); !slices.Equal(got, want) {
			t.Errorf("DecodePKCS12(EncodePKCS12(%+v)) = %q, want %q", p, got, want)
		}
		if !bytes.Equal(back.Entries[1].LocalKeyID, []byte{1, 2, 3}) || back.Entries[0].LocalKeyID == nil {
			t.Errorf("localKeyID = %x and %x, want one made for the first key and 010203", back.Entries[0].LocalKeyID, back.Entries[1].LocalKeyID)
		}
		if _, err := pki.DecodePKCS12(data, "Пароль"); !errors.Is(err, pki.ErrIncorrectPassword) {
			t.Errorf("DecodePKCS12(wrong password) error = %v, want ErrIncorrectPassword", err)
		}
	}
	s.Destroy()
	if len(bytes.Trim(s.Entries[0].PKCS8, "\x00")) != 0 {
		t.Error("Destroy left the private key")
	}
}

// The projection DecodePFX reads the DSTU 4145 keys of the new files.
func TestPKCS12ReadByDecodePFX(t *testing.T) {
	s, _ := newTestStore(t)
	s.Entries = s.Entries[:1]
	data, err := pki.EncodePKCS12(rand.Reader, s, containerPassword, pki.PKCS12Protection{Hash: crypto.SHA256, MACHash: crypto.SHA256, Iterations: 2})
	if err != nil {
		t.Fatal(err)
	}
	pfx, err := pki.DecodePFX(data, containerPassword)
	if err != nil || len(pfx.Keys) != 1 || len(pfx.Certificates) != 2 {
		t.Fatalf("DecodePFX = %+v, %v, want a key and two certificates", pfx, err)
	}
	if _, err := pfx.KeyFor(s.Entries[0].Chain[0].Certificate); err != nil {
		t.Error(err)
	}
}

// The file of IIT opens with its entries and moves to another password. The
// localKeyIDs, which IIT makes of the public keys, stand in the file in the
// clear. It is opened once: IIT derives its keys in 10000
// rounds, which -race makes slow.
func TestDecodePKCS12IIT(t *testing.T) {
	changed, err := pki.ChangePKCS12Password(rand.Reader, readTestdata(t, "iit-123456.pfx"), "123456", "новий", pki.PKCS12Protection{Iterations: 2})
	if err != nil {
		t.Fatalf("ChangePKCS12Password(iit-123456.pfx) error = %v", err)
	}
	s, err := pki.DecodePKCS12(changed, "новий")
	if err != nil {
		t.Fatalf("DecodePKCS12 error = %v", err)
	}
	want := []struct {
		id    string
		order int
	}{
		{"4b269ac55f477b40d8c8b7282b72a48e7aea4c609396532d24f7e89a127f357c", 256},
		{"46129181c259c5abe7efd2612cfe4e02508ccdde13f3d0c327ced8b8824380ed", 430},
	}
	if len(s.Entries) != len(want) {
		t.Fatalf("%d entries, want %d", len(s.Entries), len(want))
	}
	for i, w := range want {
		e := s.Entries[i]
		key, err := pki.ParsePKCS8PrivateKey(e.PKCS8)
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(e.LocalKeyID) != w.id || key.Public().Curve().Order().BitLen() != w.order || e.Alias != "" || len(e.Chain) != 0 {
			t.Errorf("entry %d = localKeyID %x, order of %d bits, alias %q, %d certificates, want %s and %d bits alone", i, e.LocalKeyID, key.Public().Curve().Order().BitLen(), e.Alias, len(e.Chain), w.id, w.order)
		}
	}
}

// handPFX is a PKCS#12 file with a SHA-256 MAC over bags in the clear.
func handPFX(t *testing.T, bags ...[]byte) []byte {
	t.Helper()
	safe := mustMarshal(t, asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: slices.Concat(bags...)})
	authSafe := mustMarshal(t, []testContentInfo{dataContent(t, safe)})
	type mac struct {
		Algorithm pkix.AlgorithmIdentifier
		Digest    []byte
	}
	type macData struct {
		Mac  mac
		Salt []byte
	}
	salt := []byte("12345678")
	return mustMarshal(t, struct {
		Version  int
		AuthSafe testContentInfo
		MacData  macData
	}{3, testContentInfo{oidTestData, contextTag(0, mustMarshal(t, authSafe))}, macData{
		mac{pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}, Parameters: asn1.NullRawValue},
			pki.PFXMAC(crypto.SHA256, containerPassword, salt, 1, authSafe)}, salt}})
}

func handBag(t *testing.T, id asn1.ObjectIdentifier, value []byte, attrs ...testAttribute) []byte {
	t.Helper()
	return mustMarshal(t, struct {
		ID    asn1.ObjectIdentifier
		Value asn1.RawValue
		Attrs []testAttribute `asn1:"optional,set"`
	}{id, contextTag(0, value), attrs})
}

func TestPKCS12BagOrder(t *testing.T) {
	ca := newParty(t, nil, "ca", pki.ECDSASHA256, nil)
	a, b := newParty(t, &ca, "a", pki.ECDSASHA256, nil), newParty(t, &ca, "b", pki.ECDSASHA384, nil)
	lone := newParty(t, nil, "lone", pki.ECDSASHA256, nil)
	name := func(s string) testAttribute {
		var units []byte
		for _, r := range s {
			units = append(units, byte(r>>8), byte(r)) //nolint:gosec // G115: the names of the test are in the BMP
		}
		return testAttribute{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 20}, []asn1.RawValue{{Tag: asn1.TagBMPString, Bytes: units}}}
	}
	keyBag := func(p party, alias string) []byte {
		pkcs8, err := x509.MarshalPKCS8PrivateKey(p.key)
		if err != nil {
			t.Fatal(err)
		}
		return handBag(t, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 1}, pkcs8, name(alias))
	}
	certBag := func(p party, attrs ...testAttribute) []byte {
		return handBag(t, oidTestCertBag, mustMarshal(t, struct {
			ID    asn1.ObjectIdentifier
			Value asn1.RawValue
		}{oidTestX509Cert, contextTag(0, mustMarshal(t, p.cert.Raw))}), attrs...)
	}
	bags := [][]byte{keyBag(a, "перший"), keyBag(b, "другий"), certBag(a), certBag(b), certBag(ca), certBag(lone, name("окремий"))}
	want := map[string][]string{"перший": {"a", "ca"}, "другий": {"b", "ca"}, "окремий": {"lone"}}
	for range 12 {
		s, err := pki.DecodePKCS12(handPFX(t, bags...), containerPassword)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string][]string{}
		for _, e := range s.Entries {
			got[e.Alias] = chainNames(e)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("DecodePKCS12 = %v, want %v whatever the order", got, want)
		}
		bags = append(bags[1:], bags[0])
		bags[0], bags[2] = bags[2], bags[0]
	}

	for name, bag := range map[string][]byte{
		"CRL bag":              handBag(t, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 4}, mustMarshal(t, 1)),
		"friendlyName UTF-8":   handBag(t, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 1}, readTestdata(t, "openssl-ec-key.der"), testAttribute{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 20}, []asn1.RawValue{{Tag: asn1.TagUTF8String, Bytes: []byte("x")}}}),
		"localKeyID INTEGER":   handBag(t, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 1}, readTestdata(t, "openssl-ec-key.der"), testAttribute{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 21}, []asn1.RawValue{{FullBytes: mustMarshal(t, 1)}}}),
		"two friendlyNames":    handBag(t, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 1}, readTestdata(t, "openssl-ec-key.der"), name("a"), name("b")),
		"key that is no key":   handBag(t, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 1}, mustMarshal(t, struct{ A int }{1})),
		"attribute, no values": handBag(t, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 1}, readTestdata(t, "openssl-ec-key.der"), testAttribute{Type: asn1.ObjectIdentifier{1, 2, 3}}),
	} {
		if s, err := pki.DecodePKCS12(handPFX(t, bag), containerPassword); err == nil {
			t.Errorf("DecodePKCS12(%s) = %+v, want an error", name, s)
		}
	}
	if _, err := pki.DecodePKCS12(pfxWithoutMAC(t, dataContent(t, safeBags(t))), containerPassword); err == nil {
		t.Error("DecodePKCS12 took a file without a MAC")
	}
}

func TestEncodePKCS12Rejects(t *testing.T) {
	good, ca := newTestStore(t)
	dstu, ec := good.Entries[0], good.Entries[1]
	other := newParty(t, nil, "інший", pki.ECDSASHA256, nil)
	with := func(e pki.KeyStoreEntry, edit func(*pki.KeyStoreEntry)) []pki.KeyStoreEntry {
		e.Chain = slices.Clone(e.Chain)
		edit(&e)
		return []pki.KeyStoreEntry{e}
	}
	fast := pki.PKCS12Protection{Iterations: 1}
	for name, tt := range map[string]struct {
		entries []pki.KeyStoreEntry
		p       pki.PKCS12Protection
	}{
		"0 iterations":               {[]pki.KeyStoreEntry{dstu}, pki.PKCS12Protection{}},
		"SHA-1":                      {[]pki.KeyStoreEntry{dstu}, pki.PKCS12Protection{Hash: crypto.SHA1, Iterations: 1}},
		"MAC on SHA-1":               {[]pki.KeyStoreEntry{dstu}, pki.PKCS12Protection{MACHash: crypto.SHA1, Iterations: 1}},
		"certificate of another key": {with(dstu, func(e *pki.KeyStoreEntry) { e.Chain[0].Certificate = other.cert }), fast},
		"chain out of order":         {with(ec, func(e *pki.KeyStoreEntry) { e.Chain[1].Certificate = other.cert }), fast},
		"nil certificate":            {with(ec, func(e *pki.KeyStoreEntry) { e.Chain[1].Certificate = nil }), fast},
		"trusted key":                {with(dstu, func(e *pki.KeyStoreEntry) { e.Trusted = true }), fast},
		"empty entry":                {[]pki.KeyStoreEntry{{Alias: "x"}}, fast},
		"localKeyID of another key":  {append(with(dstu, func(e *pki.KeyStoreEntry) { e.LocalKeyID = []byte{1, 2, 3} }), ec), fast},
		"friendlyName attribute": {with(ec, func(e *pki.KeyStoreEntry) {
			e.Attributes = []pki.CMSAttribute{{Type: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 20}}}
		}), fast},
		"not a key": {with(ec, func(e *pki.KeyStoreEntry) { e.PKCS8 = []byte{0x30, 0} }), fast},
		// the CA would join the chain that lacks it
		"chain that would grow": {append(with(ec, func(e *pki.KeyStoreEntry) { e.Chain = e.Chain[:1] }),
			pki.KeyStoreEntry{Alias: "", Chain: []pki.KeyStoreCertificate{{Certificate: ca.cert}}}), fast},
	} {
		if data, err := pki.EncodePKCS12(rand.Reader, &pki.KeyStore{Entries: tt.entries}, containerPassword, tt.p); err == nil || data != nil {
			t.Errorf("EncodePKCS12(%s) = %d bytes, %v, want an error", name, len(data), err)
		}
	}
	if _, err := pki.NewKeyEntry("x", []byte("key")); !errors.Is(err, x509.ErrUnsupportedAlgorithm) {
		t.Errorf("NewKeyEntry(bytes) error = %v, want ErrUnsupportedAlgorithm", err)
	}
	if _, err := good.Entries[4].Signer(); err == nil {
		t.Error("Signer of a certificate entry succeeded")
	}
}

func TestChangePKCS12Password(t *testing.T) {
	s, _ := newTestStore(t)
	p := pki.PKCS12Protection{Hash: crypto.SHA256, MACHash: crypto.SHA256, Iterations: 2, EncryptCertificates: true}
	data, err := pki.EncodePKCS12(rand.Reader, s, "старий", p)
	if err != nil {
		t.Fatal(err)
	}
	source := bytes.Clone(data)
	first, err := pki.ChangePKCS12Password(rand.Reader, data, "старий", "новий", p)
	if err != nil {
		t.Fatalf("ChangePKCS12Password error = %v", err)
	}
	second, err := pki.ChangePKCS12Password(rand.Reader, data, "старий", "новий", p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, source) {
		t.Error("ChangePKCS12Password changed its input")
	}
	back, err := pki.DecodePKCS12(first, "новий")
	if err != nil || !slices.Equal(describe(back), describe(s)) {
		t.Errorf("the entries under the new password differ: %v", err)
	}
	if _, err := pki.DecodePKCS12(first, "старий"); !errors.Is(err, pki.ErrIncorrectPassword) {
		t.Errorf("DecodePKCS12(old password) error = %v, want ErrIncorrectPassword", err)
	}
	// 16-byte values of the files: salts and IVs, all of them new each time
	values := func(der []byte) map[string]bool {
		out := map[string]bool{}
		for i := 0; i+18 <= len(der); i++ {
			if der[i] == 0x04 && (der[i+1] == 16 || der[i+1] == 32) && i+2+int(der[i+1]) <= len(der) {
				out[string(der[i+2:i+2+int(der[i+1])])] = true
			}
		}
		return out
	}
	old, one, two := values(data), values(first), values(second)
	for _, e := range back.Entries {
		delete(one, string(e.LocalKeyID)) // in the clear with the bag of the key, and kept
	}
	if len(one) < 5 {
		t.Fatalf("found %d salts and IVs, want the ones of 3 keys, the certificates and the MAC", len(one))
	}
	for v := range one {
		if old[v] || two[v] {
			t.Errorf("the value %x is in two files", v)
		}
	}

	if _, err := pki.ChangePKCS12Password(rand.Reader, data, "інший", "новий", p); !errors.Is(err, pki.ErrIncorrectPassword) {
		t.Errorf("ChangePKCS12Password(wrong password) error = %v, want ErrIncorrectPassword", err)
	}
	if _, err := pki.ChangePKCS12Password(rand.Reader, data, "старий", "старий", p); err == nil {
		t.Error("ChangePKCS12Password to the same password succeeded")
	}
}

func jksStore(t *testing.T) *pki.KeyStore {
	t.Helper()
	s, _ := newTestStore(t)
	s.Entries = []pki.KeyStoreEntry{s.Entries[0], s.Entries[1], s.Entries[4]}
	s.Entries[0].Alias = "мій ключ"
	s.Entries[1].LocalKeyID, s.Entries[1].Attributes, s.Entries[1].Chain[0].FriendlyName = nil, nil, ""
	at := time.UnixMilli(1700000000123)
	for i := range s.Entries { // two entries of one millisecond
		s.Entries[i].Created = at.Add(time.Duration(i/2) * time.Second)
	}
	return s
}

func sameTimes(a, b *pki.KeyStore) bool {
	return slices.EqualFunc(a.Entries, b.Entries, func(x, y pki.KeyStoreEntry) bool { return x.Created.Equal(y.Created) })
}

func TestJKSRoundTrip(t *testing.T) {
	s := jksStore(t)
	passwords := pki.JKSPasswords{Store: "сховище", Key: func(alias string) string { return "ключ " + alias }}
	data, err := pki.EncodeJKS(rand.Reader, s, passwords)
	if err != nil {
		t.Fatalf("EncodeJKS error = %v", err)
	}
	back, err := pki.DecodeJKSKeyStore(data, passwords)
	if err != nil {
		t.Fatalf("DecodeJKSKeyStore error = %v", err)
	}
	if !slices.Equal(describe(back), describe(s)) || !sameTimes(back, s) {
		t.Errorf("DecodeJKSKeyStore(EncodeJKS) = %q, want %q", describe(back), describe(s))
	}
	if _, err := pki.DecodeJKSKeyStore(data, pki.JKSPasswords{Store: "сховище"}); !errors.Is(err, pki.ErrIncorrectPassword) {
		t.Errorf("DecodeJKSKeyStore(without key passwords) error = %v, want ErrIncorrectPassword", err)
	}
	if _, err := pki.DecodeJKSKeyStore(data, pki.JKSPasswords{Store: "інше", Key: passwords.Key}); !errors.Is(err, pki.ErrIncorrectPassword) {
		t.Errorf("DecodeJKSKeyStore(wrong store password) error = %v, want ErrIncorrectPassword", err)
	}

	edit := func(f func(*pki.KeyStore)) *pki.KeyStore {
		c := &pki.KeyStore{Entries: slices.Clone(s.Entries)}
		for i := range c.Entries {
			c.Entries[i].Chain = slices.Clone(c.Entries[i].Chain)
		}
		f(c)
		return c
	}
	for name, bad := range map[string]*pki.KeyStore{
		"same alias":              edit(func(s *pki.KeyStore) { s.Entries[1].Alias = s.Entries[0].Alias }),
		"alias in upper case":     edit(func(s *pki.KeyStore) { s.Entries[0].Alias = "Ключ" }),
		"alias of 64 KiB":         edit(func(s *pki.KeyStore) { s.Entries[0].Alias = strings.Repeat("a", 1<<16) }),
		"alias not UTF-8":         edit(func(s *pki.KeyStore) { s.Entries[0].Alias = "\xff" }),
		"key without certificate": edit(func(s *pki.KeyStore) { s.Entries[0].Chain = nil }),
		"certificate not trusted": edit(func(s *pki.KeyStore) { s.Entries[2].Trusted = false }),
		"localKeyID":              edit(func(s *pki.KeyStore) { s.Entries[0].LocalKeyID = []byte{1} }),
		"certificate name":        edit(func(s *pki.KeyStore) { s.Entries[0].Chain[1].FriendlyName = "x" }),
	} {
		if data, err := pki.EncodeJKS(rand.Reader, bad, passwords); err == nil || data != nil {
			t.Errorf("EncodeJKS(%s) = %d bytes, %v, want an error", name, len(data), err)
		}
	}
}

// The expected bytes are by the description of DataOutput.writeUTF: U+0000 in
// two bytes and a character outside the BMP as two surrogates of three.
func TestJKSAliasEncoding(t *testing.T) {
	s := jksStore(t)
	s.Entries = s.Entries[2:]
	s.Entries[0].Alias = "a\x00ї😀"
	data, err := pki.EncodeJKS(rand.Reader, s, pki.JKSPasswords{Store: "x"})
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{0, 11, 'a', 0xC0, 0x80, 0xD1, 0x97, 0xED, 0xA0, 0xBD, 0xED, 0xB8, 0x80}
	if !bytes.Equal(data[16:16+len(want)], want) {
		t.Errorf("alias bytes = % x, want % x", data[16:16+len(want)], want)
	}
	back, err := pki.DecodeJKSKeyStore(data, pki.JKSPasswords{Store: "x"})
	if err != nil || back.Entries[0].Alias != s.Entries[0].Alias {
		t.Errorf("DecodeJKSKeyStore = %v, %v, want the alias back", back, err)
	}
	// a plain zero byte is not what Java writes
	body := bytes.Replace(data[:len(data)-sha1.Size], []byte{0, 11, 'a', 0xC0, 0x80}, []byte{0, 10, 'a', 0}, 1)
	if _, err := pki.DecodeJKSKeyStore(withJKSDigest(body, "x"), pki.JKSPasswords{Store: "x"}); err == nil {
		t.Error("DecodeJKSKeyStore took an alias that Java does not write")
	}
}

func TestConvertStores(t *testing.T) {
	s := jksStore(t)
	passwords := pki.JKSPasswords{Store: "сховище", Key: func(alias string) string { return "ключ " + alias }}
	p := pki.PKCS12Protection{Hash: crypto.SHA256, MACHash: crypto.SHA256, Iterations: 2, EncryptCertificates: true}
	jks, err := pki.EncodeJKS(rand.Reader, s, passwords)
	if err != nil {
		t.Fatal(err)
	}
	p12, err := pki.ConvertJKSToPKCS12(rand.Reader, jks, passwords, "pfx", p)
	if err != nil {
		t.Fatalf("ConvertJKSToPKCS12 error = %v", err)
	}
	again, losses, err := pki.ConvertPKCS12ToJKS(rand.Reader, p12, "pfx", passwords, false)
	if err != nil || len(losses) != 0 {
		t.Fatalf("ConvertPKCS12ToJKS = losses %v, %v, want none", losses, err)
	}
	back, err := pki.DecodeJKSKeyStore(again, passwords)
	if err != nil || !slices.Equal(describe(back), describe(s)) || !sameTimes(back, s) {
		t.Errorf("JKS to PKCS#12 and back = %v, %v, want the same entries and times", back, err)
	}
	if _, err := pki.ConvertJKSToPKCS12(rand.Reader, jks, pki.JKSPasswords{Store: "сховище"}, "pfx", p); !errors.Is(err, pki.ErrIncorrectPassword) {
		t.Errorf("ConvertJKSToPKCS12(without key passwords) error = %v, want ErrIncorrectPassword", err)
	}

	full, _ := newTestStore(t)
	rich, err := pki.EncodePKCS12(rand.Reader, full, "pfx", p)
	if err != nil {
		t.Fatal(err)
	}
	want := []pki.ConversionLoss{
		{Alias: "Мій ключ", Field: "case of the alias"},
		{Alias: "Мій ключ", Field: "localKeyID"},
		{Alias: "ec 😀", Field: "localKeyID"},
		{Alias: "ec 😀", Field: "attribute 1.3.6.1.4.1.311.17.1"},
		{Alias: "ec 😀", Field: "certificate 0: friendlyName"},
		{Alias: "", Field: "missing friendlyName"},
		{Alias: "", Field: "localKeyID"},
		{Alias: "окремий", Field: "certificate not marked as trusted"},
	}
	out, losses, err := pki.ConvertPKCS12ToJKS(rand.Reader, rich, "pfx", passwords, false)
	if !errors.Is(err, pki.ErrConversionLoss) || out != nil || !slices.Equal(losses, want) {
		t.Errorf("ConvertPKCS12ToJKS(strict) = %d bytes, %v, %v, want ErrConversionLoss and %v", len(out), losses, err, want)
	}
	out, losses, err = pki.ConvertPKCS12ToJKS(rand.Reader, rich, "pfx", passwords, true)
	if err != nil || !slices.Equal(losses, want) {
		t.Fatalf("ConvertPKCS12ToJKS(lossy) = %v, %v, want %v", losses, err, want)
	}
	lossy, err := pki.DecodeJKSKeyStore(out, passwords)
	if err != nil {
		t.Fatal(err)
	}
	var aliases []string
	for _, e := range lossy.Entries {
		aliases = append(aliases, e.Alias)
	}
	if !slices.Equal(aliases, []string{"мій ключ", "ec 😀", "1", "довірений"}) {
		t.Errorf("aliases after a lossy conversion = %q", aliases)
	}

	// names that differ in case alone, and a key JKS cannot hold: no way to allow them
	collide := &pki.KeyStore{Entries: []pki.KeyStoreEntry{full.Entries[0], full.Entries[1]}}
	collide.Entries[1].Alias = "МІЙ КЛЮЧ"
	bare := &pki.KeyStore{Entries: []pki.KeyStoreEntry{full.Entries[0]}}
	bare.Entries[0].Chain = nil
	for name, s := range map[string]*pki.KeyStore{"aliases collide": collide, "key without a certificate": bare} {
		data, err := pki.EncodePKCS12(rand.Reader, s, "pfx", p)
		if err != nil {
			t.Fatal(err)
		}
		if out, _, err := pki.ConvertPKCS12ToJKS(rand.Reader, data, "pfx", passwords, true); err == nil || errors.Is(err, pki.ErrConversionLoss) || out != nil {
			t.Errorf("ConvertPKCS12ToJKS(%s, allowed) = %d bytes, %v, want an error", name, len(out), err)
		}
	}
}

func FuzzDecodePKCS12(f *testing.F) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	e, err := pki.NewKeyEntry("x", key)
	if err != nil {
		f.Fatal(err)
	}
	data, err := pki.EncodePKCS12(rand.Reader, &pki.KeyStore{Entries: []pki.KeyStoreEntry{e}}, "x", pki.PKCS12Protection{Iterations: 1})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(data)
	f.Fuzz(func(t *testing.T, data []byte) {
		if s, err := pki.DecodePKCS12(data, "x"); err == nil && s == nil {
			t.Error("DecodePKCS12 = nil, nil")
		}
	})
}

// The reader bounds the iterations of the whole file, so the writer must not
// make a file over that bound: ChangePKCS12Password would lose the keys.
func TestEncodePKCS12IterationsOfAllKeys(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := pki.NewKeyEntry("key", key)
	if err != nil {
		t.Fatal(err)
	}
	// the MAC and one key take 2^24+2 rounds together
	p := pki.PKCS12Protection{Hash: crypto.SHA256, MACHash: crypto.SHA256, Iterations: 1<<23 + 1}
	if _, err := pki.EncodePKCS12(rand.Reader, &pki.KeyStore{Entries: []pki.KeyStoreEntry{entry}}, "x", p); err == nil {
		t.Errorf("EncodePKCS12(%d iterations) error = nil, want one, as DecodePKCS12 refuses the file", p.Iterations)
	}
}
