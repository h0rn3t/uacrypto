package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // G505: key identifiers
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/h0rn3t/uacrypto/dstu4145"
	"github.com/h0rn3t/uacrypto/gost34311"
	"github.com/h0rn3t/uacrypto/pki"
)

// The CMS signatures and key containers of uacrypto against UAPKI (uapkiSign),
// OpenSSL (openssl) and Java keytool (java), each in both directions. Every
// check prints one line: the tool, the format, the case and ok or the error.

// identity is a key with a certificate for signing.
type identity struct {
	name    string
	key     crypto.PrivateKey
	cert    *x509.Certificate
	profile pki.SignatureProfile
}

func (id identity) signer() pki.CMSSigner {
	return pki.CMSSigner{Certificate: id.cert, Key: id.cryptoSigner(), Profile: id.profile}
}

func (id identity) cryptoSigner() crypto.Signer {
	if k, ok := id.key.(*dstu4145.PrivateKey); ok {
		return pki.NewDSTUSigner(k)
	}
	return id.key.(crypto.Signer) // the other keys of newIdentity are signers
}

// newIdentity issues a certificate for key; a nil issuer makes it a
// self-signed CA.
func newIdentity(name string, key crypto.PrivateKey, profile pki.SignatureProfile, issuer *identity) (identity, error) {
	id := identity{name: name, key: key, profile: profile}
	var spki []byte
	var err error
	if k, ok := key.(*dstu4145.PrivateKey); ok {
		spki, err = pki.MarshalPublicKey(&pki.PublicKey{Key: k.Public(), DKE: dke1})
	} else {
		spki, err = x509.MarshalPKIXPublicKey(id.cryptoSigner().Public())
	}
	if err != nil {
		return id, err
	}
	serial, err := crand.Int(crand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return id, err
	}
	now := time.Now().Add(-time.Hour)
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: name}, NotBefore: now, NotAfter: now.AddDate(10, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment, BasicConstraintsValid: true,
	}
	// UAPKI looks for the certificate of a key by the GOST 34.311 hash of a
	// DSTU 4145 key, even under Kupyna for a normal basis, and by SHA-1 of others
	var info struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	if _, err := asn1.Unmarshal(spki, &info); err != nil {
		return id, err
	}
	if _, ok := key.(*dstu4145.PrivateKey); ok {
		sum := gost34311.Sum(info.Key.Bytes)
		tmpl.SubjectKeyId = sum[:]
	} else {
		sum := sha1.Sum(info.Key.Bytes) //nolint:gosec // G401: an identifier, not a signature
		tmpl.SubjectKeyId = sum[:]
	}
	parent, signer, signProfile := tmpl, id.cryptoSigner(), profile
	if issuer == nil {
		tmpl.IsCA, tmpl.KeyUsage = true, tmpl.KeyUsage|x509.KeyUsageCertSign|x509.KeyUsageCRLSign
	} else {
		parent, signer, signProfile = issuer.cert, issuer.cryptoSigner(), issuer.profile
	}
	der, err := pki.IssueCertificate(context.Background(), crand.Reader, tmpl, parent, spki, signer, signProfile)
	if err != nil {
		return id, fmt.Errorf("certificate of %s: %w", name, err)
	}
	id.cert, err = x509.ParseCertificate(der)
	return id, err
}

func newDSTUKey(curve *dstu4145.Curve, err error) (*dstu4145.PrivateKey, error) {
	if err != nil {
		return nil, err
	}
	return dstu4145.GenerateKey(curve, crand.Reader)
}

// report prints the results and counts the failures.
type report struct {
	out      io.Writer
	failed   int
	writeErr error
}

func (r *report) check(tool, format, name string, err error) {
	verdict := "ok"
	if err != nil {
		r.failed++
		verdict = "MISMATCH " + err.Error()
	}
	_, err = fmt.Fprintf(r.out, "%-8s %-28s %-40s %s\n", tool, format, name, verdict)
	r.writeErr = errors.Join(r.writeErr, err)
}

func (r *report) result() error {
	if r.failed != 0 {
		return fmt.Errorf("%d mismatches", r.failed)
	}
	return r.writeErr
}

// uapki is a running parity/uapki/json.c.
type uapki struct {
	in  io.Writer
	out *bufio.Reader
}

func (u *uapki) call(method string, params, result any) error {
	req, err := json.Marshal(map[string]any{"method": method, "parameters": params})
	if err != nil {
		return err
	}
	if _, err := u.in.Write(append(req, '\n')); err != nil {
		return err
	}
	line, err := u.out.ReadBytes('\n')
	if err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}
	var resp struct {
		ErrorCode int             `json:"errorCode"`
		Error     string          `json:"error"`
		Result    json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(line, &resp); err != nil {
		return fmt.Errorf("%s: %w: %.200s", method, err, line)
	}
	if resp.ErrorCode != 0 {
		return fmt.Errorf("%s: error 0x%x %s", method, resp.ErrorCode, resp.Error)
	}
	if result == nil {
		return nil
	}
	return json.Unmarshal(resp.Result, result)
}

// verify checks that UAPKI finds want valid signatures in der.
func (u *uapki) verify(der, detached []byte, want int) error {
	signature := map[string]any{"bytes": base64.StdEncoding.EncodeToString(der)}
	if detached != nil {
		signature["content"] = base64.StdEncoding.EncodeToString(detached)
	}
	var result struct {
		Infos []struct {
			Signature string `json:"statusSignature"`
			Digest    string `json:"statusMessageDigest"`
			ESS       string `json:"statusEssCert"`
		} `json:"signatureInfos"`
	}
	if err := u.call("VERIFY", map[string]any{"signature": signature, "options": map[string]any{"validationType": "STRUCT"}}, &result); err != nil {
		return err
	}
	if len(result.Infos) != want {
		return fmt.Errorf("%d signatures, want %d", len(result.Infos), want)
	}
	for i, s := range result.Infos {
		if s.Signature != "VALID" || s.Digest != "VALID" || s.ESS != "" && s.ESS != "VALID" {
			return fmt.Errorf("signature %d: %+v", i, s)
		}
	}
	return nil
}

const interopPassword = "Пароль-123" //nolint:gosec // G101: the password of files the check makes

// uapkiSign signs CMS on both sides and opens the PKCS#12 files of each other.
func uapkiSign(driver, cmDir string, out io.Writer) error {
	dir, err := os.MkdirTemp("", "uapki")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }() // a temporary directory of the check
	cmd := exec.Command(driver)              //nolint:gosec,noctx // G204: the operator names the driver on the command line and stops the check
	cmd.Stderr = os.Stderr
	cmd.Dir = dir
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	u := &uapki{in, bufio.NewReader(stdout)}

	ids, err := uapkiIdentities()
	if err != nil {
		return err
	}
	var certs []string
	for _, id := range ids {
		certs = append(certs, base64.StdEncoding.EncodeToString(id.cert.Raw))
	}
	if err := u.call("INIT", map[string]any{
		"offline": true, "certCache": map[string]any{"trustedCerts": certs},
		"cmProviders": map[string]any{"dir": cmDir, "allowedProviders": []any{map[string]any{"lib": "cm-pkcs12"}}},
	}, nil); err != nil {
		return err
	}
	r := &report{out: out}
	for i, id := range ids {
		u.checkIdentity(r, id, ids[(i+1)%len(ids)])
	}
	content := []byte("усі разом")
	var signers []pki.CMSSigner
	for _, id := range ids {
		signers = append(signers, id.signer())
	}
	der, err := pki.CreateSignedData(context.Background(), crand.Reader, bytes.NewReader(content), signers, pki.SignedDataOptions{Detached: true})
	if err == nil {
		err = u.verify(der, content, len(ids))
	}
	r.check("uapki", "CMS, uacrypto -> UAPKI", fmt.Sprintf("%d signers, detached", len(ids)), err)
	u.checkContainers(r, dir)
	if err := u.call("DEINIT", nil, nil); err != nil {
		return err
	}
	if err := errors.Join(in.Close(), cmd.Wait()); err != nil {
		return err
	}
	return r.result()
}

// uapkiIdentities have a key each: UAPKI finds the certificate by its key.
func uapkiIdentities() ([]identity, error) {
	type spec struct {
		name    string
		key     func() (crypto.PrivateKey, error)
		profile pki.SignatureProfile
	}
	dstu := func(curve *dstu4145.Curve, err error) func() (crypto.PrivateKey, error) {
		return func() (crypto.PrivateKey, error) { return newDSTUKey(curve, err) }
	}
	ec := func(c elliptic.Curve) func() (crypto.PrivateKey, error) {
		return func() (crypto.PrivateKey, error) { return ecdsa.GenerateKey(c, crand.Reader) }
	}
	rsaKey := func() (crypto.PrivateKey, error) { return rsa.GenerateKey(crand.Reader, 2048) }
	var specs []spec
	for i, m := range []string{"M173", "M179", "M191", "M233", "M431"} {
		// UAPKI does not know the OID of GOST 34.311 over a normal basis: see cryptoniteGen
		specs = append(specs, spec{m + " ONB", dstu(dstu4145.NamedCurveONB(i)), pki.DSTU4145Kupyna256})
	}
	m257 := dstu(dstu4145.NamedCurve(dstu4145.M257))
	specs = append(specs, spec{"M257", m257, pki.DSTU4145GOST34311}, spec{"M257", m257, pki.DSTU4145Kupyna256}, spec{"M257", m257, pki.DSTU4145Kupyna512},
		spec{"P-256", ec(elliptic.P256()), pki.ECDSASHA256}, spec{"P-384", ec(elliptic.P384()), pki.ECDSASHA384},
		spec{"RSA-2048", rsaKey, pki.RSASHA256}, spec{"RSA-2048", rsaKey, pki.RSASHA512})
	ids := make([]identity, 0, len(specs))
	for _, s := range specs {
		key, err := s.key()
		if err != nil {
			return nil, err
		}
		id, err := newIdentity(s.name+", "+s.profile.String(), key, s.profile, nil)
		if err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// uapkiSignAlgos are the signature algorithms UAPKI is asked for.
var uapkiSignAlgos = map[pki.SignatureProfile]string{
	pki.DSTU4145GOST34311: "1.2.804.2.1.1.1.1.3.1.1",
	pki.DSTU4145Kupyna256: "1.2.804.2.1.1.1.1.3.6.1.1",
	pki.DSTU4145Kupyna512: "1.2.804.2.1.1.1.1.3.6.3.1",
	pki.ECDSASHA256:       "1.2.840.10045.4.3.2",
	pki.ECDSASHA384:       "1.2.840.10045.4.3.3",
	pki.RSASHA256:         "1.2.840.113549.1.1.11",
	pki.RSASHA512:         "1.2.840.113549.1.1.13",
}

func (u *uapki) checkIdentity(r *report, id, other identity) {
	ctx, content := context.Background(), []byte("договір "+id.name)
	for _, detached := range []bool{false, true} {
		var outside []byte
		if detached {
			outside = content
		}
		der, err := pki.CreateSignedData(ctx, crand.Reader, bytes.NewReader(content), []pki.CMSSigner{id.signer()}, pki.SignedDataOptions{Detached: detached})
		if err == nil {
			err = u.verify(der, outside, 1)
		}
		r.check("uapki", "CMS, uacrypto -> UAPKI", fmt.Sprintf("%s, detached %v", id.name, detached), err)
	}
	protections := []pki.PKCS12Protection{{Iterations: 10000}, {Hash: crypto.SHA256, MACHash: crypto.SHA256, Iterations: 10000, EncryptCertificates: true}}
	for i, p := range protections {
		profile := id.profile
		if i == 1 && profile == pki.DSTU4145Kupyna256 {
			profile = pki.DSTU4145GOST34311 // the other algorithm of the key
		}
		signed, err := u.signWith(id, profile, p, content)
		r.check("uapki", "PKCS#12, uacrypto -> UAPKI", id.name+[]string{", GOST", ", AES SHA-256"}[i], err)
		if err != nil {
			continue
		}
		_, signers, err := pki.VerifySignedData(signed, nil, []*x509.Certificate{id.cert})
		if err == nil && !signers[0].Certificate.Equal(id.cert) {
			err = errors.New("another signer")
		}
		r.check("uapki", "CMS, UAPKI -> uacrypto", id.name+" key, "+profile.String(), err)
		both, err := pki.AddSigners(ctx, crand.Reader, signed, nil, []*x509.Certificate{id.cert}, []pki.CMSSigner{other.signer()}, pki.SignedDataOptions{})
		if err == nil {
			err = u.verify(both, nil, 2)
		}
		r.check("uapki", "CMS, co-signed", id.name+" + "+other.name, err)
	}
}

// signWith opens a PKCS#12 file of uacrypto with UAPKI and signs content with
// its key.
func (u *uapki) signWith(id identity, profile pki.SignatureProfile, p pki.PKCS12Protection, content []byte) (signed []byte, err error) {
	entry, err := pki.NewKeyEntry("ключ", id.key, id.cert)
	if err != nil {
		return nil, err
	}
	p12, err := pki.EncodePKCS12(crand.Reader, &pki.KeyStore{Entries: []pki.KeyStoreEntry{entry}}, interopPassword, p)
	if err != nil {
		return nil, err
	}
	if err := u.call("OPEN", map[string]any{
		"provider": "PKCS12", "storage": "file://memory", "password": interopPassword, "mode": "RO",
		"openParams": map[string]any{"bytes": base64.StdEncoding.EncodeToString(p12)},
	}, nil); err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, u.call("CLOSE", nil, nil)) }()
	var keys struct {
		Keys []struct {
			ID    string `json:"id"`
			Label string `json:"label"`
		} `json:"keys"`
	}
	if err := u.call("KEYS", nil, &keys); err != nil {
		return nil, err
	}
	if len(keys.Keys) != 1 || keys.Keys[0].Label != "ключ" {
		return nil, fmt.Errorf("keys %+v, want one named ключ", keys.Keys)
	}
	if err := u.call("SELECT_KEY", map[string]any{"id": keys.Keys[0].ID}, nil); err != nil {
		return nil, err
	}
	var result struct {
		Signatures []struct {
			Bytes string `json:"bytes"`
		} `json:"signatures"`
	}
	if err := u.call("SIGN", map[string]any{
		"signParams": map[string]any{"signatureFormat": "CAdES-BES", "signAlgo": uapkiSignAlgos[profile], "detachedData": false, "includeCert": true, "includeTime": true},
		"dataTbs":    []any{map[string]any{"id": "doc", "bytes": base64.StdEncoding.EncodeToString(content)}},
	}, &result); err != nil {
		return nil, err
	}
	if len(result.Signatures) != 1 {
		return nil, fmt.Errorf("%d signatures", len(result.Signatures))
	}
	return base64.StdEncoding.DecodeString(result.Signatures[0].Bytes)
}

// checkContainers opens PKCS#12 files that UAPKI creates in dir.
func (u *uapki) checkContainers(r *report, dir string) {
	for _, tt := range []struct{ name, cipher, kdf, mac string }{
		{"GOST", "1.2.804.2.1.1.1.1.1.1.3", "1.2.804.2.1.1.1.1.1.2", "1.2.804.2.1.1.1.1.2.1"},
		{"AES, SHA-256", "2.16.840.1.101.3.4.1.42", "1.2.840.113549.2.9", "2.16.840.1.101.3.4.2.1"},
		{"AES, SHA-384", "2.16.840.1.101.3.4.1.42", "1.2.840.113549.2.10", "2.16.840.1.101.3.4.2.2"},
		{"AES, SHA-512", "2.16.840.1.101.3.4.1.42", "1.2.840.113549.2.11", "2.16.840.1.101.3.4.2.3"},
	} {
		path := filepath.Join(dir, strings.ReplaceAll(tt.name, ", ", "-")+".p12")
		err := u.create(path, tt.cipher, tt.kdf, tt.mac)
		if err == nil {
			err = checkStore(path, "ключ ДСТУ", "ключ ОНБ", "ключ ECDSA", "ключ RSA")
		}
		r.check("uapki", "PKCS#12, UAPKI -> uacrypto", tt.name, err)
	}
}

func checkStore(path string, aliases ...string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	s, err := pki.DecodePKCS12(data, interopPassword)
	if err != nil {
		return err
	}
	var got []string
	for i := range s.Entries {
		if _, err := s.Entries[i].Signer(); err != nil {
			return err
		}
		got = append(got, s.Entries[i].Alias)
	}
	if !slices.Equal(got, aliases) {
		return fmt.Errorf("entries %q, want %q", got, aliases)
	}
	return nil
}

func (u *uapki) create(path, cipher, kdf, mac string) (err error) {
	if err := u.call("OPEN", map[string]any{"provider": "PKCS12", "storage": path, "password": interopPassword, "mode": "CREATE",
		"openParams": map[string]any{"createPfx": map[string]any{"bagCipher": cipher, "bagKdf": kdf, "iterations": 1000, "macAlgo": mac}}}, nil); err != nil {
		return err
	}
	defer func() { err = errors.Join(err, u.call("CLOSE", nil, nil)) }()
	for _, k := range []struct{ mechanism, parameter, label string }{
		{"1.2.804.2.1.1.1.1.3.1.1", "1.2.804.2.1.1.1.1.3.1.1.2.6", "ключ ДСТУ"},
		{"1.2.804.2.1.1.1.1.3.1.2", "1.2.804.2.1.1.1.1.3.1.2.2.4", "ключ ОНБ"},
		{"1.2.840.10045.2.1", "1.2.840.10045.3.1.7", "ключ ECDSA"},
		{"1.2.840.113549.1.1.1", "2048", "ключ RSA"},
	} {
		if err := u.call("CREATE_KEY", map[string]any{"mechanismId": k.mechanism, "parameterId": k.parameter, "label": k.label}, nil); err != nil {
			return fmt.Errorf("%s: %w", k.label, err)
		}
	}
	return nil
}

// cryptoniteGen writes, for parity/cryptonite/cms.c, a certificate, its key and
// a CMS signature with GOST 34.311 for every curve over a normal basis and for
// M257; cryptoniteCheck verifies what cryptonite signed with the same keys.
func cryptoniteGen(path string) error {
	w := new(bytes.Buffer)
	for i, name := range []string{"M173-ONB", "M179-ONB", "M191-ONB", "M233-ONB", "M431-ONB", "M257"} {
		key, err := newDSTUKey(dstu4145.NamedCurveONB(i))
		if name == "M257" {
			key, err = newDSTUKey(dstu4145.NamedCurve(dstu4145.M257))
		}
		if err != nil {
			return err
		}
		id, err := newIdentity(name, key, pki.DSTU4145GOST34311, nil)
		if err != nil {
			return err
		}
		der, err := pki.CreateSignedData(context.Background(), crand.Reader, strings.NewReader("договір "+name), []pki.CMSSigner{id.signer()}, pki.SignedDataOptions{})
		if err != nil {
			return err
		}
		d := key.Bytes()
		slices.Reverse(d)
		fmt.Fprintln(w, name, encode(id.cert.Raw), encode(d), encode(der))
	}
	return os.WriteFile(path, w.Bytes(), 0o600) //nolint:gosec // G703: the operator names the file on the command line
}

func cryptoniteCheck(path string, out io.Writer) error {
	data, err := os.ReadFile(path) //nolint:gosec // G304: the operator names the file on the command line
	if err != nil {
		return err
	}
	r := &report{out: out}
	count := 0
	for line := range strings.Lines(string(data)) {
		f := strings.Fields(line)
		if len(f) != 3 {
			return errors.New("bad line")
		}
		der, err := hex.DecodeString(f[2])
		if err != nil {
			return err
		}
		content, _, err := pki.VerifySignedData(der, nil, nil)
		if err == nil && string(content) != "договір "+f[0] {
			err = errors.New("another content")
		}
		r.check("cryptonite", "CMS, cryptonite -> uacrypto", f[0], err)
		count++
	}
	if count != 6 {
		return fmt.Errorf("%d signatures of cryptonite, want 6", count)
	}
	return r.result()
}
