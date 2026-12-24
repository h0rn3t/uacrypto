package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/h0rn3t/uacrypto/dstu4145"
	"github.com/h0rn3t/uacrypto/pki"
)

// tool runs a command of another implementation in a directory of its own.
type tool struct {
	path, dir string
}

func newTool(path string) (tool, func(), error) {
	dir, err := os.MkdirTemp("", "interop")
	return tool{path, dir}, func() { _ = os.RemoveAll(dir) }, err // a temporary directory of the check
}

func (t tool) run(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, t.path, args...) //nolint:gosec // G204: the operator names the tool on the command line
	cmd.Dir = t.dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s: %w: %.300s%.300s", args[0], err, stdout.String(), stderr.String())
	}
	return append(stdout.Bytes(), stderr.Bytes()...), nil
}

func (t tool) write(name string, data []byte) error {
	return os.WriteFile(filepath.Join(t.dir, name), data, 0o600) //nolint:gosec // G703: a constant name in a temporary directory
}

func (t tool) read(name string) ([]byte, error) {
	return os.ReadFile(filepath.Join(t.dir, name))
}

func pemBlock(kind string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
}

// checkOpenSSL signs CMS with every ECDSA and RSA profile on both sides and
// opens the PKCS#8 and PKCS#12 files of each other.
func checkOpenSSL(path string, out io.Writer) error {
	t, cleanup, err := newTool(path)
	if err != nil {
		return err
	}
	defer cleanup()
	version, err := t.run("version")
	if err != nil {
		return err
	}
	if _, err := out.Write(version); err != nil {
		return err
	}
	ca, ids, err := classicIdentities()
	if err != nil {
		return err
	}
	r := &report{out: out}
	if err := t.write("ca.pem", pemBlock("CERTIFICATE", ca.cert.Raw)); err != nil {
		return err
	}
	for _, id := range ids {
		if err := t.opensslCMS(r, ca, id); err != nil {
			return err
		}
	}
	if err := t.opensslMixed(r, ca, ids); err != nil {
		return err
	}
	for _, h := range []crypto.Hash{crypto.SHA224, crypto.SHA256, crypto.SHA384, crypto.SHA512} {
		if err := t.opensslContainers(r, ca, ids[0], h); err != nil {
			return err
		}
	}
	return r.result()
}

// classicIdentities are an ECDSA CA and a certificate for every ECDSA and RSA
// profile under it.
func classicIdentities() (ca identity, ids []identity, err error) {
	var keys [4]crypto.PrivateKey
	for i, c := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		if keys[i], err = ecdsa.GenerateKey(c, crand.Reader); err != nil {
			return ca, nil, err
		}
	}
	if keys[3], err = rsa.GenerateKey(crand.Reader, 2048); err != nil {
		return ca, nil, err
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
	if err != nil {
		return ca, nil, err
	}
	if ca, err = newIdentity("CA", caKey, pki.ECDSASHA256, nil); err != nil {
		return ca, nil, err
	}
	for i, p := range []pki.SignatureProfile{pki.ECDSASHA256, pki.ECDSASHA384, pki.ECDSASHA512,
		pki.RSASHA256, pki.RSASHA384, pki.RSASHA512, pki.RSAPSSSHA256, pki.RSAPSSSHA384, pki.RSAPSSSHA512} {
		id, err := newIdentity(p.String(), keys[min(i, 3)], p, &ca)
		if err != nil {
			return ca, nil, err
		}
		ids = append(ids, id)
	}
	return ca, ids, nil
}

func (t tool) opensslVerify(der, content []byte, detached bool) error {
	if err := errors.Join(t.write("sig.der", der), t.write("content", content)); err != nil {
		return err
	}
	args := []string{"cms", "-verify", "-inform", "DER", "-in", "sig.der", "-CAfile", "ca.pem", "-binary", "-purpose", "any", "-out", "got", "-cades"}
	if detached {
		args = append(args, "-content", "content")
	}
	if _, err := t.run(args...); err != nil {
		return err
	}
	got, err := t.read("got")
	if err == nil && !bytes.Equal(got, content) {
		err = errors.New("another content")
	}
	return err
}

func (t tool) opensslCMS(r *report, ca, id identity) error {
	content := []byte("договір " + id.name)
	for _, detached := range []bool{false, true} {
		der, err := pki.CreateSignedData(context.Background(), crand.Reader, bytes.NewReader(content), []pki.CMSSigner{id.signer()},
			pki.SignedDataOptions{Detached: detached, Certificates: []*x509.Certificate{ca.cert}})
		if err != nil {
			return err
		}
		r.check("openssl", "CMS, uacrypto -> OpenSSL", fmt.Sprintf("%s, detached %v", id.name, detached), t.opensslVerify(der, content, detached))
	}

	pkcs8, err := x509.MarshalPKCS8PrivateKey(id.key)
	if err != nil {
		return err
	}
	if err := errors.Join(t.write("key.pem", pemBlock("PRIVATE KEY", pkcs8)), t.write("cert.pem", pemBlock("CERTIFICATE", id.cert.Raw)), t.write("content", content)); err != nil {
		return err
	}
	digest := map[pki.SignatureProfile]string{
		pki.ECDSASHA256: "sha256", pki.ECDSASHA384: "sha384", pki.ECDSASHA512: "sha512", pki.RSASHA256: "sha256", pki.RSASHA384: "sha384",
		pki.RSASHA512: "sha512", pki.RSAPSSSHA256: "sha256", pki.RSAPSSSHA384: "sha384", pki.RSAPSSSHA512: "sha512",
	}[id.profile]
	variants := map[string][]string{"": nil}
	if strings.HasPrefix(id.name, "RSA-PSS") {
		variants = map[string][]string{
			"":            {"-keyopt", "rsa_padding_mode:pss", "-keyopt", "rsa_pss_saltlen:digest"},
			", long salt": {"-keyopt", "rsa_padding_mode:pss", "-keyopt", "rsa_pss_saltlen:max"},
		}
	}
	for name, opts := range variants {
		args := append([]string{"cms", "-sign", "-binary", "-nodetach", "-cades", "-md", digest, "-signer", "cert.pem", "-inkey", "key.pem",
			"-in", "content", "-outform", "DER", "-out", "openssl.der"}, opts...)
		_, err := t.run(args...)
		var got []byte
		if err == nil {
			var der []byte
			if der, err = t.read("openssl.der"); err == nil {
				got, _, err = pki.VerifySignedData(der, nil, nil)
			}
		}
		if err == nil && !bytes.Equal(got, content) {
			err = errors.New("another content")
		}
		r.check("openssl", "CMS, OpenSSL -> uacrypto", id.name+name, err)
	}
	return nil
}

// opensslMixed has OpenSSL verify a CMS with a signer of every profile.
func (t tool) opensslMixed(r *report, ca identity, ids []identity) error {
	content := []byte("усі разом")
	signers := make([]pki.CMSSigner, 0, len(ids))
	for _, id := range ids {
		signers = append(signers, id.signer())
	}
	der, err := pki.CreateSignedData(context.Background(), crand.Reader, bytes.NewReader(content), signers[:1], pki.SignedDataOptions{Certificates: []*x509.Certificate{ca.cert}})
	if err != nil {
		return err
	}
	if der, err = pki.AddSigners(context.Background(), crand.Reader, der, nil, nil, signers[1:], pki.SignedDataOptions{}); err != nil {
		return err
	}
	r.check("openssl", "CMS, uacrypto -> OpenSSL", fmt.Sprintf("%d signers, co-signed", len(ids)), t.opensslVerify(der, content, false))
	return nil
}

func (t tool) opensslContainers(r *report, ca, id identity, h crypto.Hash) error {
	name := strings.ReplaceAll(strings.ToLower(h.String()), "-", "")
	want, err := x509.MarshalPKCS8PrivateKey(id.key)
	if err != nil {
		return err
	}
	encrypted, err := pki.EncryptPKCS8PrivateKeyAES(crand.Reader, want, interopPassword, h, 2048)
	if err != nil {
		return err
	}
	if err := errors.Join(t.write("key.p8", encrypted), t.write("key.der", want)); err != nil {
		return err
	}
	same := func(file string) error {
		got, err := t.read(file)
		if err == nil && !bytes.Equal(got, want) {
			err = errors.New("another key")
		}
		return err
	}
	_, err = t.run("pkcs8", "-inform", "DER", "-in", "key.p8", "-passin", "pass:"+interopPassword, "-topk8", "-nocrypt", "-outform", "DER", "-out", "got.der")
	r.check("openssl", "PKCS#8, uacrypto -> OpenSSL", h.String(), errors.Join(err, same("got.der")))
	_, err = t.run("pkcs8", "-topk8", "-inform", "DER", "-in", "key.der", "-v2", "aes-256-cbc", "-v2prf", "hmacWith"+strings.ToUpper(name),
		"-passout", "pass:"+interopPassword, "-outform", "DER", "-out", "openssl.p8")
	if err == nil {
		var der, got []byte
		if der, err = t.read("openssl.p8"); err == nil {
			got, err = pki.DecryptPKCS8PrivateKey(der, interopPassword)
		}
		if err == nil && !bytes.Equal(got, want) {
			err = errors.New("another key")
		}
	}
	r.check("openssl", "PKCS#8, OpenSSL -> uacrypto", h.String(), err)

	entry, err := pki.NewKeyEntry("Ключ", id.key, id.cert, ca.cert)
	if err != nil {
		return err
	}
	p12, err := pki.EncodePKCS12(crand.Reader, &pki.KeyStore{Entries: []pki.KeyStoreEntry{entry}}, interopPassword, pki.PKCS12Protection{Hash: h, MACHash: h, Iterations: 2048, EncryptCertificates: true})
	if err != nil {
		return err
	}
	if err := errors.Join(t.write("store.p12", p12), t.write("key.pem", pemBlock("PRIVATE KEY", want)), t.write("cert.pem", pemBlock("CERTIFICATE", id.cert.Raw))); err != nil {
		return err
	}
	text, err := t.run("pkcs12", "-in", "store.p12", "-passin", "pass:"+interopPassword, "-noenc")
	if err == nil && (!bytes.Contains(text, bytes.TrimSpace(pemBlock("PRIVATE KEY", want))) || bytes.Count(text, []byte("BEGIN CERTIFICATE")) != 2) {
		err = errors.New("the key or the certificates are not there")
	}
	r.check("openssl", "PKCS#12, uacrypto -> OpenSSL", h.String(), err)
	_, err = t.run("pkcs12", "-export", "-inkey", "key.pem", "-in", "cert.pem", "-certfile", "ca.pem", "-name", "Ключ", "-keypbe", "AES-256-CBC", "-certpbe", "AES-256-CBC",
		"-macalg", name, "-passout", "pass:"+interopPassword, "-out", "openssl.p12")
	if err == nil {
		err = checkStore(filepath.Join(t.dir, "openssl.p12"), "Ключ")
	}
	r.check("openssl", "PKCS#12, OpenSSL -> uacrypto", h.String(), err)
	return nil
}

// checkJava has keytool list and import the stores of uacrypto and opens the
// ones keytool makes.
func checkJava(path string, out io.Writer) error {
	t, cleanup, err := newTool(path)
	if err != nil {
		return err
	}
	defer cleanup()
	version, err := (tool{filepath.Join(filepath.Dir(path), "java"), t.dir}).run("-version")
	if err != nil {
		return err
	}
	if _, err := out.Write(version); err != nil {
		return err
	}
	ca, ids, err := classicIdentities()
	if err != nil {
		return err
	}
	dstuKey, err := newDSTUKey(dstu4145.NamedCurve(dstu4145.M257))
	if err != nil {
		return err
	}
	dstu, err := newIdentity("DSTU", dstuKey, pki.DSTU4145GOST34311, nil)
	if err != nil {
		return err
	}
	store := &pki.KeyStore{}
	for alias, id := range map[string]identity{"ключ ec": ids[0], "rsa": ids[3]} {
		e, err := pki.NewKeyEntry(alias, id.key, id.cert, ca.cert)
		if err != nil {
			return err
		}
		store.Entries = append(store.Entries, e)
	}
	store.Entries = append(store.Entries, pki.NewTrustedCertificateEntry("довірений дсту", dstu.cert))
	const storePassword = "store-pass"
	passwords := pki.JKSPasswords{Store: storePassword, Key: func(alias string) string {
		if alias == "rsa" {
			return "rsa-key-pass"
		}
		return storePassword
	}}
	jks, err := pki.EncodeJKS(crand.Reader, store, passwords)
	if err != nil {
		return err
	}
	p12, err := pki.ConvertJKSToPKCS12(crand.Reader, jks, passwords, storePassword, pki.PKCS12Protection{Hash: crypto.SHA256, MACHash: crypto.SHA256, Iterations: 10000, EncryptCertificates: true})
	if err != nil {
		return err
	}
	if err := errors.Join(t.write("go.jks", jks), t.write("go.p12", p12), t.write("ca.pem", pemBlock("CERTIFICATE", ca.cert.Raw))); err != nil {
		return err
	}
	r := &report{out: out}
	for file, kind := range map[string]string{"go.jks": "JKS", "go.p12": "PKCS12"} {
		// java.nio decodes the arguments of a tool by the locale, so the aliases are looked for in the listing
		text, err := t.run("-J-Dstdout.encoding=UTF-8", "-J-Dfile.encoding=UTF-8", "-list", "-v", "-keystore", file, "-storetype", kind, "-storepass", storePassword)
		if err == nil {
			for want, n := range map[string]int{"PrivateKeyEntry": 2, "trustedCertEntry": 1, "Certificate chain length: 2": 2, "ключ ec": 1, "довірений дсту": 1} {
				if got := strings.Count(string(text), want); got != n {
					err = errors.Join(err, fmt.Errorf("%d times %q in the listing, want %d", got, want, n))
				}
			}
		}
		r.check("java", kind+", uacrypto -> keytool", "list of 2 keys and a certificate", err)

		// importing makes Java decrypt the key
		keyPassword := storePassword
		if kind == "JKS" {
			keyPassword = "rsa-key-pass" //nolint:gosec // G101: the password of a store the check makes
		}
		dest := strings.TrimPrefix(filepath.Ext(file), ".") + "-java.p12"
		_, err = t.run("-importkeystore", "-noprompt", "-srckeystore", file, "-srcstoretype", kind, "-srcstorepass", storePassword, "-srcalias", "rsa", "-srckeypass", keyPassword,
			"-destkeystore", dest, "-deststoretype", "PKCS12", "-deststorepass", storePassword, "-destkeypass", storePassword)
		if err == nil {
			err = t.checkJavaKey(dest, "rsa", ids[3])
		}
		r.check("java", kind+", uacrypto -> keytool", "key imported into a store of Java", err)
	}

	for _, args := range [][]string{
		{"-genkeypair", "-alias", "ec", "-keyalg", "EC", "-groupname", "secp384r1", "-dname", "CN=ec", "-storetype", "JKS", "-keypass", "ec-key-pass"},
		{"-genkeypair", "-alias", "rsa", "-keyalg", "RSA", "-keysize", "2048", "-dname", "CN=rsa", "-storetype", "JKS", "-keypass", storePassword},
		{"-importcert", "-noprompt", "-alias", "ca", "-file", "ca.pem", "-storetype", "JKS"},
	} {
		if _, err := t.run(append(args, "-keystore", "java.jks", "-storepass", storePassword)...); err != nil {
			return err
		}
	}
	javaPasswords := pki.JKSPasswords{Store: storePassword, Key: func(alias string) string {
		if alias == "ec" {
			return "ec-key-pass"
		}
		return storePassword
	}}
	data, err := t.read("java.jks")
	if err != nil {
		return err
	}
	converted, err := pki.ConvertJKSToPKCS12(crand.Reader, data, javaPasswords, storePassword, pki.PKCS12Protection{Hash: crypto.SHA512, MACHash: crypto.SHA512, Iterations: 10000})
	r.check("java", "JKS, keytool -> uacrypto", "2 keys and a certificate, converted", err)
	if err != nil {
		return r.result()
	}
	back, losses, err := pki.ConvertPKCS12ToJKS(crand.Reader, converted, storePassword, javaPasswords, false)
	if err == nil {
		err = t.write("back.jks", back)
	}
	if err == nil {
		_, err = t.run("-importkeystore", "-noprompt", "-srckeystore", "back.jks", "-srcstoretype", "JKS", "-srcstorepass", storePassword, "-srcalias", "ec", "-srckeypass", "ec-key-pass",
			"-destkeystore", "again.jks", "-deststoretype", "JKS", "-deststorepass", storePassword, "-destkeypass", storePassword)
	}
	r.check("java", "JKS -> PKCS#12 -> JKS", fmt.Sprintf("key read by keytool, %d losses", len(losses)), err)
	return r.result()
}

// checkJavaKey checks the key under alias in a PKCS#12 file of Java.
func (t tool) checkJavaKey(file, alias string, id identity) error {
	data, err := t.read(file)
	if err != nil {
		return err
	}
	s, err := pki.DecodePKCS12(data, "store-pass")
	if err != nil {
		return err
	}
	want, err := x509.MarshalPKCS8PrivateKey(id.key)
	if err != nil {
		return err
	}
	if len(s.Entries) != 1 || s.Entries[0].Alias != alias || !bytes.Equal(s.Entries[0].PKCS8, want) || len(s.Entries[0].Chain) != 2 {
		return fmt.Errorf("%d entries, or another key or chain", len(s.Entries))
	}
	return nil
}
