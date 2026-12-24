// Package certstore keeps X.509 certificates in a directory and finds them by
// alias, by public key and by key usage.
//
// It stores certificates and names, not trust: nothing in a Store is a trust
// anchor because it is there. Pass what it returns as
// pki.VerifyOptions.Intermediates, and take the roots from the configuration
// of the application.
//
// The directory holds certs/<SHA-256 of the DER>.der for each certificate and
// index.json, which gives the aliases. An import writes the certificates first
// and then replaces the index at once, so that a reader, in this process or
// another, sees the store before an import or after it and never in between,
// also when the import fails or the machine stops halfway. Aliases are values
// in the index and never part of a path, and the store follows no symbolic link
// out of its directory.
//
// Any number of readers may work at the same time. One writer works at a time:
// an import holds the file writer.lock, and another one meanwhile returns
// ErrLocked. A process that dies during an import leaves the file; delete it
// once no import is running.
package certstore

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"unicode/utf8"

	"github.com/h0rn3t/uacrypto/pki"
)

var (
	// ErrNotFound is returned for an alias that the store does not have.
	ErrNotFound = errors.New("certstore: no certificate under the alias")

	// ErrConflict is returned when an alias already names another certificate.
	ErrConflict = errors.New("certstore: the alias names another certificate")

	// ErrLocked is returned when another import is running, or one that died
	// left writer.lock behind.
	ErrLocked = errors.New("certstore: another import holds writer.lock")
)

const (
	indexName = "index.json"
	lockName  = "writer.lock"
	certsDir  = "certs"

	maxAlias       = 1024     // bytes
	maxIndex       = 64 << 20 // bytes
	maxCertificate = 1 << 20  // bytes
)

// An Entry is a certificate under an alias.
type Entry struct {
	Alias       string
	Certificate *x509.Certificate
}

// A Store is a directory of certificates. It is safe for concurrent use.
type Store struct {
	root *os.Root
}

// index is the content of index.json; entries are in the order of import.
type index struct {
	Version int          `json:"version"`
	Entries []indexEntry `json:"entries"`
}

type indexEntry struct {
	Alias  string `json:"alias"`
	SHA256 string `json:"sha256"`
}

// Open opens the store in dir, which it creates with access for the owner
// alone when it does not exist. An empty directory is an empty store.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("certstore: %w", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("certstore: %w", err)
	}
	s := &Store{root}
	if _, err := s.readIndex(); err != nil {
		return nil, errors.Join(err, root.Close())
	}
	return s, nil
}

// Close closes the directory. The store cannot be used afterwards.
func (s *Store) Close() error { return s.root.Close() }

// Import adds entries, all of them or, with an error, none. An alias that
// already names the same certificate is left as it is; one that names another,
// in the store or among entries, is ErrConflict: Import never replaces a
// certificate. One certificate may have several aliases, and several
// certificates one public key.
func (s *Store) Import(entries ...Entry) (err error) {
	for _, e := range entries {
		if e.Certificate == nil || len(e.Certificate.Raw) == 0 || len(e.Certificate.Raw) > maxCertificate {
			return fmt.Errorf("certstore: %q has no certificate in DER, or one too long", e.Alias)
		}
		if e.Alias == "" || len(e.Alias) > maxAlias || !utf8.ValidString(e.Alias) {
			return fmt.Errorf("certstore: alias %q is empty, not UTF-8 or longer than %d bytes", e.Alias, maxAlias)
		}
	}
	lock, err := s.root.OpenFile(lockName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return ErrLocked
	}
	if err != nil {
		return fmt.Errorf("certstore: %w", err)
	}
	defer func() { err = errors.Join(err, lock.Close(), s.root.Remove(lockName)) }()

	idx, err := s.readIndex()
	if err != nil {
		return err
	}
	names := make(map[string]string, len(idx.Entries)+len(entries))
	for _, e := range idx.Entries {
		names[e.Alias] = e.SHA256
	}
	var added []Entry
	for _, e := range entries {
		name := fingerprint(e.Certificate.Raw)
		switch old, ok := names[e.Alias]; {
		case ok && old != name:
			return fmt.Errorf("%w: %q", ErrConflict, e.Alias)
		case ok:
			continue
		}
		names[e.Alias] = name
		idx.Entries = append(idx.Entries, indexEntry{e.Alias, name})
		added = append(added, e)
	}
	if len(added) == 0 {
		return nil
	}
	if err := s.root.Mkdir(certsDir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("certstore: %w", err)
	}
	// certificates that no index names yet harm nobody if the import stops here
	for _, e := range added {
		if err := s.writeCertificate(e.Certificate.Raw); err != nil {
			return err
		}
	}
	if err := s.syncDir(certsDir); err != nil {
		return err
	}
	data, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return fmt.Errorf("certstore: index: %w", err)
	}
	if err := s.replace(indexName, data); err != nil {
		return err
	}
	return s.syncDir(".")
}

func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

func certPath(name string) string { return certsDir + "/" + name + ".der" }

// writeCertificate writes der under its fingerprint, unless it is there.
func (s *Store) writeCertificate(der []byte) error {
	path := certPath(fingerprint(der))
	if old, err := s.readFile(path, maxCertificate); err == nil && bytes.Equal(old, der) {
		return nil
	}
	return s.replace(path, der)
}

// replace writes data to a new file and renames it to name, in one step for a
// reader. Only the holder of writer.lock calls it, so one name for the new
// file is enough; what an import that died left there goes first.
func (s *Store) replace(name string, data []byte) error {
	tmp := name + ".tmp"
	if err := s.root.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("certstore: %w", err)
	}
	f, err := s.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("certstore: %w", err)
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err == nil {
		err = s.root.Rename(tmp, name)
	}
	if err != nil {
		return fmt.Errorf("certstore: %w", errors.Join(err, s.root.Remove(tmp)))
	}
	return nil
}

// syncDir makes the renames in a directory last through a power cut.
func (s *Store) syncDir(name string) error {
	d, err := s.root.Open(name)
	if err != nil {
		return fmt.Errorf("certstore: %w", err)
	}
	// some systems cannot sync a directory; the files themselves are synced
	_ = d.Sync()
	return d.Close()
}

// readFile reads a regular file of at most limit bytes.
func (s *Store) readFile(name string, limit int64) ([]byte, error) {
	f, err := s.root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // only read
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is longer than %d bytes", name, limit)
	}
	return data, nil
}

func (s *Store) readIndex() (*index, error) {
	idx := &index{Version: 1}
	data, err := s.readFile(indexName, maxIndex)
	if errors.Is(err, fs.ErrNotExist) {
		return idx, nil
	}
	if err != nil {
		return nil, fmt.Errorf("certstore: %w", err)
	}
	if err := json.Unmarshal(data, idx); err != nil {
		return nil, fmt.Errorf("certstore: index: %w", err)
	}
	if idx.Version != 1 {
		return nil, fmt.Errorf("certstore: index of version %d", idx.Version)
	}
	seen := make(map[string]bool, len(idx.Entries))
	for _, e := range idx.Entries {
		if sum, err := hex.DecodeString(e.SHA256); err != nil || len(sum) != sha256.Size || hex.EncodeToString(sum) != e.SHA256 {
			return nil, fmt.Errorf("certstore: index: %q names no certificate", e.Alias)
		}
		if seen[e.Alias] {
			return nil, fmt.Errorf("certstore: index: alias %q twice", e.Alias)
		}
		seen[e.Alias] = true
	}
	return idx, nil
}

// load reads the certificate of e and checks that it is the one of the index.
func (s *Store) load(e indexEntry) (*x509.Certificate, error) {
	der, err := s.readFile(certPath(e.SHA256), maxCertificate)
	if err != nil {
		return nil, fmt.Errorf("certstore: %q: %w", e.Alias, err)
	}
	if fingerprint(der) != e.SHA256 {
		return nil, fmt.Errorf("certstore: the certificate of %q was changed", e.Alias)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("certstore: %q: %w", e.Alias, err)
	}
	return cert, nil
}

// ByAlias returns the certificate under alias, or ErrNotFound. Aliases are
// compared byte for byte.
func (s *Store) ByAlias(alias string) (*x509.Certificate, error) {
	idx, err := s.readIndex()
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(idx.Entries, func(e indexEntry) bool { return e.Alias == alias })
	if i < 0 {
		return nil, fmt.Errorf("%w: %q", ErrNotFound, alias)
	}
	return s.load(idx.Entries[i])
}

// A Query selects entries; its zero value selects all.
type Query struct {
	// PublicKey is a DER SubjectPublicKeyInfo, as Certificate.RawSubjectPublicKeyInfo
	// has it, nil for any key. Two encodings of one DSTU 4145 key, such as with
	// the curve by OID and by parameters, are one key.
	PublicKey []byte

	// KeyUsage are the key usages the certificate must allow, all of them; zero
	// for any. As in pki.VerifyOptions, a certificate without the extension
	// allows every usage (RFC 5280, 4.2.1.3).
	KeyUsage x509.KeyUsage
}

// Find returns the entries that q selects, in the order of import.
func (s *Store) Find(q Query) ([]Entry, error) {
	idx, err := s.readIndex()
	if err != nil {
		return nil, err
	}
	want, err := keyID(q.PublicKey)
	if err != nil {
		return nil, err
	}
	var out []Entry
	for _, e := range idx.Entries {
		cert, err := s.load(e)
		if err != nil {
			return nil, err
		}
		if cert.KeyUsage != 0 && cert.KeyUsage&q.KeyUsage != q.KeyUsage {
			continue
		}
		if q.PublicKey != nil {
			have, err := keyID(cert.RawSubjectPublicKeyInfo)
			if err != nil || have != want {
				continue // a key the package cannot read is no key the caller asks for
			}
		}
		out = append(out, Entry{e.Alias, cert})
	}
	return out, nil
}

// keyID returns a value that is the same for the encodings of one key.
func keyID(spki []byte) (string, error) {
	if spki == nil {
		return "", nil
	}
	key, err := pki.ParsePublicKey(spki)
	if errors.Is(err, x509.ErrUnsupportedAlgorithm) {
		return "spki " + string(spki), nil // of another algorithm: there DER has one form
	}
	if err != nil {
		return "", fmt.Errorf("certstore: public key: %w", err)
	}
	p := key.Key.Curve().Params()
	return fmt.Sprintf("dstu4145 %d %t %x", p.M, p.ONB, key.Key.Bytes()), nil
}
