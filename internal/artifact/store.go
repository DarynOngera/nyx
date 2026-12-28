package artifact

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

type Store struct{ dir string }

func New(dir string) *Store  { return &Store{dir: dir} }
func (s *Store) Dir() string { return filepath.Join(s.dir, "artifacts") }

func (s *Store) Write(data []byte) (string, error) {
	return s.WriteStream(bytes.NewReader(data), int64(len(data)))
}

func (s *Store) Read(hexSum string) ([]byte, error) {
	if len(hexSum) != 64 {
		return nil, fmt.Errorf("artifact: bad hash length %d", len(hexSum))
	}
	return os.ReadFile(filepath.Join(s.Dir(), hexSum))
}

func (s *Store) List() ([]string, error) {
	entries, err := os.ReadDir(s.Dir())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

// WriteStream copies up to maxBytes from r into the artifact store, hashing
// while it writes. Inputs larger than maxBytes are rejected.
func (s *Store) WriteStream(r io.Reader, maxBytes int64) (string, error) {
	if err := os.MkdirAll(s.Dir(), 0o700); err != nil {
		return "", err
	}
	if err := os.Chmod(s.Dir(), 0o700); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(s.Dir(), ".tmp-*")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	cleanup := func(cause error) error {
		cerr := f.Close()
		rerr := os.Remove(tmp)
		return errors.Join(cause, cerr, rerr)
	}
	if err := f.Chmod(0o600); err != nil {
		return "", cleanup(err)
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(r, maxBytes+1))
	if err != nil {
		return "", cleanup(err)
	}
	if n > maxBytes {
		return "", cleanup(fmt.Errorf("artifact: input exceeds %d-byte limit", maxBytes))
	}
	if err := f.Sync(); err != nil {
		return "", cleanup(err)
	}
	if err := f.Close(); err != nil {
		rerr := os.Remove(tmp)
		return "", errors.Join(err, rerr)
	}
	hexSum := hex.EncodeToString(h.Sum(nil))
	if err := os.Rename(tmp, filepath.Join(s.Dir(), hexSum)); err != nil {
		rerr := os.Remove(tmp)
		return "", errors.Join(err, rerr)
	}
	return hexSum, syncDir(s.Dir())
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	serr := d.Sync()
	cerr := d.Close()
	return errors.Join(serr, cerr)
}
