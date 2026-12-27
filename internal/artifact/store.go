package artifact

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
)

type Store struct{ dir string }

func New(dir string) *Store  { return &Store{dir: dir} }
func (s *Store) Dir() string { return filepath.Join(s.dir, "artifacts") }

func (s *Store) Write(data []byte) (string, error) {
	sum := sha256.Sum256(data)
	hexSum := hex.EncodeToString(sum[:])
	if err := os.MkdirAll(s.Dir(), 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(s.Dir(), hexSum)
	if _, err := os.Stat(path); err == nil {
		return hexSum, nil
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return "", err
	}
	return hexSum, nil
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
