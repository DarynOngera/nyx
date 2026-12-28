package worker

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeCaptures(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "captures.jsonl"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestLoadArtifactsRejectsMissingFile(t *testing.T) {
	if _, err := loadArtifacts(t.TempDir()); err == nil {
		t.Fatal("loadArtifacts accepted a run without captures.jsonl")
	}
}

func TestLoadArtifactsRejectsMalformedJSON(t *testing.T) {
	dir := writeCaptures(t, "{not json\n")
	if _, err := loadArtifacts(dir); err == nil {
		t.Fatal("loadArtifacts ignored malformed capture JSON")
	}
}

func TestLoadArtifactsRejectsOversizedLine(t *testing.T) {
	dir := writeCaptures(t, `{"stage":"http","meta":{"x":"`+strings.Repeat("a", 2<<20)+`"}}`+"\n")
	if _, err := loadArtifacts(dir); err == nil {
		t.Fatal("loadArtifacts ignored a capture line over the scanner limit")
	}
}
