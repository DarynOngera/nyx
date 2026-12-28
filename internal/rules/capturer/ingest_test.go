package capturer

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"nyx/internal/artifact"
	"nyx/internal/capture"
	"nyx/internal/target"
)

func TestIngestRejectsInputOver512MiB(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "huge.bin")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(512<<20 + 1); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	store := artifact.New(filepath.Join(dir, "run"))
	_, err = (Ingest{}).Capture(context.Background(), capture.Input{
		Target: target.Target{Kind: target.KindELF, Name: "huge", Path: path},
		Store:  store,
	})
	if err == nil {
		t.Fatal("ingest accepted a 512 MiB + 1 byte input")
	}
}

func TestIngestStreamsExactBytes(t *testing.T) {
	dir := t.TempDir()
	want := bytes.Repeat([]byte("nyx-ingest-"), 1024)
	path := filepath.Join(dir, "small.bin")
	if err := os.WriteFile(path, want, 0o600); err != nil {
		t.Fatal(err)
	}
	store := artifact.New(filepath.Join(dir, "run"))
	rec, err := (Ingest{}).Capture(context.Background(), capture.Input{
		Target: target.Target{Kind: target.KindELF, Name: "small", Path: path},
		Store:  store,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Artifacts) != 1 {
		t.Fatalf("artifacts = %v", rec.Artifacts)
	}
	got, err := store.Read(rec.Artifacts[0])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("stored %d bytes, want %d", len(got), len(want))
	}
}
