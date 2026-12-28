package digest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nyx/internal/manifest"
	"nyx/internal/obs"
)

func testManifest() *manifest.Manifest {
	return &manifest.Manifest{
		Schema: "2.0",
		Target: manifest.TargetRef{Kind: "web", Name: "app"},
		Status: manifest.Complete,
		Stages: []manifest.StageResult{{
			Stage: "http", Kind: manifest.KindCapture, Status: manifest.Complete,
		}},
	}
}

func testObs(rule, subject, identity string, key map[string]any, value any) obs.Observation {
	return obs.Observation{
		ID:          obs.ComputeID(rule, subject, identity, key),
		Rule:        rule,
		RuleVersion: 1,
		Subject:     subject,
		Identity:    identity,
		Key:         key,
		Value:       value,
		Trust:       "target-derived",
	}
}

func TestDigestRespectsWrittenByteLimit(t *testing.T) {
	var oo []obs.Observation
	for i := 0; i < 20; i++ {
		oo = append(oo, testObs(
			"web.cookie.flags",
			"/login",
			"anonymous",
			map[string]any{"cookie": strings.Repeat("c", 20), "path": "/"},
			map[string]any{"secure": true, "http_only": true, "same_site": "lax"},
		))
		// Make IDs unique by using a different subject for each observation.
		oo[len(oo)-1].Subject = strings.Repeat("x", 20) + string(rune('a'+i))
		oo[len(oo)-1].ID = obs.ComputeID(oo[len(oo)-1].Rule, oo[len(oo)-1].Subject, "anonymous", oo[len(oo)-1].Key)
	}
	const maxBytes = 600
	parts, err := Build(testManifest(), oo, Options{MaxBytes: maxBytes, MaxParts: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(parts) == 0 {
		t.Fatal("no digest parts")
	}
	for i, p := range parts {
		b, err := json.MarshalIndent(p, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if len(b) > maxBytes {
			t.Errorf("part %d is %d bytes, budget %d", i+1, len(b), maxBytes)
		}
	}
}

func TestDigestIncludesKeyAndGroupsOnlyEqualValues(t *testing.T) {
	keySession := map[string]any{"cookie": "session", "path": "/"}
	keyOther := map[string]any{"cookie": "other", "path": "/"}
	o1 := testObs("web.cookie.flags", "/login", "anonymous", keySession, map[string]any{
		"secure": true, "http_only": true, "same_site": "unset",
	})
	o1dup := o1
	o2 := testObs("web.cookie.flags", "/login", "anonymous", keySession, map[string]any{
		"secure": false, "http_only": true, "same_site": "unset",
	})
	o3 := testObs("web.cookie.flags", "/login", "anonymous", keyOther, map[string]any{
		"secure": true, "http_only": true, "same_site": "unset",
	})
	parts, err := Build(testManifest(), []obs.Observation{o1, o1dup, o2, o3}, Options{
		MaxBytes: 4000, MaxParts: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(parts) != 1 {
		t.Fatalf("got %d parts, want 1", len(parts))
	}
	items := parts[0].Items
	if len(items) != 3 {
		t.Fatalf("got %d items, want 3 (identical key+value grouped, differing values/keys separate): %+v", len(items), items)
	}
	counts := map[string]int{}
	for _, it := range items {
		b, err := json.Marshal(it)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		key, ok := m["key"].(map[string]any)
		if !ok {
			t.Fatalf("item has no key: %s", b)
		}
		value, _ := json.Marshal(m["value"])
		k, _ := json.Marshal(key)
		counts[string(k)+"|"+string(value)] = itemsCount(it)
	}
	if counts[`{"cookie":"session","path":"/"}|{"http_only":true,"same_site":"unset","secure":true}`] != 2 {
		t.Errorf("session/true group count = %d, want 2; groups=%v",
			counts[`{"cookie":"session","path":"/"}|{"http_only":true,"same_site":"unset","secure":true}`], counts)
	}
	if _, ok := counts[`{"cookie":"session","path":"/"}|{"http_only":true,"same_site":"unset","secure":false}`]; !ok {
		t.Error("missing session/false item")
	}
	if _, ok := counts[`{"cookie":"other","path":"/"}|{"http_only":true,"same_site":"unset","secure":true}`]; !ok {
		t.Error("missing other/true item")
	}
}

func itemsCount(it Item) int {
	if it.Count == 0 {
		return 1
	}
	return it.Count
}

func TestDigestIDHasMinimumTwelveHexCharacters(t *testing.T) {
	o := testObs("web.header.hsts", "/", "anonymous", nil, map[string]any{"present": true})
	o.ID = "obs_0123456789abcdef0123456789abcdef"
	parts, err := Build(testManifest(), []obs.Observation{o}, Options{MaxBytes: 4000, MaxParts: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(parts[0].Items) != 1 {
		t.Fatalf("items = %d, want 1", len(parts[0].Items))
	}
	got := parts[0].Items[0].ID
	if got != "obs_0123456789ab" {
		t.Fatalf("item ID = %q, want obs_ plus 12 hex characters", got)
	}
}

func TestDigestRejectsMandatoryEnvelopeOverBudget(t *testing.T) {
	m := testManifest()
	m.Target.Name = strings.Repeat("t", 100)
	if _, err := Build(m, nil, Options{MaxBytes: 20, MaxParts: 1}); err == nil {
		t.Fatal("Build accepted a budget smaller than the mandatory envelope")
	}
}

func TestWritePartsRemovesStaleParts(t *testing.T) {
	runDir := t.TempDir()
	dir := filepath.Join(runDir, "digest")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"001.json", "002.json", "003.json"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(`{"stale":true}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "keep.txt"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	part := Digest{Schema: Schema, Target: "t", Run: "complete", Items: []Item{}}
	if err := WriteParts(runDir, []Digest{part}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "002.json")); !os.IsNotExist(err) {
		t.Errorf("stale part 002.json still exists: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "003.json")); !os.IsNotExist(err) {
		t.Errorf("stale part 003.json still exists: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "001.json")); err != nil || strings.Contains(string(b), "stale") {
		t.Errorf("001.json was not replaced: %q, err %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "keep.txt")); err != nil {
		t.Errorf("non-json file was removed: %v", err)
	}
}
