package digest

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"nyx/internal/manifest"
	"nyx/internal/obs"
	"nyx/internal/rules"
)

const Schema = "2.0"

type Options struct {
	MaxBytes int
	MaxParts int
	Baseline map[string]obs.Observation
}

type Item struct {
	ID      string         `json:"id"`
	Rule    string         `json:"rule"`
	As      string         `json:"as"`
	Subject string         `json:"subject"`
	Key     map[string]any `json:"key,omitempty"`
	Value   any            `json:"value,omitempty"`
	Count   int            `json:"count,omitempty"`
}

type NotComplete struct {
	Stage  string `json:"stage"`
	Status string `json:"status"`
}

type Digest struct {
	Schema      string        `json:"schema"`
	Target      string        `json:"target"`
	Run         string        `json:"run"`
	NotComplete []NotComplete `json:"not_complete,omitempty"`
	Items       []Item        `json:"items"`
	Omitted     int           `json:"omitted"`
}

func Build(m *manifest.Manifest, oo []obs.Observation, opts Options) ([]Digest, error) {
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = 1200
	}
	if opts.MaxParts <= 0 {
		opts.MaxParts = 1
	}

	notComplete := []NotComplete{}
	for _, s := range m.Stages {
		if s.Status != manifest.Complete {
			notComplete = append(notComplete, NotComplete{Stage: s.Stage, Status: string(s.Status)})
		}
	}

	sorted := make([]obs.Observation, len(oo))
	copy(sorted, oo)
	sort.SliceStable(sorted, func(i, j int) bool {
		ii := effectiveInterest(sorted[i], opts.Baseline)
		ij := effectiveInterest(sorted[j], opts.Baseline)
		if ii != ij {
			return ii > ij
		}
		if sorted[i].Rule != sorted[j].Rule {
			return sorted[i].Rule < sorted[j].Rule
		}
		return sorted[i].ID < sorted[j].ID
	})

	shortLen := shortestPrefix(sorted)

	// Group consecutive items with equal rule, identity, subject, key and value.
	type grp struct {
		rule, identity, subject string
		first                   obs.Observation
		count                   int
	}
	var groups []grp
	var lastGroupKey string
	for i, o := range sorted {
		gk, err := groupingKey(o)
		if err != nil {
			return nil, err
		}
		if i > 0 && gk == lastGroupKey {
			groups[len(groups)-1].count++
			continue
		}
		groups = append(groups, grp{
			rule: o.Rule, identity: o.Identity, subject: o.Subject,
			first: o, count: 1,
		})
		lastGroupKey = gk
	}

	items := make([]Item, len(groups))
	for i, g := range groups {
		it := Item{
			ID:      truncID(g.first.ID, shortLen),
			Rule:    g.rule,
			As:      g.identity,
			Subject: g.subject,
			Key:     g.first.Key,
			Value:   g.first.Value,
		}
		if g.count > 1 {
			it.Count = g.count
		}
		items[i] = it
	}

	runStatus := "complete"
	if m.Status != manifest.Complete {
		runStatus = "incomplete"
	}
	base := func(items []Item, omitted int) Digest {
		if items == nil {
			items = []Item{}
		}
		return Digest{
			Schema:      Schema,
			Target:      m.Target.Name,
			Run:         runStatus,
			NotComplete: notComplete,
			Items:       items,
			Omitted:     omitted,
		}
	}

	// The mandatory envelope must fit on its own, even with no entries.
	empty := base(nil, 0)
	if err := checkBudget(empty, opts.MaxBytes); err != nil {
		return nil, err
	}

	total := len(items)
	if total == 0 {
		return []Digest{empty}, nil
	}

	var parts []Digest
	consumed := 0
	for consumed < total && len(parts) < opts.MaxParts {
		partItems := []Item{}
		for i := consumed; i < total; i++ {
			candItems := append(append([]Item{}, partItems...), items[i])
			cand := base(candItems, total-(i+1))
			if err := checkBudget(cand, opts.MaxBytes); err != nil {
				break
			}
			partItems = candItems
		}
		if len(partItems) == 0 {
			emptyPart := base(nil, total-consumed)
			if err := checkBudget(emptyPart, opts.MaxBytes); err != nil {
				return nil, err
			}
			parts = append(parts, emptyPart)
			break
		}
		part := base(partItems, total-(consumed+len(partItems)))
		if err := checkBudget(part, opts.MaxBytes); err != nil {
			return nil, err
		}
		parts = append(parts, part)
		consumed += len(partItems)
	}
	return parts, nil
}

func groupingKey(o obs.Observation) (string, error) {
	kb, err := json.Marshal(o.Key)
	if err != nil {
		return "", fmt.Errorf("digest: marshal key: %w", err)
	}
	vb, err := json.Marshal(o.Value)
	if err != nil {
		return "", fmt.Errorf("digest: marshal value: %w", err)
	}
	return o.Rule + "\x00" + o.Identity + "\x00" + o.Subject + "\x00" + string(kb) + "\x00" + string(vb), nil
}

func checkBudget(d Digest, maxBytes int) error {
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return fmt.Errorf("digest: marshal: %w", err)
	}
	if len(b) > maxBytes {
		return fmt.Errorf("digest: %d bytes exceeds budget %d", len(b), maxBytes)
	}
	return nil
}

func effectiveInterest(o obs.Observation, baseline map[string]obs.Observation) int {
	base := rules.Interest(o.Rule)
	if baseline == nil {
		return base
	}
	bo, exists := baseline[o.ID]
	if !exists {
		return base + 100 // added
	}
	ab, _ := json.Marshal(o.Value)
	bb, _ := json.Marshal(bo.Value)
	if string(ab) != string(bb) {
		return base + 100 // changed
	}
	return base
}

func truncID(id string, n int) string {
	if len(id) <= n {
		return id
	}
	return id[:n]
}

func shortestPrefix(oo []obs.Observation) int {
	for n := len("obs_") + 12; n <= 64; n++ {
		seen := map[string]struct{}{}
		coll := false
		for _, o := range oo {
			p := truncID(o.ID, n)
			if _, ok := seen[p]; ok {
				coll = true
				break
			}
			seen[p] = struct{}{}
		}
		if !coll {
			return n
		}
	}
	return 64
}

func WriteParts(runDir string, parts []Digest) error {
	dir := filepath.Join(runDir, "digest")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	wanted := map[string]bool{}
	for i, p := range parts {
		b, err := json.MarshalIndent(p, "", "  ")
		if err != nil {
			return err
		}
		name := fmt.Sprintf("%03d.json", i+1)
		wanted[name] = true
		if err := writeSynced(dir, name, b); err != nil {
			return err
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || wanted[name] || !strings.HasSuffix(name, ".json") {
			continue
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	return syncDir(dir)
}

func writeSynced(dir, name string, data []byte) error {
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(data); err != nil {
		return closeAndRemove(f, tmp, err)
	}
	if err := f.Sync(); err != nil {
		return closeAndRemove(f, tmp, err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func closeAndRemove(f *os.File, name string, orig error) error {
	cerr := f.Close()
	rerr := os.Remove(name)
	if cerr != nil {
		return fmt.Errorf("%w (close: %v)", orig, cerr)
	}
	if rerr != nil {
		return fmt.Errorf("%w (remove: %v)", orig, rerr)
	}
	return orig
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	if err := d.Sync(); err != nil {
		cerr := d.Close()
		if cerr != nil {
			return fmt.Errorf("%w (close: %v)", err, cerr)
		}
		return err
	}
	return d.Close()
}
