package digest

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"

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
	ID      string `json:"id"`
	Rule    string `json:"rule"`
	As      string `json:"as"`
	Subject string `json:"subject"`
	Value   any    `json:"value,omitempty"`
	Count   int    `json:"count,omitempty"`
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

	// Group consecutive items with same (rule, identity, subject).
	type grp struct {
		rule, identity, subject string
		first                   obs.Observation
		count                   int
	}
	var groups []grp
	for _, o := range sorted {
		if len(groups) > 0 {
			last := &groups[len(groups)-1]
			if last.rule == o.Rule && last.identity == o.Identity && last.subject == o.Subject {
				last.count++
				continue
			}
		}
		groups = append(groups, grp{
			rule: o.Rule, identity: o.Identity, subject: o.Subject,
			first: o, count: 1,
		})
	}

	items := make([]Item, len(groups))
	for i, g := range groups {
		it := Item{
			ID:      truncID(g.first.ID, shortLen),
			Rule:    g.rule,
			As:      g.identity,
			Subject: g.subject,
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

	total := len(items)
	if total == 0 {
		return []Digest{{
			Schema:      Schema,
			Target:      m.Target.Name,
			Run:         runStatus,
			NotComplete: notComplete,
			Items:       []Item{},
			Omitted:     0,
		}}, nil
	}

	var parts []Digest
	consumed := 0
	for consumed < total && len(parts) < opts.MaxParts {
		partItems := []Item{}
		for i := consumed; i < total; i++ {
			cand := Digest{
				Schema:      Schema,
				Target:      m.Target.Name,
				Run:         runStatus,
				NotComplete: notComplete,
				Items:       append(append([]Item{}, partItems...), items[i]),
				Omitted:     total - (i + 1),
			}
			b, _ := json.Marshal(cand)
			if len(b) <= opts.MaxBytes {
				partItems = append(partItems, items[i])
			} else {
				break
			}
		}
		if len(partItems) == 0 {
			parts = append(parts, Digest{
				Schema:      Schema,
				Target:      m.Target.Name,
				Run:         runStatus,
				NotComplete: notComplete,
				Items:       []Item{},
				Omitted:     total,
			})
			break
		}
		parts = append(parts, Digest{
			Schema:      Schema,
			Target:      m.Target.Name,
			Run:         runStatus,
			NotComplete: notComplete,
			Items:       partItems,
			Omitted:     total - (consumed + len(partItems)),
		})
		consumed += len(partItems)
	}
	return parts, nil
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
	for n := 12; n <= 64; n++ {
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
	for i, p := range parts {
		b, err := json.MarshalIndent(p, "", "  ")
		if err != nil {
			return err
		}
		name := fmt.Sprintf("%03d.json", i+1)
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			return err
		}
	}
	return nil
}
