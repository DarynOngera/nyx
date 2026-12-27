package diff

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"nyx/internal/manifest"
	"nyx/internal/obs"
)

type Run struct {
	Dir          string
	Manifest     *manifest.Manifest
	Observations []obs.Observation
}

type Change struct {
	ID  string
	Old obs.Observation
	New obs.Observation
}

type Result struct {
	Added   []obs.Observation
	Removed []obs.Observation
	Changed []Change
	Unknown []string
}

func Load(dir string) (*Run, error) {
	mb, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return nil, fmt.Errorf("diff: %w", err)
	}
	var m manifest.Manifest
	if err := json.Unmarshal(mb, &m); err != nil {
		return nil, err
	}
	f, err := os.Open(filepath.Join(dir, "observations.jsonl"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var oo []obs.Observation
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		var o obs.Observation
		if err := json.Unmarshal(sc.Bytes(), &o); err != nil {
			return nil, err
		}
		oo = append(oo, o)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return &Run{Dir: dir, Manifest: &m, Observations: oo}, nil
}

func Compare(a, b *Run) (*Result, error) {
	ma, mb := majorOf(a.Manifest.Schema), majorOf(b.Manifest.Schema)
	if ma != mb {
		return nil, fmt.Errorf("diff: schema major mismatch (%s vs %s)",
			a.Manifest.Schema, b.Manifest.Schema)
	}

	aStatus := stageStatuses(a.Manifest)
	bStatus := stageStatuses(b.Manifest)

	aByID := map[string]obs.Observation{}
	for _, o := range a.Observations {
		aByID[o.ID] = o
	}
	bByID := map[string]obs.Observation{}
	for _, o := range b.Observations {
		bByID[o.ID] = o
	}

	res := &Result{}

	for id, o := range bByID {
		if _, ok := aByID[id]; ok {
			continue
		}
		stage := ruleToAnalyzer(o.Rule)
		if aStatus[stage] == manifest.Complete {
			res.Added = append(res.Added, o)
		} else {
			res.Unknown = append(res.Unknown, id)
		}
	}
	for id, o := range aByID {
		if _, ok := bByID[id]; ok {
			continue
		}
		stage := ruleToAnalyzer(o.Rule)
		if bStatus[stage] == manifest.Complete {
			res.Removed = append(res.Removed, o)
		} else {
			res.Unknown = append(res.Unknown, id)
		}
	}
	for id, ao := range aByID {
		bo, ok := bByID[id]
		if !ok {
			continue
		}
		if ao.RuleVersion != bo.RuleVersion {
			continue
		}
		if !equalJSON(ao.Value, bo.Value) {
			res.Changed = append(res.Changed, Change{ID: id, Old: ao, New: bo})
		}
	}

	sort.Slice(res.Added, func(i, j int) bool { return res.Added[i].ID < res.Added[j].ID })
	sort.Slice(res.Removed, func(i, j int) bool { return res.Removed[i].ID < res.Removed[j].ID })
	sort.Slice(res.Changed, func(i, j int) bool { return res.Changed[i].ID < res.Changed[j].ID })
	sort.Strings(res.Unknown)
	return res, nil
}

func majorOf(schema string) string {
	if i := strings.Index(schema, "."); i > 0 {
		return schema[:i]
	}
	return schema
}

func stageStatuses(m *manifest.Manifest) map[string]manifest.Status {
	out := map[string]manifest.Status{}
	for _, s := range m.Stages {
		out[s.Stage] = s.Status
	}
	return out
}

func ruleToAnalyzer(rule string) string {
	switch {
	case strings.HasPrefix(rule, "web.header."):
		return "headers"
	case strings.HasPrefix(rule, "web.cookie."):
		return "cookies"
	case strings.HasPrefix(rule, "web.redirect."):
		return "redirects"
	case strings.HasPrefix(rule, "binary."):
		return "identify"
	}
	return rule
}

func equalJSON(a, b any) bool {
	ab, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	return string(ab) == string(bb)
}
