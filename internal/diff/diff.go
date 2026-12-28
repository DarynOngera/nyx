package diff

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"nyx/internal/capture"
	"nyx/internal/manifest"
	"nyx/internal/obs"
	"nyx/internal/rules"
)

type Run struct {
	Dir          string
	Manifest     *manifest.Manifest
	Observations []obs.Observation
	Captures     map[string]*capture.Record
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
	if err := manifest.ValidateSchema(m.Schema); err != nil {
		return nil, err
	}
	f, err := os.Open(filepath.Join(dir, "observations.jsonl"))
	if err != nil {
		return nil, err
	}
	var oo []obs.Observation
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		var o obs.Observation
		if err := json.Unmarshal(sc.Bytes(), &o); err != nil {
			cerr := f.Close()
			return nil, errors.Join(err, cerr)
		}
		oo = append(oo, o)
	}
	serr := sc.Err()
	cerr := f.Close()
	if serr != nil || cerr != nil {
		return nil, errors.Join(serr, cerr)
	}
	captures, err := loadCaptures(dir)
	if err != nil {
		return nil, err
	}
	return &Run{Dir: dir, Manifest: &m, Observations: oo, Captures: captures}, nil
}

func loadCaptures(dir string) (map[string]*capture.Record, error) {
	f, err := os.Open(filepath.Join(dir, "captures.jsonl"))
	if err != nil {
		return nil, err
	}
	records := map[string]*capture.Record{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		var r capture.Record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			cerr := f.Close()
			return nil, errors.Join(err, cerr)
		}
		rec := r
		records[r.Stage] = &rec
	}
	serr := sc.Err()
	cerr := f.Close()
	if serr != nil || cerr != nil {
		return nil, errors.Join(serr, cerr)
	}
	return records, nil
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
	bRequests := requestedPairs(b.Captures)

	for id, o := range bByID {
		if _, ok := aByID[id]; ok {
			continue
		}
		stage := rules.AnalyzerForRule(o.Rule)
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
		stage := rules.AnalyzerForRule(o.Rule)
		if bStatus[stage] == manifest.Complete && newerRequested(o, b.Captures, bRequests) {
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

type requestPair struct {
	subject  string
	identity string
}

func requestedPairs(captures map[string]*capture.Record) map[requestPair]bool {
	out := map[requestPair]bool{}
	rec := captures["http"]
	if rec == nil || rec.Meta == nil {
		return out
	}
	hops, ok := rec.Meta["hops"].([]any)
	if !ok {
		return out
	}
	for _, h := range hops {
		m, ok := h.(map[string]any)
		if !ok {
			continue
		}
		subject := "/"
		if rawURL, ok := m["url"].(string); ok {
			if parsed, err := url.Parse(rawURL); err == nil && parsed.RequestURI() != "" {
				subject = parsed.RequestURI()
			}
		}
		identity, _ := m["identity"].(string)
		if identity == "" {
			identity = "anonymous"
		}
		out[requestPair{subject: subject, identity: identity}] = true
	}
	return out
}

func newerRequested(o obs.Observation, captures map[string]*capture.Record, requests map[requestPair]bool) bool {
	if captures["http"] == nil {
		// Non-web stages have no request records; a complete stage covers them.
		return true
	}
	return requests[requestPair{subject: o.Subject, identity: o.Identity}]
}

func equalJSON(a, b any) bool {
	ab, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	return string(ab) == string(bb)
}
