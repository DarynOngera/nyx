package runner

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"nyx/internal/analyze"
	"nyx/internal/artifact"
	"nyx/internal/capture"
	"nyx/internal/digest"
	"nyx/internal/manifest"
	"nyx/internal/netbound"
	"nyx/internal/obs"
	"nyx/internal/profile"
	"nyx/internal/rules"
	"nyx/internal/scope"
	"nyx/internal/target"
)

type Config struct {
	Target     target.Target
	Scope      *scope.Scope
	Profile    *profile.Profile
	RunDir     string
	NyxVersion string
}

type Runner struct{ cfg Config }

func New(c Config) *Runner { return &Runner{cfg: c} }

func (r *Runner) Run(ctx context.Context) (*manifest.Manifest, int, error) {
	if err := ctx.Err(); err != nil {
		return nil, 1, err
	}
	if r.cfg.Target.Kind == target.KindWeb {
		u, err := url.Parse(r.cfg.Target.Origin)
		if err != nil || u.Hostname() == "" {
			return nil, 3, fmt.Errorf("target: invalid web origin %q", r.cfg.Target.Origin)
		}
		if err := r.cfg.Scope.TargetHostAllowed(u.Hostname()); err != nil {
			return nil, 3, err
		}
	}
	cl, err := r.resolveClosure()
	if err != nil {
		return nil, 3, err
	}
	if err := os.MkdirAll(r.cfg.RunDir, 0o700); err != nil {
		return nil, 1, err
	}
	if err := os.Chmod(r.cfg.RunDir, 0o700); err != nil {
		return nil, 1, err
	}
	store := artifact.New(r.cfg.RunDir)

	policy, err := netbound.NewPolicy(r.cfg.Scope.AllowedNets)
	if err != nil {
		return nil, 3, err
	}
	identities, err := resolveIdentities(r.cfg.Scope)
	if err != nil {
		return nil, 3, err
	}

	// --- capture phase ---
	captureResults := map[string]manifest.StageResult{}
	records := map[string]*capture.Record{}
	var targetIdentity string

	for _, c := range cl.capturers {
		if err := ctx.Err(); err != nil {
			return nil, 1, err
		}
		depOK, depReason := true, ""
		depPartial := false
		for _, dep := range c.Needs() {
			res, ok := captureResults[dep]
			if !ok || res.Status == manifest.Failed || res.Status == manifest.Skipped {
				depOK = false
				depReason = fmt.Sprintf("dependency %s not usable (%s)", dep, res.Status)
				break
			}
			if res.Status == manifest.Partial {
				depPartial = true
				depReason = fmt.Sprintf("dependency %s partial", dep)
			}
		}
		if !depOK {
			captureResults[c.Name()] = manifest.StageResult{
				Stage: c.Name(), Kind: manifest.KindCapture,
				Status: manifest.Skipped, Reason: depReason,
				Determinism: manifest.Determinism(c.Determinism()),
				AutoAdded:   cl.autoAdded[c.Name()],
			}
			continue
		}
		rec, cerr := c.Capture(ctx, capture.Input{
			Target:        r.cfg.Target,
			Scope:         r.cfg.Scope,
			Policy:        policy,
			Store:         store,
			Records:       records,
			Identities:    identities,
			RatePerMinute: r.cfg.Profile.Limits.RatePerMinute,
			Concurrency:   r.cfg.Profile.Limits.Concurrency,
			Timeout:       r.cfg.Profile.Limits.Timeout,
		})
		if err := ctx.Err(); err != nil {
			return nil, 1, err
		}
		if cerr != nil {
			captureResults[c.Name()] = manifest.StageResult{
				Stage: c.Name(), Kind: manifest.KindCapture,
				Status: manifest.Failed, Reason: cerr.Error(),
				Determinism: manifest.Determinism(c.Determinism()),
				AutoAdded:   cl.autoAdded[c.Name()],
			}
			continue
		}
		records[c.Name()] = rec
		status := manifest.Complete
		switch rec.Status {
		case "partial":
			status = manifest.Partial
		case "skipped":
			status = manifest.Skipped
		case "failed":
			status = manifest.Failed
		}
		reason := rec.Notes
		if status == manifest.Complete && depPartial {
			status = manifest.Partial
			reason = depReason
		}
		captureResults[c.Name()] = manifest.StageResult{
			Stage: c.Name(), Kind: manifest.KindCapture,
			Status: status, Reason: reason,
			Determinism: manifest.Determinism(c.Determinism()),
			AutoAdded:   cl.autoAdded[c.Name()],
		}
		if c.Name() == "ingest" && len(rec.Artifacts) > 0 {
			targetIdentity = "sha256:" + rec.Artifacts[0]
		}
	}
	if r.cfg.Target.Kind == target.KindWeb {
		targetIdentity = r.cfg.Target.Origin
	}

	if err := ctx.Err(); err != nil {
		return nil, 1, err
	}
	if err := writeCaptures(r.cfg.RunDir, records); err != nil {
		return nil, 1, err
	}

	// --- analyze phase ---
	analyzeResults := map[string]manifest.StageResult{}
	var allObs []obs.Observation

	for _, a := range cl.analyzers {
		if err := ctx.Err(); err != nil {
			return nil, 1, err
		}
		depOK, depReason := true, ""
		depPartial := false
		for _, dep := range a.Needs() {
			res, ok := captureResults[dep]
			if !ok || res.Status == manifest.Failed || res.Status == manifest.Skipped {
				depOK = false
				depReason = fmt.Sprintf("dependency %s not usable (%s)", dep, res.Status)
				break
			}
			if res.Status == manifest.Partial {
				depPartial = true
				depReason = fmt.Sprintf("dependency %s partial", dep)
			}
		}
		if !depOK {
			analyzeResults[a.Name()] = manifest.StageResult{
				Stage: a.Name(), Kind: manifest.KindAnalyzer,
				Status: manifest.Skipped, Reason: depReason,
				Determinism:    manifest.Determinism(a.Determinism()),
				RuleSetVersion: a.RuleSetVersion(),
				AutoAdded:      cl.autoAdded[a.Name()],
			}
			continue
		}

		workerObs, status, reason := r.runAnalyzer(ctx, a.Name())
		if err := ctx.Err(); err != nil {
			return nil, 1, err
		}
		if status != manifest.Failed {
			merged, merr := mergeObservations(workerObs)
			if merr != nil {
				status, reason, workerObs = manifest.Failed, merr.Error(), nil
			} else {
				workerObs = merged
			}
		}
		if status == manifest.Complete && depPartial {
			status, reason = manifest.Partial, depReason
		}
		analyzeResults[a.Name()] = manifest.StageResult{
			Stage: a.Name(), Kind: manifest.KindAnalyzer,
			Status: status, Reason: reason,
			Determinism:    manifest.Determinism(a.Determinism()),
			RuleSetVersion: a.RuleSetVersion(),
			AutoAdded:      cl.autoAdded[a.Name()],
		}
		if status != manifest.Failed {
			allObs = append(allObs, workerObs...)
		}
	}

	// Mask identity secrets in observation values only (D-05).
	identitySecrets := map[string][]string{}
	for _, id := range identities {
		identitySecrets[id.Name] = id.Secrets
	}
	for i := range allObs {
		if allObs[i].Identity == "anonymous" {
			continue
		}
		secrets, ok := identitySecrets[allObs[i].Identity]
		if !ok || len(secrets) == 0 {
			continue
		}
		allObs[i].Value = maskValue(allObs[i].Value, secrets)
	}

	obs.Sort(allObs)
	allObs, err = dedupeObservations(allObs)
	if err != nil {
		return nil, 1, err
	}
	if maxObs := r.cfg.Profile.Limits.MaxObservations; maxObs > 0 && len(allObs) > maxObs {
		allObs = allObs[:maxObs]
		for k, v := range analyzeResults {
			if v.Status == manifest.Complete {
				v.Status = manifest.Partial
				v.Reason = "observation cap reached"
				analyzeResults[k] = v
			}
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, 1, err
	}
	if err := writeObservations(r.cfg.RunDir, allObs); err != nil {
		return nil, 1, err
	}

	// --- manifest ---
	m := &manifest.Manifest{
		Schema:     manifest.SchemaVersion,
		NyxVersion: r.cfg.NyxVersion,
		Target: manifest.TargetRef{
			Kind:     string(r.cfg.Target.Kind),
			Name:     r.cfg.Target.Name,
			Identity: targetIdentity,
		},
		ScopeHash:  r.cfg.Scope.Hash(),
		ConfigHash: r.configHash(),
		DataPolicy: string(r.cfg.Scope.DataPolicy),
		CreatedAt:  time.Now().UTC(),
	}
	for _, res := range captureResults {
		m.Stages = append(m.Stages, res)
	}
	for _, res := range analyzeResults {
		m.Stages = append(m.Stages, res)
	}
	sort.SliceStable(m.Stages, func(i, j int) bool {
		if m.Stages[i].Kind != m.Stages[j].Kind {
			return m.Stages[i].Kind < m.Stages[j].Kind
		}
		return m.Stages[i].Stage < m.Stages[j].Stage
	})
	m.Status = m.OverallStatus()

	// --- digest (derived, before the manifest) ---
	parts, err := digest.Build(m, allObs, digest.Options{
		MaxBytes: r.cfg.Profile.Limits.DigestMaxBytes,
		MaxParts: r.cfg.Profile.Limits.DigestMaxParts,
	})
	if err != nil {
		return nil, 1, err
	}
	if err := ctx.Err(); err != nil {
		return nil, 1, err
	}
	if err := digest.WriteParts(r.cfg.RunDir, parts); err != nil {
		return nil, 1, err
	}

	// Manifest is written last; an interrupted run leaves no manifest.
	if err := ctx.Err(); err != nil {
		return nil, 1, err
	}
	if err := manifest.WriteAtomic(r.cfg.RunDir, m); err != nil {
		return nil, 1, err
	}

	code := 0
	if m.Status == manifest.Partial {
		code = 2
	}
	return m, code, nil
}

func (r *Runner) runAnalyzer(ctx context.Context, name string) ([]obs.Observation, manifest.Status, string) {
	exe, err := os.Executable()
	if err != nil {
		return nil, manifest.Failed, err.Error()
	}

	timeoutCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	cmd := exec.CommandContext(timeoutCtx, exe, "__worker", name, r.cfg.RunDir)
	cmd.WaitDelay = 5 * time.Second
	cmd.Env = []string{}
	cmd.Stderr = os.Stderr

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, manifest.Failed, err.Error()
	}
	if err := cmd.Start(); err != nil {
		return nil, manifest.Failed, err.Error()
	}

	var out []obs.Observation
	reader := bufio.NewReaderSize(stdout, 64*1024)
	const maxBytes = 64 * 1024 * 1024
	total := 0

	for {
		line, rerr := reader.ReadBytes('\n')
		total += len(line)
		if total > maxBytes {
			cmd.Process.Kill()
			cmd.Wait()
			return nil, manifest.Failed, "worker stdout overflow"
		}
		if len(line) > 0 {
			var o obs.Observation
			if jerr := json.Unmarshal(line, &o); jerr != nil {
				cmd.Process.Kill()
				cmd.Wait()
				return nil, manifest.Failed, "invalid json: " + jerr.Error()
			}
			out = append(out, o)
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			cmd.Process.Kill()
			cmd.Wait()
			return nil, manifest.Failed, rerr.Error()
		}
	}

	if err := cmd.Wait(); err != nil {
		if timeoutCtx.Err() != nil {
			return nil, manifest.Partial, "timeout"
		}
		return nil, manifest.Failed, err.Error()
	}
	return out, manifest.Complete, ""
}

type closure struct {
	capturers []capture.Capturer
	analyzers []analyze.Analyzer
	autoAdded map[string]bool
}

func (r *Runner) resolveClosure() (*closure, error) {
	byAnalyzer := map[string]analyze.Analyzer{}
	for _, a := range rules.Analyzers() {
		byAnalyzer[a.Name()] = a
	}
	byCapturer := map[string]capture.Capturer{}
	for _, c := range rules.Capturers() {
		byCapturer[c.Name()] = c
	}

	selectedTools := map[string]rules.Tool{}
	var toolOrder []rules.Tool
	for _, name := range r.cfg.Profile.Tools {
		tool, ok := rules.ToolByName(name)
		if !ok {
			return nil, fmt.Errorf("profile: unknown tool %q", name)
		}
		if _, dup := selectedTools[tool.Name]; dup {
			return nil, fmt.Errorf("profile: duplicate tool %q", tool.Name)
		}
		if !tool.AllowsTarget(r.cfg.Target.Kind) {
			if len(tool.TargetKinds) > 0 {
				return nil, fmt.Errorf("profile: tool %q requires target %s", tool.Name, tool.TargetDescription())
			}
			return nil, fmt.Errorf("profile: tool %q requires target %q", tool.Name, tool.TargetKind)
		}
		if tool.RequiresActive && (r.cfg.Scope == nil || !r.cfg.Scope.Active) {
			return nil, fmt.Errorf("profile: tool %q requires scope active: true", tool.Name)
		}
		if tool.RequiresExecute && (r.cfg.Scope == nil || !r.cfg.Scope.Execute) {
			return nil, fmt.Errorf("profile: tool %q requires scope execute: true", tool.Name)
		}
		if tool.RequiresHTTPS {
			u, perr := url.Parse(r.cfg.Target.Origin)
			if perr != nil || u.Scheme != "https" {
				return nil, fmt.Errorf("profile: tool %q requires an https target", tool.Name)
			}
		}
		selectedTools[tool.Name] = tool
		toolOrder = append(toolOrder, tool)
	}

	cl := &closure{autoAdded: map[string]bool{}}
	needCaptures := map[string]bool{}
	explicitAnalyzers := map[string]bool{}

	for _, name := range r.cfg.Profile.Analyze {
		if tool, ok := rules.ToolForAnalyzer(name); ok {
			if _, selected := selectedTools[tool.Name]; !selected {
				return nil, fmt.Errorf("profile: analyzer %q requires tool %q", name, tool.Name)
			}
		}
		a, ok := byAnalyzer[name]
		if !ok {
			return nil, fmt.Errorf("profile: unknown analyzer %q", name)
		}
		if explicitAnalyzers[name] {
			continue
		}
		explicitAnalyzers[name] = true
		cl.analyzers = append(cl.analyzers, a)
	}
	for _, tool := range toolOrder {
		if explicitAnalyzers[tool.Analyzer] {
			continue
		}
		a, ok := byAnalyzer[tool.Analyzer]
		if !ok {
			return nil, fmt.Errorf("profile: tool %q analyzer %q is not registered", tool.Name, tool.Analyzer)
		}
		explicitAnalyzers[tool.Analyzer] = true
		cl.analyzers = append(cl.analyzers, a)
		cl.autoAdded[tool.Analyzer] = true
	}

	var visit func(name string)
	visit = func(name string) {
		if needCaptures[name] {
			return
		}
		needCaptures[name] = true
		cl.autoAdded[name] = true
		if c, ok := byCapturer[name]; ok {
			for _, dep := range c.Needs() {
				visit(dep)
			}
		}
	}
	for _, a := range cl.analyzers {
		for _, dep := range a.Needs() {
			visit(dep)
		}
	}

	names := make([]string, 0, len(needCaptures))
	for n := range needCaptures {
		names = append(names, n)
	}
	sort.Strings(names)

	emitted := map[string]bool{}
	for len(cl.capturers) < len(names) {
		progress := false
		for _, name := range names {
			if emitted[name] {
				continue
			}
			c, ok := byCapturer[name]
			if !ok {
				return nil, fmt.Errorf("unknown capture %q", name)
			}
			ready := true
			for _, dep := range c.Needs() {
				if needCaptures[dep] && !emitted[dep] {
					ready = false
					break
				}
			}
			if ready {
				cl.capturers = append(cl.capturers, c)
				emitted[name] = true
				progress = true
			}
		}
		if !progress {
			return nil, fmt.Errorf("capture closure has a cycle")
		}
	}
	return cl, nil
}

func (r *Runner) configHash() string {
	b, _ := json.Marshal(r.cfg.Profile)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func writeCaptures(dir string, records map[string]*capture.Record) error {
	names := make([]string, 0, len(records))
	for n := range records {
		names = append(names, n)
	}
	sort.Strings(names)
	return writeAtomicFile(dir, "captures.jsonl", func(w io.Writer) error {
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		for _, n := range names {
			if err := enc.Encode(records[n]); err != nil {
				return err
			}
		}
		return nil
	})
}

func writeObservations(dir string, oo []obs.Observation) error {
	return writeAtomicFile(dir, "observations.jsonl", func(w io.Writer) error {
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		for _, o := range oo {
			if err := enc.Encode(o); err != nil {
				return err
			}
		}
		return nil
	})
}

func writeAtomicFile(dir, name string, write func(io.Writer) error) error {
	f, err := os.CreateTemp(dir, "."+name+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := func(cause error) error {
		cerr := f.Close()
		rerr := os.Remove(tmp)
		return errors.Join(cause, cerr, rerr)
	}
	if err := f.Chmod(0o600); err != nil {
		return cleanup(err)
	}
	if err := write(f); err != nil {
		return cleanup(err)
	}
	if err := f.Sync(); err != nil {
		return cleanup(err)
	}
	if err := f.Close(); err != nil {
		rerr := os.Remove(tmp)
		return errors.Join(err, rerr)
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		rerr := os.Remove(tmp)
		return errors.Join(err, rerr)
	}
	return syncDir(dir)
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

func resolveIdentities(s *scope.Scope) ([]capture.ResolvedIdentity, error) {
	var out []capture.ResolvedIdentity
	for _, id := range s.Identities {
		ri := capture.ResolvedIdentity{
			Name:   id.Name,
			Check:  id.Check,
			Header: map[string]string{},
		}
		for k, ref := range id.Header {
			v, err := scope.ResolveSecret(ref)
			if err != nil {
				return nil, fmt.Errorf("identity %q header %s: %w", id.Name, k, err)
			}
			ri.Header[k] = v
			ri.Secrets = append(ri.Secrets, v)
			for _, tok := range strings.Fields(v) {
				if len(tok) >= scope.MinSecretLength {
					ri.Secrets = append(ri.Secrets, tok)
				}
			}
		}
		out = append(out, ri)
	}
	return out, nil
}

func maskValue(v any, secrets []string) any {
	switch x := v.(type) {
	case string:
		for _, s := range secrets {
			x = strings.ReplaceAll(x, s, "<redacted>")
		}
		return x
	case []any:
		for i := range x {
			x[i] = maskValue(x[i], secrets)
		}
		return x
	case map[string]any:
		for k := range x {
			x[k] = maskValue(x[k], secrets)
		}
		return x
	default:
		return v
	}
}

func observationValueEqual(a, b any) (bool, error) {
	ab, err := json.Marshal(a)
	if err != nil {
		return false, err
	}
	bb, err := json.Marshal(b)
	if err != nil {
		return false, err
	}
	return bytes.Equal(ab, bb), nil
}

// mergeObservations combines observations with the same ID only when their
// values are identical. Differing values are a conflict, not a duplicate.
func mergeObservations(oo []obs.Observation) ([]obs.Observation, error) {
	seen := make(map[string]int, len(oo))
	out := make([]obs.Observation, 0, len(oo))
	for _, o := range oo {
		idx, ok := seen[o.ID]
		if !ok {
			seen[o.ID] = len(out)
			out = append(out, o)
			continue
		}
		eq, err := observationValueEqual(out[idx].Value, o.Value)
		if err != nil {
			return nil, fmt.Errorf("observation %s: %w", o.ID, err)
		}
		if !eq {
			return nil, fmt.Errorf("conflicting observations for ID %s", o.ID)
		}
		out[idx].Evidence = append(out[idx].Evidence, o.Evidence...)
	}
	for i := range out {
		out[i].Evidence = sortAndDedupeEvidence(out[i].Evidence)
	}
	return out, nil
}

func dedupeObservations(oo []obs.Observation) ([]obs.Observation, error) {
	if len(oo) < 2 {
		return oo, nil
	}
	out := make([]obs.Observation, 0, len(oo))
	for _, o := range oo {
		if len(out) > 0 && out[len(out)-1].ID == o.ID {
			last := &out[len(out)-1]
			eq, err := observationValueEqual(last.Value, o.Value)
			if err != nil {
				return nil, fmt.Errorf("observation %s: %w", o.ID, err)
			}
			if !eq {
				return nil, fmt.Errorf("conflicting observations for ID %s", o.ID)
			}
			last.Evidence = append(last.Evidence, o.Evidence...)
			continue
		}
		out = append(out, o)
	}
	for i := range out {
		out[i].Evidence = sortAndDedupeEvidence(out[i].Evidence)
	}
	return out, nil
}

func sortAndDedupeEvidence(ev []obs.Evidence) []obs.Evidence {
	if len(ev) < 2 {
		return ev
	}
	sort.SliceStable(ev, func(i, j int) bool {
		if ev[i].Artifact != ev[j].Artifact {
			return ev[i].Artifact < ev[j].Artifact
		}
		return ev[i].Locator < ev[j].Locator
	})
	out := ev[:1]
	for i := 1; i < len(ev); i++ {
		if ev[i].Artifact == out[len(out)-1].Artifact &&
			ev[i].Locator == out[len(out)-1].Locator {
			continue
		}
		out = append(out, ev[i])
	}
	return out
}
