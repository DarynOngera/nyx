package runner

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"time"

	"nyx/internal/analyze"
	"nyx/internal/artifact"
	"nyx/internal/capture"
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
	if err := os.MkdirAll(r.cfg.RunDir, 0o700); err != nil {
		return nil, 1, err
	}
	store := artifact.New(r.cfg.RunDir)

	cl, err := r.resolveClosure()
	policy, err := netbound.NewPolicy(r.cfg.Scope.AllowedNets)
	if err != nil {
		return nil, 3, err
	}

	// --- capture phase ---
	captureResults := map[string]manifest.StageResult{}
	records := map[string]*capture.Record{}
	var targetIdentity string

	for _, c := range cl.capturers {
		rec, err := c.Capture(ctx, capture.Input{
			Target:  r.cfg.Target,
			Scope:   r.cfg.Scope,
			Policy:  policy,
			Store:   store,
			Records: records,
		})
		if err != nil {
			captureResults[c.Name()] = manifest.StageResult{
				Stage: c.Name(), Kind: manifest.KindCapture,
				Status: manifest.Failed, Reason: err.Error(),
				Determinism: manifest.Determinism(c.Determinism()),
			}
			continue
		}
		records[c.Name()] = rec
		captureResults[c.Name()] = manifest.StageResult{
			Stage: c.Name(), Kind: manifest.KindCapture,
			Status:      manifest.Complete,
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

	if err := writeCaptures(r.cfg.RunDir, records); err != nil {
		return nil, 1, err
	}

	// --- analyze phase ---
	analyzeResults := map[string]manifest.StageResult{}
	var allObs []obs.Observation

	for _, a := range cl.analyzers {
		depOK, depReason := true, ""
		for _, dep := range a.Needs() {
			if res, ok := captureResults[dep]; !ok || res.Status != manifest.Complete {
				depOK = false
				depReason = fmt.Sprintf("dependency %s not complete", dep)
				break
			}
		}
		if !depOK {
			analyzeResults[a.Name()] = manifest.StageResult{
				Stage: a.Name(), Kind: manifest.KindAnalyzer,
				Status: manifest.Skipped, Reason: depReason,
				Determinism:    manifest.Determinism(a.Determinism()),
				RuleSetVersion: a.RuleSetVersion(),
			}
			continue
		}

		workerObs, status, reason := r.runAnalyzer(ctx, a.Name())
		analyzeResults[a.Name()] = manifest.StageResult{
			Stage: a.Name(), Kind: manifest.KindAnalyzer,
			Status: status, Reason: reason,
			Determinism:    manifest.Determinism(a.Determinism()),
			RuleSetVersion: a.RuleSetVersion(),
		}
		allObs = append(allObs, workerObs...)
	}

	obs.Sort(allObs)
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

	if err := writeObservations(r.cfg.RunDir, allObs); err != nil {
		return nil, 1, err
	}

	// --- manifest last ---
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
		line, err := reader.ReadBytes('\n')
		total += len(line)
		if total > maxBytes {
			cmd.Process.Kill()
			cmd.Wait()
			return nil, manifest.Failed, "worker stdout overflow"
		}
		if len(line) > 0 {
			var o obs.Observation
			if err := json.Unmarshal(line, &o); err != nil {
				cmd.Process.Kill()
				cmd.Wait()
				return nil, manifest.Failed, "invalid json: " + err.Error()
			}
			out = append(out, o)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			cmd.Process.Kill()
			cmd.Wait()
			return nil, manifest.Failed, err.Error()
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

	cl := &closure{autoAdded: map[string]bool{}}
	needCaptures := map[string]bool{}

	for _, name := range r.cfg.Profile.Analyze {
		a, ok := byAnalyzer[name]
		if !ok {
			return nil, fmt.Errorf("profile: unknown analyzer %q", name)
		}
		cl.analyzers = append(cl.analyzers, a)
	}

	// Recursive closure of captures.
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

	// Topological order over the capture set.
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

	f, err := os.Create(filepath.Join(dir, "captures.jsonl"))
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetEscapeHTML(false)
	for _, n := range names {
		if err := enc.Encode(records[n]); err != nil {
			return err
		}
	}
	return nil
}

func writeObservations(dir string, oo []obs.Observation) error {
	f, err := os.Create(filepath.Join(dir, "observations.jsonl"))
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetEscapeHTML(false)
	for _, o := range oo {
		if err := enc.Encode(o); err != nil {
			return err
		}
	}
	return nil
}
