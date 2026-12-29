package toolout

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// ---- capa ----------------------------------------------------------------

type CapaRule struct {
	Name      string
	Namespace string
	Attack    []string
	MBC       []string
	Index     int
}

func ParseCapa(data []byte) ([]CapaRule, error) {
	var top struct {
		Rules *map[string]json.RawMessage `json:"rules"`
	}
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, fmt.Errorf("capa output: invalid JSON")
	}
	if top.Rules == nil {
		return nil, fmt.Errorf("capa output: missing rules")
	}
	if len(*top.Rules) > 2000 {
		return nil, fmt.Errorf("capa output exceeds 2000 rules")
	}
	names := make([]string, 0, len(*top.Rules))
	for name := range *top.Rules {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]CapaRule, 0, len(names))
	for _, key := range names {
		raw := (*top.Rules)[key]
		var entry struct {
			Meta map[string]json.RawMessage `json:"meta"`
		}
		if err := json.Unmarshal(raw, &entry); err != nil {
			return nil, fmt.Errorf("capa output: invalid rule %q", key)
		}
		name := strings.TrimSpace(key)
		if v, ok := rawStringField(entry.Meta, "name"); ok && v != "" {
			name = v
		}
		if name == "" {
			return nil, fmt.Errorf("capa output: rule without name")
		}
		ns, _ := rawStringField(entry.Meta, "namespace")
		attack := rawStringList(entry.Meta["attack"], 64)
		if len(attack) == 0 {
			attack = rawStringList(entry.Meta["att&ck"], 64)
		}
		out = append(out, CapaRule{
			Name:      name,
			Namespace: ns,
			Attack:    attack,
			MBC:       rawStringList(entry.Meta["mbc"], 64),
			Index:     len(out) + 1,
		})
	}
	return out, nil
}

func rawStringField(m map[string]json.RawMessage, key string) (string, bool) {
	raw, ok := m[key]
	if !ok {
		return "", false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	return strings.TrimSpace(s), true
}

func rawStringList(raw json.RawMessage, max int) []string {
	if len(raw) == 0 {
		return nil
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return boundedList([]string{single}, max, 256)
	}
	var ss []string
	if err := json.Unmarshal(raw, &ss); err == nil {
		return boundedList(ss, max, 256)
	}
	var anyList []any
	if err := json.Unmarshal(raw, &anyList); err != nil {
		return nil
	}
	var out []string
	for _, item := range anyList {
		if len(out) >= max {
			break
		}
		if s, ok := item.(string); ok {
			out = append(out, s)
			continue
		}
		if m, ok := item.(map[string]any); ok {
			for _, key := range []string{"id", "technique", "name"} {
				if s, ok := m[key].(string); ok && s != "" {
					out = append(out, s)
					break
				}
			}
		}
	}
	return boundedList(out, max, 256)
}

// ---- YARA-X --------------------------------------------------------------

type YaraMatch struct {
	RuleID    string
	Namespace string
	Tags      []string
	Index     int
}

type yaraRaw struct {
	RuleID     string   `json:"rule_id"`
	Rule       string   `json:"rule"`
	Identifier string   `json:"identifier"`
	Namespace  string   `json:"namespace"`
	Tags       []string `json:"tags"`
}

func ParseYaraX(data []byte) ([]YaraMatch, error) {
	trim := bytes.TrimSpace(data)
	if len(trim) == 0 {
		return nil, fmt.Errorf("yara-x output is empty")
	}
	var raw []yaraRaw
	if trim[0] == '[' {
		if err := json.Unmarshal(trim, &raw); err != nil {
			return nil, fmt.Errorf("yara-x output: invalid JSON")
		}
	} else if trim[0] == '{' {
		var wrapper struct {
			Matches *[]yaraRaw `json:"matches"`
		}
		if err := json.Unmarshal(trim, &wrapper); err == nil && wrapper.Matches != nil {
			raw = *wrapper.Matches
		} else {
			var single yaraRaw
			if err := json.Unmarshal(trim, &single); err == nil && (single.RuleID != "" || single.Rule != "" || single.Identifier != "") {
				raw = []yaraRaw{single}
			} else {
				sc := bufio.NewScanner(bytes.NewReader(trim))
				sc.Buffer(make([]byte, 64*1024), maxToolLine)
				for sc.Scan() {
					line := bytes.TrimSpace(sc.Bytes())
					if len(line) == 0 {
						continue
					}
					if len(raw) >= maxToolRows {
						return nil, fmt.Errorf("yara-x output exceeds %d rows", maxToolRows)
					}
					var row yaraRaw
					if err := json.Unmarshal(line, &row); err != nil {
						return nil, fmt.Errorf("yara-x output: invalid JSON")
					}
					raw = append(raw, row)
				}
				if err := sc.Err(); err != nil {
					return nil, fmt.Errorf("yara-x output: %w", err)
				}
			}
		}
	} else {
		return nil, fmt.Errorf("yara-x output: invalid JSON")
	}
	if len(raw) > maxToolRows {
		return nil, fmt.Errorf("yara-x output exceeds %d rows", maxToolRows)
	}
	type key struct{ rule, ns string }
	merged := map[key]map[string]bool{}
	for _, r := range raw {
		rule := r.RuleID
		if rule == "" {
			rule = r.Rule
		}
		if rule == "" {
			rule = r.Identifier
		}
		rule = strings.TrimSpace(strings.ToValidUTF8(rule, "\uFFFD"))
		if rule == "" {
			return nil, fmt.Errorf("yara-x output: match without rule id")
		}
		if len(rule) > maxToolNameLen {
			rule = rule[:maxToolNameLen]
			rule = strings.ToValidUTF8(rule, "")
		}
		k := key{rule: rule, ns: strings.TrimSpace(r.Namespace)}
		tags := merged[k]
		if tags == nil {
			tags = map[string]bool{}
			merged[k] = tags
		}
		for _, t := range r.Tags {
			t = strings.TrimSpace(t)
			if t != "" && len(t) <= 128 {
				tags[t] = true
			}
		}
	}
	keys := make([]key, 0, len(merged))
	for k := range merged {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].rule != keys[j].rule {
			return keys[i].rule < keys[j].rule
		}
		return keys[i].ns < keys[j].ns
	})
	out := make([]YaraMatch, 0, len(keys))
	for _, k := range keys {
		var tags []string
		for t := range merged[k] {
			tags = append(tags, t)
		}
		sort.Strings(tags)
		if len(tags) > 32 {
			tags = tags[:32]
		}
		out = append(out, YaraMatch{RuleID: k.rule, Namespace: k.ns, Tags: tags, Index: len(out) + 1})
	}
	return out, nil
}

// ---- FLOSS ---------------------------------------------------------------

type FlossCategory struct {
	Name    string
	Count   int
	Strings []string
	Locator string
}

func flossCategoryName(raw string) string {
	switch raw {
	case "static_strings", "static":
		return "static"
	case "stack_strings", "stack":
		return "stack"
	case "tight_strings", "tight":
		return "tight"
	case "decoded_strings", "decoded":
		return "decoded"
	case "language_strings", "language":
		return "language"
	case "language_strings_missed", "language_missed":
		return "language_missed"
	default:
		return strings.TrimSpace(strings.TrimSuffix(raw, "_strings"))
	}
}

func ParseFLOSS(data []byte) ([]FlossCategory, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil || top == nil {
		return nil, fmt.Errorf("floss output: invalid JSON")
	}
	rawCats := map[string]json.RawMessage{}
	if raw, ok := top["strings"]; ok && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		var nested map[string]json.RawMessage
		if err := json.Unmarshal(raw, &nested); err != nil {
			return nil, fmt.Errorf("floss output: invalid strings section")
		}
		for n, v := range nested {
			rawCats[n] = v
		}
	}
	for _, name := range []string{
		"static_strings", "stack_strings", "tight_strings", "decoded_strings",
		"language_strings", "language_strings_missed",
	} {
		if raw, ok := top[name]; ok {
			rawCats[name] = raw
		}
	}
	rawNames := make([]string, 0, len(rawCats))
	for n := range rawCats {
		rawNames = append(rawNames, n)
	}
	sort.Strings(rawNames)
	byName := map[string]map[string]bool{}
	for _, rawName := range rawNames {
		catName := flossCategoryName(rawName)
		if catName == "" {
			continue
		}
		set, ok := byName[catName]
		if !ok {
			if len(byName) >= 16 {
				continue
			}
			set = map[string]bool{}
			byName[catName] = set
		}
		raw := rawCats[rawName]
		var items []struct {
			String string `json:"string"`
		}
		var values []string
		if err := json.Unmarshal(raw, &items); err == nil {
			for i, it := range items {
				if i >= 5000 {
					break
				}
				if s := strings.TrimSpace(it.String); s != "" {
					values = append(values, s)
				}
			}
		} else if err := json.Unmarshal(raw, &values); err != nil {
			return nil, fmt.Errorf("floss output: invalid category %q", rawName)
		}
		if len(values) > 5000 {
			values = values[:5000]
		}
		for _, s := range values {
			if len(set) >= 5000 {
				break
			}
			s = strings.ToValidUTF8(s, "\uFFFD")
			if len(s) > 256 {
				s = s[:256]
				s = strings.ToValidUTF8(s, "")
			}
			s = strings.TrimSpace(s)
			if s != "" {
				set[s] = true
			}
		}
	}
	names := make([]string, 0, len(byName))
	for n := range byName {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]FlossCategory, 0, len(names))
	for ci, name := range names {
		unique := byName[name]
		all := make([]string, 0, len(unique))
		for s := range unique {
			all = append(all, s)
		}
		sort.Strings(all)
		emitted := all
		if len(emitted) > 256 {
			emitted = emitted[:256]
		}
		out = append(out, FlossCategory{
			Name:    name,
			Count:   len(all),
			Strings: emitted,
			Locator: fmt.Sprintf("json:strings[%d]", ci),
		})
	}
	return out, nil
}

// ---- gitleaks ------------------------------------------------------------

type GitleaksFinding struct {
	RuleID    string
	File      string
	StartLine int
	EndLine   int
	Tags      []string
	Index     int
}

func ParseGitleaks(data []byte) ([]GitleaksFinding, error) {
	trim := bytes.TrimSpace(data)
	if len(trim) == 0 {
		return nil, fmt.Errorf("gitleaks output is empty")
	}
	var raw []struct {
		RuleID    string   `json:"RuleID"`
		File      string   `json:"File"`
		StartLine int      `json:"StartLine"`
		EndLine   int      `json:"EndLine"`
		Tags      []string `json:"Tags"`
	}
	if err := json.Unmarshal(trim, &raw); err != nil {
		// Accept wrapped output if a future gitleaks version adds an envelope.
		var wrapper struct {
			Findings *[]struct {
				RuleID    string   `json:"RuleID"`
				File      string   `json:"File"`
				StartLine int      `json:"StartLine"`
				EndLine   int      `json:"EndLine"`
				Tags      []string `json:"Tags"`
			} `json:"findings"`
		}
		if werr := json.Unmarshal(trim, &wrapper); werr != nil || wrapper.Findings == nil {
			return nil, fmt.Errorf("gitleaks output: invalid JSON")
		}
		for _, r := range *wrapper.Findings {
			raw = append(raw, struct {
				RuleID    string   `json:"RuleID"`
				File      string   `json:"File"`
				StartLine int      `json:"StartLine"`
				EndLine   int      `json:"EndLine"`
				Tags      []string `json:"Tags"`
			}{r.RuleID, r.File, r.StartLine, r.EndLine, r.Tags})
		}
	}
	if len(raw) > maxToolRows {
		return nil, fmt.Errorf("gitleaks output exceeds %d findings", maxToolRows)
	}
	out := make([]GitleaksFinding, 0, len(raw))
	for i, r := range raw {
		if strings.TrimSpace(r.RuleID) == "" {
			return nil, fmt.Errorf("gitleaks output item %d: missing RuleID", i+1)
		}
		out = append(out, GitleaksFinding{
			RuleID: r.RuleID, File: r.File,
			StartLine: r.StartLine, EndLine: r.EndLine,
			Tags: boundedList(r.Tags, 32, 128), Index: i + 1,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		if out[i].StartLine != out[j].StartLine {
			return out[i].StartLine < out[j].StartLine
		}
		return out[i].RuleID < out[j].RuleID
	})
	return out, nil
}

// ---- syft ----------------------------------------------------------------

type SyftPackage struct {
	Name     string
	Version  string
	Type     string
	PURL     string
	Licenses []string
	Index    int
}

func ParseSyft(data []byte) ([]SyftPackage, error) {
	var top struct {
		Artifacts *[]struct {
			Name     string          `json:"name"`
			Version  string          `json:"version"`
			Type     string          `json:"type"`
			PURL     string          `json:"purl"`
			Licenses json.RawMessage `json:"licenses"`
		} `json:"artifacts"`
	}
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, fmt.Errorf("syft output: invalid JSON")
	}
	if top.Artifacts == nil {
		return nil, fmt.Errorf("syft output: missing artifacts")
	}
	if len(*top.Artifacts) > maxToolRows {
		return nil, fmt.Errorf("syft output exceeds %d artifacts", maxToolRows)
	}
	type key struct{ name, version, typ, purl string }
	seen := map[key]bool{}
	var out []SyftPackage
	for i, a := range *top.Artifacts {
		name := strings.TrimSpace(a.Name)
		if name == "" {
			return nil, fmt.Errorf("syft output artifact %d: missing name", i+1)
		}
		k := key{name, strings.TrimSpace(a.Version), strings.TrimSpace(a.Type), strings.TrimSpace(a.PURL)}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, SyftPackage{
			Name: k.name, Version: k.version, Type: k.typ, PURL: k.purl,
			Licenses: parseSyftLicenses(a.Licenses), Index: i + 1,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		if out[i].Version != out[j].Version {
			return out[i].Version < out[j].Version
		}
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		return out[i].PURL < out[j].PURL
	})
	return out, nil
}

func parseSyftLicenses(raw json.RawMessage) []string {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil
	}
	var objs []struct {
		Value string `json:"value"`
		SPDX  string `json:"spdxExpression"`
	}
	if err := json.Unmarshal(raw, &objs); err == nil {
		var vals []string
		for _, o := range objs {
			if o.SPDX != "" {
				vals = append(vals, o.SPDX)
			} else if o.Value != "" {
				vals = append(vals, o.Value)
			}
		}
		return boundedList(vals, 32, 256)
	}
	var ss []string
	if err := json.Unmarshal(raw, &ss); err == nil {
		return boundedList(ss, 32, 256)
	}
	return nil
}

// ---- grype ---------------------------------------------------------------

type GrypeFinding struct {
	Package         string
	Version         string
	PackageType     string
	PURL            string
	VulnerabilityID string
	Namespace       string
	FixVersions     []string
	Index           int
}

func ParseGrype(data []byte) ([]GrypeFinding, error) {
	var top struct {
		Matches *[]struct {
			Vulnerability struct {
				ID        string `json:"id"`
				Namespace string `json:"namespace"`
				Fix       struct {
					Versions []string `json:"versions"`
				} `json:"fix"`
			} `json:"vulnerability"`
			Artifact struct {
				Name    string `json:"name"`
				Version string `json:"version"`
				Type    string `json:"type"`
				PURL    string `json:"purl"`
			} `json:"artifact"`
		} `json:"matches"`
	}
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, fmt.Errorf("grype output: invalid JSON")
	}
	if top.Matches == nil {
		return nil, fmt.Errorf("grype output: missing matches")
	}
	if len(*top.Matches) > maxToolRows {
		return nil, fmt.Errorf("grype output exceeds %d matches", maxToolRows)
	}
	seen := map[string]bool{}
	var out []GrypeFinding
	for i, m := range *top.Matches {
		pkg := strings.TrimSpace(m.Artifact.Name)
		vid := strings.TrimSpace(m.Vulnerability.ID)
		if pkg == "" || vid == "" {
			return nil, fmt.Errorf("grype output match %d: missing artifact name or vulnerability id", i+1)
		}
		key := pkg + "\x00" + m.Artifact.Version + "\x00" + m.Artifact.Type + "\x00" + vid + "\x00" + m.Vulnerability.Namespace
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, GrypeFinding{
			Package: pkg, Version: strings.TrimSpace(m.Artifact.Version),
			PackageType:     strings.TrimSpace(m.Artifact.Type),
			PURL:            strings.TrimSpace(m.Artifact.PURL),
			VulnerabilityID: vid,
			Namespace:       strings.TrimSpace(m.Vulnerability.Namespace),
			FixVersions:     boundedList(m.Vulnerability.Fix.Versions, 32, 128),
			Index:           i + 1,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Package != out[j].Package {
			return out[i].Package < out[j].Package
		}
		if out[i].Version != out[j].Version {
			return out[i].Version < out[j].Version
		}
		if out[i].VulnerabilityID != out[j].VulnerabilityID {
			return out[i].VulnerabilityID < out[j].VulnerabilityID
		}
		return out[i].Namespace < out[j].Namespace
	})
	return out, nil
}

// ---- OSV-Scanner ---------------------------------------------------------

type OsvFinding struct {
	Package   string
	Version   string
	Ecosystem string
	ID        string
	Aliases   []string
	Locator   string
}

func ParseOSV(data []byte) ([]OsvFinding, error) {
	var top struct {
		Results *[]struct {
			Source struct {
				Path string `json:"path"`
			} `json:"source"`
			Packages []struct {
				Package struct {
					Name      string `json:"name"`
					Version   string `json:"version"`
					Ecosystem string `json:"ecosystem"`
				} `json:"package"`
				Vulnerabilities []struct {
					ID      string   `json:"id"`
					Aliases []string `json:"aliases"`
				} `json:"vulnerabilities"`
			} `json:"packages"`
		} `json:"results"`
	}
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, fmt.Errorf("osv output: invalid JSON")
	}
	if top.Results == nil {
		return nil, fmt.Errorf("osv output: missing results")
	}
	var out []OsvFinding
	for ri, res := range *top.Results {
		for pi, pkg := range res.Packages {
			name := strings.TrimSpace(pkg.Package.Name)
			if name == "" {
				return nil, fmt.Errorf("osv output: package missing name")
			}
			for vi, v := range pkg.Vulnerabilities {
				if len(out) >= maxToolRows {
					return nil, fmt.Errorf("osv output exceeds %d findings", maxToolRows)
				}
				id := strings.TrimSpace(v.ID)
				if id == "" {
					return nil, fmt.Errorf("osv output: vulnerability missing id")
				}
				out = append(out, OsvFinding{
					Package:   name,
					Version:   strings.TrimSpace(pkg.Package.Version),
					Ecosystem: strings.TrimSpace(pkg.Package.Ecosystem),
					ID:        id,
					Aliases:   boundedList(v.Aliases, 32, 128),
					Locator:   fmt.Sprintf("json:results[%d].packages[%d].vulnerabilities[%d]", ri, pi, vi),
				})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Package != out[j].Package {
			return out[i].Package < out[j].Package
		}
		if out[i].Version != out[j].Version {
			return out[i].Version < out[j].Version
		}
		if out[i].Ecosystem != out[j].Ecosystem {
			return out[i].Ecosystem < out[j].Ecosystem
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}
