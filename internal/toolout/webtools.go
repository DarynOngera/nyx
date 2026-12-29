package toolout

import (
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"
)

const (
	maxToolRows     = 10000
	maxToolLine     = 1 << 20
	maxToolNameLen  = 512
	maxExtraResults = 128
)

// ---- WhatWeb -------------------------------------------------------------

type WhatWebRow struct {
	Target  string
	Status  int
	Plugins []string
	Index   int
}

type whatWebRaw struct {
	Target     string                     `json:"target"`
	URL        string                     `json:"url"`
	HTTPStatus int                        `json:"http_status"`
	Status     int                        `json:"status"`
	Plugins    map[string]json.RawMessage `json:"plugins"`
}

func decodeWhatWebRow(raw whatWebRaw, idx int) (WhatWebRow, error) {
	target := raw.Target
	if target == "" {
		target = raw.URL
	}
	status := raw.HTTPStatus
	if status == 0 {
		status = raw.Status
	}
	if target == "" {
		return WhatWebRow{}, fmt.Errorf("whatweb output item %d: missing target", idx)
	}
	plugins := make([]string, 0, len(raw.Plugins))
	for name := range raw.Plugins {
		if name == "" {
			continue
		}
		if len(plugins) >= 128 {
			break
		}
		plugins = append(plugins, name)
	}
	sort.Strings(plugins)
	return WhatWebRow{Target: target, Status: status, Plugins: plugins, Index: idx}, nil
}

// ParseWhatWeb parses WhatWeb --log-json output, accepting either a JSON array
// or one JSON object per line.
func ParseWhatWeb(data []byte) ([]WhatWebRow, error) {
	trim := bytes.TrimSpace(data)
	if len(trim) == 0 {
		return nil, fmt.Errorf("whatweb output is empty")
	}
	if trim[0] == '[' {
		var raw []whatWebRaw
		if err := json.Unmarshal(trim, &raw); err != nil {
			return nil, fmt.Errorf("whatweb output: invalid JSON")
		}
		if len(raw) > maxToolRows {
			return nil, fmt.Errorf("whatweb output exceeds %d rows", maxToolRows)
		}
		out := make([]WhatWebRow, 0, len(raw))
		for i, item := range raw {
			row, err := decodeWhatWebRow(item, i+1)
			if err != nil {
				return nil, err
			}
			out = append(out, row)
		}
		return out, nil
	}
	sc := bufio.NewScanner(bytes.NewReader(trim))
	sc.Buffer(make([]byte, 64*1024), maxToolLine)
	var out []WhatWebRow
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		if len(out) >= maxToolRows {
			return nil, fmt.Errorf("whatweb output exceeds %d rows", maxToolRows)
		}
		var raw whatWebRaw
		if err := json.Unmarshal(line, &raw); err != nil {
			return nil, fmt.Errorf("whatweb output line %d: invalid JSON", lineNo)
		}
		row, err := decodeWhatWebRow(raw, lineNo)
		if err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("whatweb output: %w", err)
	}
	return out, nil
}

// ---- SSLyze --------------------------------------------------------------

type SSLyzeTLS struct {
	Connectivity string
	Protocols    []string
	Ciphers      []string
	Certificate  map[string]string
}

type sslyzeDoc struct {
	Results []struct {
		ConnectivityStatus string          `json:"connectivity_status"`
		ConnectivityError  string          `json:"connectivity_error"`
		ScanResult         json.RawMessage `json:"scan_result"`
	} `json:"server_scan_results"`
}

var sslyzeProtocols = []struct {
	Command string
	Name    string
}{
	{"ssl_2_0_cipher_suites", "SSLv2"},
	{"ssl_3_0_cipher_suites", "SSLv3"},
	{"tls_1_0_cipher_suites", "TLSv1"},
	{"tls_1_1_cipher_suites", "TLSv1.1"},
	{"tls_1_2_cipher_suites", "TLSv1.2"},
	{"tls_1_3_cipher_suites", "TLSv1.3"},
}

func ParseSSLyze(data []byte) (*SSLyzeTLS, error) {
	var doc sslyzeDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("sslyze output: invalid JSON")
	}
	if len(doc.Results) == 0 {
		return nil, fmt.Errorf("sslyze output: no server_scan_results")
	}
	first := doc.Results[0]
	res := &SSLyzeTLS{Certificate: map[string]string{}}
	if s, ok := scalarString(first.ConnectivityStatus); ok {
		res.Connectivity = s
	} else if s, ok := scalarString(first.ConnectivityError); ok {
		res.Connectivity = s
	}
	var scan map[string]json.RawMessage
	if len(first.ScanResult) > 0 {
		if err := json.Unmarshal(first.ScanResult, &scan); err != nil {
			return nil, fmt.Errorf("sslyze output: invalid scan_result")
		}
	}
	commands := scan
	if raw, ok := scan["commands_results"]; ok {
		commands = map[string]json.RawMessage{}
		if err := json.Unmarshal(raw, &commands); err != nil {
			return nil, fmt.Errorf("sslyze output: invalid commands_results")
		}
	}
	protoSet := map[string]bool{}
	cipherSet := map[string]bool{}
	for _, p := range sslyzeProtocols {
		raw, ok := commands[p.Command]
		if !ok {
			continue
		}
		var cmd struct {
			Result *struct {
				AcceptedCipherSuites []struct {
					CipherSuite struct {
						Name string `json:"name"`
					} `json:"cipher_suite"`
				} `json:"accepted_cipher_suites"`
			} `json:"result"`
		}
		if err := json.Unmarshal(raw, &cmd); err != nil || cmd.Result == nil {
			continue
		}
		if len(cmd.Result.AcceptedCipherSuites) == 0 {
			continue
		}
		protoSet[p.Name] = true
		for _, c := range cmd.Result.AcceptedCipherSuites {
			if len(cipherSet) >= 256 {
				break
			}
			if n := strings.TrimSpace(c.CipherSuite.Name); n != "" {
				cipherSet[n] = true
			}
		}
	}
	if raw, ok := commands["certificate_info"]; ok {
		var cmd struct {
			Result *struct {
				CertificateDeployments []struct {
					ReceivedCertificateChain []map[string]any `json:"received_certificate_chain"`
				} `json:"certificate_deployments"`
			} `json:"result"`
		}
		if err := json.Unmarshal(raw, &cmd); err == nil && cmd.Result != nil &&
			len(cmd.Result.CertificateDeployments) > 0 &&
			len(cmd.Result.CertificateDeployments[0].ReceivedCertificateChain) > 0 {
			leaf := cmd.Result.CertificateDeployments[0].ReceivedCertificateChain[0]
			for _, key := range []string{
				"subject", "issuer", "serial_number", "not_valid_before",
				"not_valid_after", "signature_hash_algorithm",
			} {
				if v, ok := leaf[key]; ok {
					if s, ok := scalarString(v); ok && s != "" {
						res.Certificate[key] = s
					}
				}
			}
		}
	}
	for p := range protoSet {
		res.Protocols = append(res.Protocols, p)
	}
	for c := range cipherSet {
		res.Ciphers = append(res.Ciphers, c)
	}
	sort.Strings(res.Protocols)
	sort.Strings(res.Ciphers)
	return res, nil
}

// ---- Katana --------------------------------------------------------------

type KatanaRow struct {
	URL         string
	Method      string
	Path        string
	StatusCode  int
	ContentType string
	Line        int
}

type katanaRaw struct {
	URL         string `json:"url"`
	Endpoint    string `json:"endpoint"`
	Method      string `json:"method"`
	StatusCode  int    `json:"status_code"`
	ContentType string `json:"content_type"`
	Request     struct {
		Method   string `json:"method"`
		Endpoint string `json:"endpoint"`
		URL      string `json:"url"`
	} `json:"request"`
	Response struct {
		StatusCode  int    `json:"status_code"`
		ContentType string `json:"content_type"`
	} `json:"response"`
}

func ParseKatana(data []byte) ([]KatanaRow, error) {
	trim := bytes.TrimSpace(data)
	if len(trim) == 0 {
		return nil, fmt.Errorf("katana output is empty")
	}
	sc := bufio.NewScanner(bytes.NewReader(trim))
	sc.Buffer(make([]byte, 64*1024), maxToolLine)
	var out []KatanaRow
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		if len(out) >= maxToolRows {
			return nil, fmt.Errorf("katana output exceeds %d rows", maxToolRows)
		}
		var raw katanaRaw
		if err := json.Unmarshal(line, &raw); err != nil {
			return nil, fmt.Errorf("katana output line %d: invalid JSON", lineNo)
		}
		rawURL := raw.URL
		if rawURL == "" {
			rawURL = raw.Request.URL
		}
		if rawURL == "" {
			rawURL = raw.Endpoint
		}
		if rawURL == "" {
			rawURL = raw.Request.Endpoint
		}
		if rawURL == "" {
			return nil, fmt.Errorf("katana output line %d: missing url", lineNo)
		}
		method := raw.Request.Method
		if method == "" {
			method = raw.Method
		}
		statusCode := raw.Response.StatusCode
		if statusCode == 0 {
			statusCode = raw.StatusCode
		}
		contentType := raw.Response.ContentType
		if contentType == "" {
			contentType = raw.ContentType
		}
		row := KatanaRow{
			URL: rawURL, Method: method,
			StatusCode:  statusCode,
			ContentType: contentType,
			Line:        lineNo,
		}
		if u, err := url.Parse(rawURL); err == nil && u.Host != "" {
			row.Path = u.RequestURI()
		} else if strings.HasPrefix(rawURL, "/") {
			row.Path = rawURL
		}
		if row.Path == "" {
			row.Path = "/"
		}
		out = append(out, row)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("katana output: %w", err)
	}
	return out, nil
}

// ---- ffuf ----------------------------------------------------------------

type FFUFMatch struct {
	Path             string
	StatusCode       int
	Length           int
	Words            int
	Lines            int
	ContentType      string
	RedirectLocation string
	Index            int
}

func ParseFFUF(data []byte) ([]FFUFMatch, error) {
	var doc struct {
		Results *[]struct {
			Input            map[string]string `json:"input"`
			Status           int               `json:"status"`
			Length           int               `json:"length"`
			Words            int               `json:"words"`
			Lines            int               `json:"lines"`
			ContentType      string            `json:"content_type"`
			RedirectLocation string            `json:"redirectlocation"`
			URL              string            `json:"url"`
		} `json:"results"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("ffuf output: invalid JSON")
	}
	if doc.Results == nil {
		return nil, fmt.Errorf("ffuf output: missing results")
	}
	if len(*doc.Results) > maxToolRows {
		return nil, fmt.Errorf("ffuf output exceeds %d results", maxToolRows)
	}
	out := make([]FFUFMatch, 0, len(*doc.Results))
	for i, r := range *doc.Results {
		path := ""
		if r.URL != "" {
			if u, err := url.Parse(r.URL); err == nil && u.Host != "" {
				path = u.RequestURI()
			}
		}
		if path == "" {
			if fuzz := r.Input["FUZZ"]; fuzz != "" {
				if strings.HasPrefix(fuzz, "/") {
					path = fuzz
				} else {
					path = "/" + fuzz
				}
			}
		}
		if path == "" {
			path = "/"
		}
		out = append(out, FFUFMatch{
			Path: path, StatusCode: r.Status, Length: r.Length, Words: r.Words,
			Lines: r.Lines, ContentType: r.ContentType,
			RedirectLocation: r.RedirectLocation, Index: i + 1,
		})
	}
	return out, nil
}

// ---- Schemathesis --------------------------------------------------------

type SchemathesisCase struct {
	Name    string
	Class   string
	Outcome string
	Index   int
}

func ParseSchemathesis(data []byte) ([]SchemathesisCase, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	var out []SchemathesisCase
	sawRoot := false
	inCase := false
	var current SchemathesisCase
	caseCount := 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("schemathesis output: invalid XML")
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if !sawRoot {
				sawRoot = true
				switch t.Name.Local {
				case "testsuites", "testsuite", "testcases":
				default:
					return nil, fmt.Errorf("schemathesis output: unexpected root element %q", t.Name.Local)
				}
			}
			if !inCase && t.Name.Local == "testcase" {
				caseCount++
				if caseCount > maxToolRows {
					return nil, fmt.Errorf("schemathesis output exceeds %d testcases", maxToolRows)
				}
				current = SchemathesisCase{Outcome: "passed", Index: caseCount}
				for _, a := range t.Attr {
					switch a.Name.Local {
					case "name":
						current.Name = a.Value
					case "classname":
						current.Class = a.Value
					}
				}
				if current.Name == "" {
					return nil, fmt.Errorf("schemathesis output: testcase %d missing name", caseCount)
				}
				inCase = true
				continue
			}
			if inCase {
				switch t.Name.Local {
				case "failure":
					current.Outcome = "failed"
				case "error":
					current.Outcome = "error"
				case "skipped":
					if current.Outcome == "passed" {
						current.Outcome = "skipped"
					}
				}
			}
		case xml.EndElement:
			if inCase && t.Name.Local == "testcase" {
				out = append(out, current)
				inCase = false
			}
		}
	}
	if !sawRoot {
		return nil, fmt.Errorf("schemathesis output is empty")
	}
	return out, nil
}

// ---- Nuclei --------------------------------------------------------------

type NucleiMatch struct {
	TemplateID string
	Matcher    string
	Type       string
	MatchedAt  string
	Path       string
	Extracted  []string
	Line       int
}

func ParseNuclei(data []byte) ([]NucleiMatch, error) {
	trim := bytes.TrimSpace(data)
	if len(trim) == 0 {
		return nil, fmt.Errorf("nuclei output is empty")
	}
	sc := bufio.NewScanner(bytes.NewReader(trim))
	sc.Buffer(make([]byte, 64*1024), maxToolLine)
	var out []NucleiMatch
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		if len(out) >= maxToolRows {
			return nil, fmt.Errorf("nuclei output exceeds %d rows", maxToolRows)
		}
		var raw struct {
			TemplateID       string   `json:"template-id"`
			TemplateIDAlt    string   `json:"templateID"`
			MatcherName      string   `json:"matcher-name"`
			Type             string   `json:"type"`
			MatchedAt        string   `json:"matched-at"`
			Matched          string   `json:"matched"`
			ExtractedResults []string `json:"extracted-results"`
		}
		if err := json.Unmarshal(line, &raw); err != nil {
			return nil, fmt.Errorf("nuclei output line %d: invalid JSON", lineNo)
		}
		tid := raw.TemplateID
		if tid == "" {
			tid = raw.TemplateIDAlt
		}
		if tid == "" {
			return nil, fmt.Errorf("nuclei output line %d: missing template-id", lineNo)
		}
		matchedAt := raw.MatchedAt
		if matchedAt == "" {
			matchedAt = raw.Matched
		}
		path := "/"
		if u, err := url.Parse(matchedAt); err == nil && u.Host != "" {
			if p := u.RequestURI(); p != "" {
				path = p
			}
		} else if strings.HasPrefix(matchedAt, "/") {
			path = matchedAt
		}
		seen := map[string]bool{}
		ext := make([]string, 0, len(raw.ExtractedResults))
		for _, e := range raw.ExtractedResults {
			if len(ext) >= 64 {
				break
			}
			e = strings.TrimSpace(e)
			if e == "" || seen[e] {
				continue
			}
			seen[e] = true
			ext = append(ext, e)
		}
		sort.Strings(ext)
		out = append(out, NucleiMatch{
			TemplateID: tid, Matcher: raw.MatcherName, Type: raw.Type,
			MatchedAt: matchedAt, Path: path, Extracted: ext, Line: lineNo,
		})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("nuclei output: %w", err)
	}
	return out, nil
}

// ---- ZAP -----------------------------------------------------------------

type ZapFinding struct {
	PluginID string
	AlertRef string
	Name     string
	Method   string
	Param    string
	Path     string
	Locator  string
}

func ParseZAP(data []byte) ([]ZapFinding, error) {
	var doc struct {
		Site []struct {
			Alerts []struct {
				PluginID  json.RawMessage `json:"pluginid"`
				AlertRef  string          `json:"alertRef"`
				Name      string          `json:"name"`
				Alert     string          `json:"alert"`
				Instances []struct {
					URI    string `json:"uri"`
					Method string `json:"method"`
					Param  string `json:"param"`
				} `json:"instances"`
			} `json:"alerts"`
		} `json:"site"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("zap output: invalid JSON")
	}
	var out []ZapFinding
	for si, site := range doc.Site {
		for ai, alert := range site.Alerts {
			pid := ""
			if len(alert.PluginID) > 0 {
				dec := json.NewDecoder(bytes.NewReader(alert.PluginID))
				dec.UseNumber()
				var rawID any
				if err := dec.Decode(&rawID); err == nil {
					if s, ok := scalarString(rawID); ok {
						pid = s
					}
				}
				if pid == "" {
					pid = strings.TrimSpace(strings.Trim(string(alert.PluginID), `"`))
				}
			}
			name := alert.Name
			if name == "" {
				name = alert.Alert
			}
			for ii, inst := range alert.Instances {
				if len(out) >= maxToolRows {
					return nil, fmt.Errorf("zap output exceeds %d findings", maxToolRows)
				}
				path := "/"
				if u, err := url.Parse(inst.URI); err == nil && u.Host != "" {
					if p := u.RequestURI(); p != "" {
						path = p
					}
				} else if strings.HasPrefix(inst.URI, "/") {
					path = inst.URI
				}
				out = append(out, ZapFinding{
					PluginID: pid, AlertRef: alert.AlertRef, Name: name,
					Method: inst.Method, Param: inst.Param, Path: path,
					Locator: fmt.Sprintf("json:site[%d].alerts[%d].instances[%d]", si, ai, ii),
				})
			}
		}
	}
	return out, nil
}

// ---- Wapiti --------------------------------------------------------------

type WapitiResult struct {
	Category  string
	Path      string
	Method    string
	Parameter string
	Locator   string
}

func ParseWapiti(data []byte) ([]WapitiResult, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, fmt.Errorf("wapiti output: invalid JSON")
	}
	rawV, ok := top["vulnerabilities"]
	if !ok {
		return nil, fmt.Errorf("wapiti output: missing vulnerabilities")
	}
	if bytes.Equal(bytes.TrimSpace(rawV), []byte("null")) {
		return nil, nil
	}
	var vulns map[string][]struct {
		Path      string `json:"path"`
		Method    string `json:"method"`
		Parameter string `json:"parameter"`
	}
	if err := json.Unmarshal(rawV, &vulns); err != nil {
		return nil, fmt.Errorf("wapiti output: invalid vulnerabilities")
	}
	cats := make([]string, 0, len(vulns))
	for c := range vulns {
		cats = append(cats, c)
	}
	sort.Strings(cats)
	var out []WapitiResult
	for ci, cat := range cats {
		for i, e := range vulns[cat] {
			if len(out) >= maxToolRows {
				return nil, fmt.Errorf("wapiti output exceeds %d findings", maxToolRows)
			}
			path := e.Path
			if u, err := url.Parse(path); err == nil && u.Host != "" {
				path = u.RequestURI()
			}
			if path == "" {
				path = "/"
			} else if !strings.HasPrefix(path, "/") {
				path = "/" + path
			}
			out = append(out, WapitiResult{
				Category: cat, Path: path, Method: e.Method, Parameter: e.Parameter,
				Locator: fmt.Sprintf("json:vulnerabilities[%d][%d]", ci, i),
			})
		}
	}
	return out, nil
}

// ---- nmap ----------------------------------------------------------------

type NmapPort struct {
	PortID    int
	Protocol  string
	State     string
	Service   string
	Product   string
	Version   string
	ExtraInfo string
	Locator   string
}

func ParseNmap(data []byte) ([]NmapPort, error) {
	var doc struct {
		XMLName xml.Name `xml:"nmaprun"`
		Hosts   []struct {
			Ports []struct {
				Ports []struct {
					Protocol string `xml:"protocol,attr"`
					PortID   int    `xml:"portid,attr"`
					State    struct {
						State string `xml:"state,attr"`
					} `xml:"state"`
					Service struct {
						Name      string `xml:"name,attr"`
						Product   string `xml:"product,attr"`
						Version   string `xml:"version,attr"`
						ExtraInfo string `xml:"extrainfo,attr"`
					} `xml:"service"`
				} `xml:"port"`
			} `xml:"ports"`
		} `xml:"host"`
	}
	if err := xml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("nmap output: invalid XML")
	}
	var out []NmapPort
	for hi, host := range doc.Hosts {
		for _, ports := range host.Ports {
			for pi, port := range ports.Ports {
				if len(out) >= 1000 {
					return nil, fmt.Errorf("nmap output exceeds 1000 ports")
				}
				out = append(out, NmapPort{
					PortID: port.PortID, Protocol: port.Protocol,
					State: port.State.State, Service: port.Service.Name,
					Product: port.Service.Product, Version: port.Service.Version,
					ExtraInfo: port.Service.ExtraInfo,
					Locator:   fmt.Sprintf("xml:host[%d].ports.port[%d]", hi, pi),
				})
			}
		}
	}
	return out, nil
}

// scalarString converts simple JSON scalars and common RFC4514 objects to a
// bounded string for factual fields.
func scalarString(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x), true
	case json.Number:
		return x.String(), true
	case float64:
		return fmt.Sprintf("%v", x), true
	case bool:
		if x {
			return "true", true
		}
		return "false", true
	case map[string]any:
		for _, key := range []string{"rfc4514_string", "value", "name"} {
			if s, ok := x[key].(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s), true
			}
		}
	}
	return "", false
}

// boundedList trims and deduplicates a string list, sorts it and applies
// count and length bounds.
func boundedList(in []string, maxCount, maxLen int) []string {
	if len(in) == 0 {
		return nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(strings.ToValidUTF8(s, "\uFFFD"))
		if len(s) > maxLen {
			s = s[:maxLen]
			s = strings.ToValidUTF8(s, "")
		}
		if s == "" || seen[s] {
			continue
		}
		if len(out) >= maxCount {
			break
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
