package analyzer

import (
	"net/url"

	"nyx/internal/capture"
)

type requestRecord struct {
	Subject  string
	Identity string
	Artifact string
	Status   int
	Location string
	Error    string
}

func requestRecords(rec *capture.Record) []requestRecord {
	if rec == nil || rec.Meta == nil {
		return nil
	}
	hops, ok := rec.Meta["hops"].([]any)
	if !ok {
		return nil
	}
	out := make([]requestRecord, 0, len(hops))
	for _, h := range hops {
		m, ok := h.(map[string]any)
		if !ok {
			continue
		}
		r := requestRecord{Subject: "/", Identity: "anonymous"}
		if rawURL, ok := m["url"].(string); ok {
			if parsed, err := url.Parse(rawURL); err == nil && parsed.RequestURI() != "" {
				r.Subject = parsed.RequestURI()
			}
		}
		if id, ok := m["identity"].(string); ok && id != "" {
			r.Identity = id
		}
		if s, ok := m["artifact"].(string); ok {
			r.Artifact = s
		}
		if st, ok := m["status"].(float64); ok {
			r.Status = int(st)
		}
		if s, ok := m["location"].(string); ok {
			r.Location = s
		}
		if s, ok := m["error"].(string); ok {
			r.Error = s
		}
		out = append(out, r)
	}
	return out
}
