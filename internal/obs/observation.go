package obs

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"sort"
)

const SchemaMajor = 2

type Evidence struct {
	Artifact string `json:"artifact"`
	Locator  string `json:"locator"`
}

type Observation struct {
	ID          string         `json:"id"`
	Rule        string         `json:"rule"`
	RuleVersion int            `json:"rule_version"`
	Subject     string         `json:"subject"`
	Identity    string         `json:"identity"`
	Key         map[string]any `json:"key,omitempty"`
	Value       any            `json:"value"`
	Evidence    []Evidence     `json:"evidence,omitempty"`
	Trust       string         `json:"trust"`
}

// ComputeID = sha256([schema major, rule, subject, identity, key])[0:16]
// = 128 bits = 32 hex chars, with "obs_" prefix.
func ComputeID(rule, subject, identity string, key map[string]any) string {
	h := sha256.New()
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(SchemaMajor))
	h.Write(buf[:])
	for _, s := range []string{rule, subject, identity} {
		h.Write([]byte{0})
		h.Write([]byte(s))
	}
	h.Write([]byte{0})
	if key != nil {
		b, err := json.Marshal(key)
		if err != nil {
			panic(err)
		}
		h.Write(b)
	}
	return "obs_" + hex.EncodeToString(h.Sum(nil)[:16])
}

func Sort(oo []Observation) {
	sort.SliceStable(oo, func(i, j int) bool {
		if oo[i].Rule != oo[j].Rule {
			return oo[i].Rule < oo[j].Rule
		}
		return oo[i].ID < oo[j].ID
	})
}
