package toolout

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// ---- strace --------------------------------------------------------------

type StraceCount struct {
	Name    string
	Calls   int
	Errors  int
	Locator string
}

var straceSummaryLine = regexp.MustCompile(`^\s*\S+\s+\S+\s+\S+\s+(\d+)(?:\s+(\d+))?\s+([A-Za-z0-9_.-]+)\s*$`)

func ParseStrace(data []byte) ([]StraceCount, error) {
	trim := bytes.TrimSpace(data)
	if len(trim) == 0 {
		return nil, fmt.Errorf("strace output is empty")
	}
	sc := bufio.NewScanner(bytes.NewReader(trim))
	sc.Buffer(make([]byte, 64*1024), maxToolLine)
	counts := map[string]*StraceCount{}
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := sc.Text()
		m := straceSummaryLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		name := m[3]
		if strings.EqualFold(name, "total") || strings.EqualFold(name, "syscall") {
			continue
		}
		calls, err := strconv.Atoi(m[1])
		if err != nil {
			return nil, fmt.Errorf("strace output line %d: invalid calls count", lineNo)
		}
		errs := 0
		if m[2] != "" {
			errs, _ = strconv.Atoi(m[2])
		}
		if c, ok := counts[name]; ok {
			c.Calls += calls
			c.Errors += errs
		} else {
			if len(counts) >= 2000 {
				return nil, fmt.Errorf("strace output exceeds 2000 syscalls")
			}
			counts[name] = &StraceCount{Name: name, Calls: calls, Errors: errs}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("strace output: %w", err)
	}
	names := make([]string, 0, len(counts))
	for name := range counts {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]StraceCount, 0, len(names))
	for _, name := range names {
		c := counts[name]
		c.Locator = "text:syscall-summary"
		out = append(out, *c)
	}
	return out, nil
}

// ---- Frida ---------------------------------------------------------------

type FridaEvent struct {
	Name  string
	Count int
}

var fridaFuncCall = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_./:@$-]*)\(\)`)

func ParseFrida(data []byte) ([]FridaEvent, error) {
	trim := bytes.TrimSpace(data)
	if len(trim) == 0 {
		return nil, fmt.Errorf("frida output is empty")
	}
	counts := map[string]int{}
	add := func(name string, n int) error {
		name = strings.TrimSpace(strings.ToValidUTF8(name, "\uFFFD"))
		if name == "" {
			return nil
		}
		if len(name) > maxToolNameLen {
			name = name[:maxToolNameLen]
			name = strings.ToValidUTF8(name, "")
		}
		if _, ok := counts[name]; !ok && len(counts) >= 512 {
			return fmt.Errorf("frida output exceeds 512 event names")
		}
		if n <= 0 {
			n = 1
		}
		counts[name] += n
		return nil
	}
	if trim[0] == '[' || trim[0] == '{' {
		var anyDoc any
		if err := json.Unmarshal(trim, &anyDoc); err == nil {
			switch v := anyDoc.(type) {
			case []any:
				for _, item := range v {
					switch e := item.(type) {
					case string:
						if err := add(e, 1); err != nil {
							return nil, err
						}
					case map[string]any:
						for _, key := range []string{"name", "function", "event"} {
							if s, ok := e[key].(string); ok {
								if err := add(s, 1); err != nil {
									return nil, err
								}
								break
							}
						}
						if c, ok := e["count"].(float64); ok && c > 1 {
							// The item already contributed one; add the remainder.
							for _, key := range []string{"name", "function", "event"} {
								if s, ok := e[key].(string); ok {
									if err := add(s, int(c)-1); err != nil {
										return nil, err
									}
									break
								}
							}
						}
					}
				}
				return sortedFridaEvents(counts), nil
			case map[string]any:
				if raw, ok := v["events"]; ok {
					switch ev := raw.(type) {
					case map[string]any:
						for name, n := range ev {
							f, _ := n.(float64)
							if err := add(name, int(f)); err != nil {
								return nil, err
							}
						}
						return sortedFridaEvents(counts), nil
					case []any:
						for _, item := range ev {
							if s, ok := item.(string); ok {
								if err := add(s, 1); err != nil {
									return nil, err
								}
							}
						}
						return sortedFridaEvents(counts), nil
					}
				}
			}
			// Fall through to text parsing for unexpected JSON shapes.
		}
	}
	sc := bufio.NewScanner(bytes.NewReader(trim))
	sc.Buffer(make([]byte, 64*1024), maxToolLine)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		if lineNo > 200000 {
			return nil, fmt.Errorf("frida output exceeds 200000 lines")
		}
		matches := fridaFuncCall.FindAllStringSubmatch(sc.Text(), -1)
		for _, m := range matches {
			if err := add(m[1], 1); err != nil {
				return nil, err
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("frida output: %w", err)
	}
	return sortedFridaEvents(counts), nil
}

func sortedFridaEvents(counts map[string]int) []FridaEvent {
	names := make([]string, 0, len(counts))
	for name := range counts {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]FridaEvent, 0, len(names))
	for _, name := range names {
		out = append(out, FridaEvent{Name: name, Count: counts[name]})
	}
	return out
}
