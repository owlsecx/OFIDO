package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

const (
	SevCritical = "CRITICAL"
	SevHigh     = "HIGH"
	SevMedium   = "MEDIUM"
	SevLow      = "LOW"
	SevInfo     = "INFO"
)

var sevRank = map[string]int{SevCritical: 5, SevHigh: 4, SevMedium: 3, SevLow: 2, SevInfo: 1}

func sevColor(s string) string {
	switch s {
	case SevCritical:
		return col(s, R+B)
	case SevHigh:
		return col(s, R)
	case SevMedium:
		return col(s, OR)
	case SevLow:
		return col(s, YLW)
	}
	return col(s, DIM)
}

func gradeColor(g string) string {
	switch g {
	case "A+", "A":
		return col(g, GRN+B)
	case "B":
		return col(g, CY+B)
	case "C":
		return col(g, YLW+B)
	case "D":
		return col(g, OR+B)
	}
	return col(g, R+B)
}

// ====================================================================
//  FINDINGS
// ====================================================================

type Finding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Evidence string `json:"evidence,omitempty"`
	Fix      string `json:"fix,omitempty"`
	Category string `json:"category"`
}

type KV struct {
	K string `json:"key"`
	V string `json:"value"`
}

type Report struct {
	Tool      string    `json:"tool"`
	Version   string    `json:"version"`
	Target    string    `json:"target"`
	Kind      string    `json:"kind"` // registration | authentication | cose | aaguid
	Generated string    `json:"generated"`
	Verdict   string    `json:"verdict"`
	Stats     []KV      `json:"facts"`
	Findings  []Finding `json:"findings"`
	Grade     string    `json:"grade"`
	Score     int       `json:"score"`
}

func newReport(target, kind string) *Report {
	return &Report{Tool: APPNAME, Version: VERSION, Target: target, Kind: kind,
		Generated: time.Now().UTC().Format(time.RFC3339), Findings: []Finding{}, Stats: []KV{}}
}

func (r *Report) add(sev, id, cat, title, ev, fix string) {
	r.Findings = append(r.Findings, Finding{ID: id, Severity: sev, Title: title, Evidence: ev, Fix: fix, Category: cat})
}

func (r *Report) fact(k, v string) { r.Stats = append(r.Stats, KV{k, v}) }

func (r *Report) finalize() {
	sort.SliceStable(r.Findings, func(i, j int) bool { return sevRank[r.Findings[i].Severity] > sevRank[r.Findings[j].Severity] })
	score := 100
	for _, f := range r.Findings {
		score -= map[string]int{SevCritical: 50, SevHigh: 25, SevMedium: 10, SevLow: 3}[f.Severity]
	}
	r.Score = max(score, 0)
	r.Grade = "F"
	switch {
	case r.Score >= 97:
		r.Grade = "A+"
	case r.Score >= 90:
		r.Grade = "A"
	case r.Score >= 80:
		r.Grade = "B"
	case r.Score >= 65:
		r.Grade = "C"
	case r.Score >= 50:
		r.Grade = "D"
	}
	w := ""
	for _, f := range r.Findings {
		if sevRank[f.Severity] > sevRank[w] {
			w = f.Severity
		}
	}
	switch w {
	case SevCritical:
		r.Verdict = "REJECT — a relying party must not accept this"
	case SevHigh:
		r.Verdict = "REJECT unless the policy explicitly allows it"
	case SevMedium:
		r.Verdict = "ACCEPTABLE with caveats"
	default:
		r.Verdict = "ACCEPT"
	}
}

// ====================================================================
//  OUTPUT
// ====================================================================

func printReport(r *Report) {
	sectionHeader(fmt.Sprintf("WebAuthn %s — %s", r.Kind, r.Target))
	verdict := col(r.Verdict, GRN+B)
	switch {
	case strings.HasPrefix(r.Verdict, "REJECT —"):
		verdict = col(r.Verdict, R+B)
	case strings.HasPrefix(r.Verdict, "REJECT"):
		verdict = col(r.Verdict, R)
	case strings.HasPrefix(r.Verdict, "ACCEPTABLE"):
		verdict = col(r.Verdict, YLW+B)
	}
	kv("Verdict", verdict)
	kv("Grade", gradeColor(r.Grade)+col(fmt.Sprintf("  (score %d/100)", r.Score), DIM))
	for _, f := range r.Stats {
		v := f.V
		if strings.HasSuffix(v, "✔") {
			v = col(v, GRN)
		}
		kv(f.K, trunc(v, 90))
	}
	fmt.Println()
	if len(r.Findings) == 0 {
		okMsg("No findings — the ceremony verifies under the given policy.")
		return
	}
	var rows [][]string
	for _, f := range r.Findings {
		rows = append(rows, []string{sevColor(f.Severity), f.ID, trunc(f.Title, 52), trunc(f.Evidence, 40)})
	}
	table([]string{"SEV", "ID", "FINDING", "EVIDENCE"}, rows)
	seen := map[string]bool{}
	first := true
	for _, f := range r.Findings {
		if f.Fix == "" || seen[f.Fix] || sevRank[f.Severity] < sevRank[SevMedium] {
			continue
		}
		if first {
			fmt.Println()
			first = false
		}
		seen[f.Fix] = true
		fmt.Println("  " + col("→ ", CY) + col(f.Fix, DIM))
	}
}

func render(r *Report, format string) (string, error) {
	switch strings.ToLower(format) {
	case "json":
		b, _ := json.MarshalIndent(r, "", "  ")
		return string(b) + "\n", nil
	case "csv":
		var buf bytes.Buffer
		w := csv.NewWriter(&buf)
		w.Write([]string{"severity", "id", "category", "title", "evidence", "fix"})
		for _, f := range r.Findings {
			w.Write([]string{f.Severity, f.ID, f.Category, f.Title, f.Evidence, f.Fix})
		}
		w.Flush()
		return buf.String(), nil
	case "md", "markdown":
		var b strings.Builder
		fmt.Fprintf(&b, "# %s — WebAuthn %s\n\n- **Target:** %s\n- **Verdict:** %s\n- **Grade:** %s (%d/100)\n\n| Fact | Value |\n|---|---|\n",
			APPNAME, r.Kind, r.Target, r.Verdict, r.Grade, r.Score)
		for _, f := range r.Stats {
			fmt.Fprintf(&b, "| %s | %s |\n", f.K, strings.ReplaceAll(f.V, "|", `\|`))
		}
		b.WriteString("\n| Severity | ID | Finding | Evidence |\n|---|---|---|---|\n")
		for _, f := range r.Findings {
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", f.Severity, f.ID, f.Title, strings.ReplaceAll(f.Evidence, "|", `\|`))
		}
		return b.String(), nil
	case "sarif":
		level := map[string]string{SevCritical: "error", SevHigh: "error", SevMedium: "warning", SevLow: "note", SevInfo: "note"}
		var results []map[string]any
		rules := map[string]bool{}
		var rl []map[string]any
		for _, f := range r.Findings {
			if !rules[f.ID] {
				rules[f.ID] = true
				rl = append(rl, map[string]any{"id": f.ID, "shortDescription": map[string]any{"text": f.Title}, "help": map[string]any{"text": defaultStr(f.Fix, f.Title)}})
			}
			results = append(results, map[string]any{"ruleId": f.ID, "level": level[f.Severity],
				"message":   map[string]any{"text": f.Title + " — " + f.Evidence},
				"locations": []any{map[string]any{"logicalLocations": []any{map[string]any{"name": r.Target + "#" + f.Category}}}}})
		}
		if results == nil {
			results = []map[string]any{}
		}
		doc := map[string]any{"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
			"runs": []any{map[string]any{"tool": map[string]any{"driver": map[string]any{"name": APPNAME, "version": VERSION,
				"informationUri": "https://" + WEBSITE, "rules": rl}}, "results": results}}}
		b, _ := json.MarshalIndent(doc, "", "  ")
		return string(b) + "\n", nil
	case "", "txt", "text":
		var b strings.Builder
		fmt.Fprintf(&b, "%s v%s — WebAuthn %s\nTarget : %s\nVerdict: %s\nGrade  : %s (%d/100)\n%s\n",
			APPNAME, VERSION, r.Kind, r.Target, r.Verdict, r.Grade, r.Score, strings.Repeat("-", 66))
		for _, f := range r.Stats {
			fmt.Fprintf(&b, "%-22s %s\n", f.K, f.V)
		}
		b.WriteString(strings.Repeat("-", 66) + "\n")
		for _, f := range r.Findings {
			fmt.Fprintf(&b, "[%s] %s  %s\n", f.Severity, f.ID, f.Title)
			if f.Evidence != "" {
				fmt.Fprintf(&b, "    evidence: %s\n", f.Evidence)
			}
			if f.Fix != "" {
				fmt.Fprintf(&b, "    fix     : %s\n", f.Fix)
			}
		}
		return b.String(), nil
	}
	return "", fmt.Errorf("unknown format %q (txt|md|json|csv|sarif)", format)
}

func writeOut(content, path string) error {
	if path == "" || path == "-" {
		fmt.Print(content)
		return nil
	}
	return os.WriteFile(path, []byte(content), 0o644)
}
