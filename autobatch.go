package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// fail is a package-level error reporter mirroring run()'s local helper.
func fail(err error) int { errMsg(err.Error()); return 1 }

// autoFromArg inspects whatever a relying party hands it — a PublicKeyCredential
// response JSON, a WebAuthn creation-options JSON, a credential store, a raw
// attestation object, raw authenticator data, or a bare COSE key — works out
// which it is, and runs the matching audit. Returns the report and a short
// label naming the detected artifact type.
func autoFromArg(arg string, o checkOpts) (*Report, string, error) {
	var text []byte
	if b, err := os.ReadFile(arg); err == nil {
		text = bytesTrim(b)
	} else {
		text = bytesTrim([]byte(arg))
	}
	if len(text) == 0 {
		return nil, "", errors.New("empty input")
	}

	// ---- JSON artifacts ----
	if text[0] == '{' || text[0] == '[' {
		if c, err := parseResponseJSON(text); err == nil {
			return auditCeremony(arg, c, o), "ceremony/" + c.kind, nil
		}
		s := string(text)
		if strings.Contains(s, "pubKeyCredParams") ||
			(strings.Contains(s, "\"rp\"") && strings.Contains(s, "challenge")) {
			return auditOptions(arg, text, o), "creation-options", nil
		}
		if cs, err := loadCredStore(arg); err == nil && len(cs) > 0 {
			return auditCredStore(arg, cs), "credential-store", nil
		}
		return nil, "", errors.New("JSON not recognised (response / creation-options / credential-store)")
	}

	// ---- binary / hex / base64 artifacts ----
	b, err := loadBytes(arg)
	if err != nil {
		return nil, "", err
	}
	if v, e := decodeCBOR(b); e == nil && v.Type == cborMap {
		if _, ok := v.mapGetString("fmt"); ok {
			if _, ok2 := v.mapGetString("authData"); ok2 {
				return auditRegistration(arg, b, nil, o), "attestation-object", nil
			}
		}
	}
	if _, e := parseAuthData(b); e == nil {
		return auditAuthentication(arg, b, nil, nil, o), "authenticator-data", nil
	}
	if ck, e := parseCOSEKey(b); e == nil {
		r := newReport(arg, "cose")
		r.Stats = ck.summarize()
		if ck.Err != "" {
			r.add(SevHigh, "OFIDO-COSE-000", "cose", "Key is not usable", ck.Err, "")
		}
		r.finalize()
		return r, "cose-key", nil
	}
	return nil, "", errors.New("input not recognised as attestation / authenticator-data / COSE key")
}

func bytesTrim(b []byte) []byte {
	return []byte(strings.TrimSpace(string(b)))
}

// runBatch auto-detects and audits every file in a directory, prints a summary
// table and an aggregate severity roll-up. With --format json it emits the full
// array of reports instead; with --output it writes a text/CSV summary to a file.
func runBatch(dir string, o checkOpts, format, output string) int {
	entries, err := os.ReadDir(dir)
	if err != nil {
		errMsg(err.Error())
		return 1
	}
	var reports []*Report
	var rows [][]string
	totC, totH, totM, totL := 0, 0, 0, 0

	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		r, kind, derr := autoFromArg(path, o)
		if derr != nil {
			rows = append(rows, []string{trunc(e.Name(), 28), "skipped", "-", "-", "-"})
			continue
		}
		reports = append(reports, r)
		crit, high := 0, 0
		for _, f := range r.Findings {
			switch f.Severity {
			case SevCritical:
				crit++
				totC++
			case SevHigh:
				high++
				totH++
			case SevMedium:
				totM++
			case SevLow:
				totL++
			}
		}
		rows = append(rows, []string{trunc(e.Name(), 28), kind, r.Grade,
			fmt.Sprint(crit), fmt.Sprint(high)})
	}

	if format == "json" {
		b, _ := json.MarshalIndent(reports, "", "  ")
		if err := writeOut(string(b)+"\n", output); err != nil {
			return fail(err)
		}
		if totC > 0 || totH > 0 {
			return 3
		}
		return 0
	}

	if output != "" {
		var b strings.Builder
		if format == "csv" {
			b.WriteString("file,kind,grade,critical,high\n")
			for _, r := range rows {
				b.WriteString(strings.Join(r, ",") + "\n")
			}
		} else {
			fmt.Fprintf(&b, "OFIDO Batch Audit — %s\n\n", dir)
			fmt.Fprintf(&b, "%-30s %-22s %-6s %-5s %-5s\n", "FILE", "KIND", "GRADE", "CRIT", "HIGH")
			for _, r := range rows {
				fmt.Fprintf(&b, "%-30s %-22s %-6s %-5s %-5s\n", r[0], r[1], r[2], r[3], r[4])
			}
			fmt.Fprintf(&b, "\n%d file(s) audited | CRITICAL:%d HIGH:%d MEDIUM:%d LOW:%d\n",
				len(reports), totC, totH, totM, totL)
		}
		if err := writeOut(b.String(), output); err != nil {
			return fail(err)
		}
		if totC > 0 || totH > 0 {
			return 3
		}
		return 0
	}

	banner()
	sectionHeader("Batch Audit — " + dir)
	table([]string{"FILE", "KIND", "GRADE", "CRIT", "HIGH"}, rows)
	fmt.Println()
	if len(reports) == 0 {
		warnMsg("No recognisable WebAuthn artifacts found in " + dir)
		return 1
	}
	okMsg(fmt.Sprintf("%d file(s) audited  |  CRITICAL:%d  HIGH:%d  MEDIUM:%d  LOW:%d",
		len(reports), totC, totH, totM, totL))
	if totC > 0 || totH > 0 {
		errMsg("One or more artifacts a relying party must not accept.")
		return 3
	}
	return 0
}
