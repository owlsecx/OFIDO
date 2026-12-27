package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
)

type tuiAction struct {
	name, desc string
	fn         func()
}

var tuiActions []tuiAction

func init() {
	tuiActions = []tuiAction{
		{"Auto-detect & audit", "point it at any artifact — it works out the rest", uiAuto},
		{"Batch audit a folder", "auto-detect & grade every file in a directory", uiBatch},
		{"Verify a response JSON", "PublicKeyCredential from the browser", uiResponse},
		{"Verify a registration", "attestationObject + clientDataJSON", uiRegistration},
		{"Verify a login", "authenticatorData + signature + key", uiLogin},
		{"Policy", "origin · rpId · challenge · UV · roots", uiPolicy},
		{"Audit RP options", "creation / request options JSON", uiOptions},
		{"Audit credential store", "CSV / JSON of stored credentials", uiCredStore},
		{"Analyse getInfo", "what a security key can enforce", uiGetInfo},
		{"Generate RP test vectors", "signed good + malicious ceremonies", uiGenTests},
		{"Decode CBOR", "diagnostic notation", uiCBOR},
		{"Parse a COSE key", "kty · alg · curve · usability", uiCOSE},
		{"Look up an AAGUID", "built-in list or loaded MDS", uiAAGUID},
		{"Load FIDO MDS blob", "models, roots, status reports", uiMDS},
		{"Reference", "flags · formats · algs · CTAP · extensions", uiRef},
		{"Export last report", "txt · md · json · csv · sarif", uiExport},
		{"Run demo", "registration · good login · phished login", uiDemo},
		{"Self-test", "real keys, every format, fuzzing", func() { sectionHeader("Self-Test"); runSelfTest() }},
	}
}

func mainMenu() {
	for {
		clear()
		banner()
		fmt.Println("  " + col("⬡  Main Menu", B+CY) + col("     origin "+defaultStr(policy.origin, "(not set)"), DIM))
		fmt.Println()
		for i, a := range tuiActions {
			fmt.Println("  " + col(pad(fmt.Sprintf("[%d]", i+1), 4), CY+B) + "  " +
				col(pad(a.name, 26), W) + col("─ "+a.desc, DIM))
		}
		fmt.Println()
		fmt.Println("  " + col(pad("[H]", 4), YLW+B) + "  " + col(pad("Help & Usage", 26), W) + col("─ How to use, every option, CLI flags & examples", DIM))
		fmt.Println("  " + col(pad("[0]", 4), R+B) + "  " + col(pad("Exit", 26), W) + col("─ Quit "+APPNAME, DIM))
		fmt.Println()
		rule()
		c := strings.TrimLeft(prompt("Select option"), "0")
		if c == "" {
			clear()
			okMsg("Goodbye.")
			return
		}
		if strings.EqualFold(c, "h") || strings.EqualFold(c, "help") || c == "?" {
			tuiHelp()
			continue
		}
		n, err := strconv.Atoi(c)
		if err != nil || n < 1 || n > len(tuiActions) {
			errMsg("Unknown option")
			pause()
			continue
		}
		clear()
		banner()
		tuiActions[n-1].fn()
		pause()
	}
}

func show(r *Report) {
	lastReport = r
	printReport(r)
}

func auditCeremony(target string, c *ceremony, o checkOpts) *Report {
	if c.kind == "registration" {
		return auditRegistration(target, c.attObj, c.clientData, o)
	}
	r := auditAuthentication(target, c.authData, c.clientData, c.signature, o)
	if len(c.credID) > 0 {
		r.Stats = append([]KV{{"credentialId", base64.RawURLEncoding.EncodeToString(c.credID)}}, r.Stats...)
	}
	return r
}

func uiAuto() {
	sectionHeader("Auto-Detect & Audit")
	p := prompt("file (response / options / attestation / authData / COSE)")
	if p == "" {
		return
	}
	r, kind, err := autoFromArg(p, policy)
	if err != nil {
		errMsg(err.Error())
		return
	}
	info("detected: " + kind)
	fmt.Println()
	show(r)
}

func uiBatch() {
	sectionHeader("Batch Audit")
	d := prompt("directory of artifacts")
	if d == "" {
		return
	}
	runBatch(d, policy, "", "")
}

func uiResponse() {
	sectionHeader("Verify a Response JSON")
	p := prompt("file with PublicKeyCredential JSON")
	data, err := os.ReadFile(p)
	if err != nil {
		errMsg(err.Error())
		return
	}
	c, err := parseResponseJSON(data)
	if err != nil {
		errMsg(err.Error())
		return
	}
	if c.kind == "authentication" && policy.credKey == nil {
		if k := prompt("stored credential key / registration JSON (blank = skip signature)"); k != "" {
			if ck, err := loadCredentialKey(k); err == nil {
				policy.credKey = ck
			} else {
				warnMsg(err.Error())
			}
		}
	}
	fmt.Println()
	show(auditCeremony(p, c, policy))
}

func uiRegistration() {
	sectionHeader("Verify a Registration")
	a := prompt("attestationObject (file / hex / base64)")
	att, err := loadBytes(a)
	if err != nil {
		errMsg(err.Error())
		return
	}
	var cd []byte
	if s := prompt("clientDataJSON (file / JSON / base64, blank = none)"); s != "" {
		cd = loadClientData(s)
	}
	fmt.Println()
	show(auditRegistration(a, att, cd, policy))
}

func loadClientData(s string) []byte {
	if strings.HasPrefix(strings.TrimSpace(s), "{") {
		return []byte(s)
	}
	if b, err := os.ReadFile(s); err == nil {
		if t := bytes.TrimSpace(b); len(t) > 0 && t[0] == '{' {
			return t
		}
		s = string(b)
	}
	b, _ := decodeB64(s)
	return b
}

func uiLogin() {
	sectionHeader("Verify a Login")
	a := prompt("authenticatorData (file / hex / base64)")
	ad, err := loadBytes(a)
	if err != nil {
		errMsg(err.Error())
		return
	}
	var cd, sig []byte
	if s := prompt("clientDataJSON (blank = none)"); s != "" {
		cd = loadClientData(s)
	}
	if s := prompt("signature (blank = none)"); s != "" {
		sig, _ = loadBytes(s)
	}
	if k := prompt("stored credential key / registration JSON (blank = keep policy key)"); k != "" {
		if ck, err := loadCredentialKey(k); err == nil {
			policy.credKey = ck
		} else {
			warnMsg(err.Error())
		}
	}
	if v := prompt("stored signCount (blank = 0)"); v != "" {
		n, _ := strconv.ParseUint(v, 10, 32)
		policy.prevCount = uint32(n)
	}
	fmt.Println()
	show(auditAuthentication(a, ad, cd, sig, policy))
}

func uiPolicy() {
	sectionHeader("Verification Policy")
	keep := func(label, cur string) string {
		v := prompt(fmt.Sprintf("%s (blank = %s, - = clear)", label, defaultStr(cur, "unset")))
		switch v {
		case "":
			return cur
		case "-":
			return ""
		}
		return v
	}
	policy.origin = keep("expected origin", policy.origin)
	policy.rpID = keep("RP ID", policy.rpID)
	if c := keep("expected challenge (base64url / hex)", ""); c != "" {
		if b, err := decodeText(c); err == nil {
			policy.challenge = b
		}
	}
	yes := func(q string, cur bool) bool {
		switch strings.ToLower(prompt(fmt.Sprintf("%s [y/n] (blank = %v)", q, cur))) {
		case "y", "yes":
			return true
		case "n", "no":
			return false
		}
		return cur
	}
	policy.requireUV = yes("require user verification", policy.requireUV)
	policy.deviceBound = yes("reject synced passkeys (device-bound only)", policy.deviceBound)
	if p := prompt("attestation trust roots PEM (blank = keep)"); p != "" {
		if rs, err := loadRoots(p); err == nil {
			policy.roots = rs
			okMsg(fmt.Sprintf("%d root(s) loaded", len(rs)))
		} else {
			errMsg(err.Error())
		}
	}
	okMsg("policy updated")
}

func uiOptions() {
	sectionHeader("Audit RP Options")
	data, err := os.ReadFile(prompt("options JSON file"))
	if err != nil {
		errMsg(err.Error())
		return
	}
	if policy.origin == "" {
		policy.origin = prompt("site origin, e.g. https://example.com (blank = skip rpId check)")
	}
	fmt.Println()
	show(auditOptions("options", data, policy))
}

func uiCredStore() {
	sectionHeader("Audit Credential Store")
	p := prompt("CSV / JSON export of stored credentials")
	cs, err := loadCredStore(p)
	if err != nil {
		errMsg(err.Error())
		return
	}
	fmt.Println()
	show(auditCredStore(p, cs))
}

func uiGetInfo() {
	sectionHeader("Analyse getInfo")
	in := prompt("getInfo response (file / hex / base64, blank = demo key)")
	var b []byte
	var err error
	if in == "" {
		b, in = demoGetInfo(), "demo security key"
	} else if b, err = loadBytes(in); err != nil {
		errMsg(err.Error())
		return
	}
	fmt.Println()
	show(auditGetInfo(in, b))
}

func uiGenTests() {
	sectionHeader("Generate RP Test Vectors")
	dir := prompt("output directory (blank = ofido-vectors)")
	if dir == "" {
		dir = "ofido-vectors"
	}
	org := defaultStr(policy.origin, prompt("your site's origin, e.g. https://example.com"))
	m, err := genTests(dir, org, policy.rpID, policy.challenge)
	if err != nil {
		errMsg(err.Error())
		return
	}
	fmt.Println()
	printGen(dir, m)
}

func uiCBOR() {
	sectionHeader("Decode CBOR")
	b, err := loadBytes(prompt("CBOR (file / hex / base64)"))
	if err != nil {
		errMsg(err.Error())
		return
	}
	v, err := decodeCBOR(b)
	if err != nil {
		errMsg(err.Error())
		return
	}
	fmt.Println(v.pretty(1))
}

func uiCOSE() {
	sectionHeader("Parse a COSE Key")
	ck, err := loadCredentialKey(prompt("COSE / PEM key, attestation object or registration JSON"))
	if err != nil {
		errMsg(err.Error())
		return
	}
	for _, x := range ck.summarize() {
		kv(x.K, x.V)
	}
}

func uiAAGUID() {
	sectionHeader("Look Up an AAGUID")
	b, err := hex.DecodeString(strings.ReplaceAll(prompt("AAGUID"), "-", ""))
	if err != nil || len(b) != 16 {
		errMsg("an AAGUID is 16 bytes of hex (dashes optional)")
		return
	}
	if x, ok := lookupAAGUID(b); ok {
		kv("AAGUID", canonAAGUID(b))
		kv("Authenticator", x.Name)
		kv("Source", x.Source)
		if x.Status != "" {
			kv("MDS status", x.Status)
		}
		if len(x.Roots) > 0 {
			kv("Roots", fmt.Sprintf("%d attestation root(s)", len(x.Roots)))
		}
		return
	}
	warnMsg("not in the built-in list" + map[bool]string{true: " or the loaded MDS", false: " — load the MDS blob for full coverage"}[mdsLoaded != ""])
}

func uiMDS() {
	sectionHeader("Load FIDO MDS Blob")
	info("download the BLOB from https://mds3.fidoalliance.org/ (a JWT) — it is read offline")
	n, err := loadMDS(prompt("MDS file"))
	if err != nil {
		errMsg(err.Error())
		return
	}
	okMsg(fmt.Sprintf("%d authenticator models loaded — %s", n, mdsLoaded))
	warnMsg("the BLOB's JWT signature is not verified; obtain it over HTTPS from the FIDO Alliance")
}

func uiRef() {
	sectionHeader("Reference")
	t := prompt("topic [" + strings.Join(refTopics, "|") + "]")
	fmt.Println()
	if err := printRef(t); err != nil {
		errMsg(err.Error())
	}
}

func uiExport() {
	sectionHeader("Export Last Report")
	if lastReport == nil {
		warnMsg("verify something first")
		return
	}
	s, err := render(lastReport, prompt("format [txt|md|json|csv|sarif]"))
	if err != nil {
		errMsg(err.Error())
		return
	}
	out := prompt("output file (blank = stdout)")
	if err := writeOut(s, out); err != nil {
		errMsg(err.Error())
	} else if out != "" {
		okMsg("wrote " + out)
	}
}

func uiDemo() {
	for i, r := range runDemo() {
		if i > 0 {
			fmt.Println()
		}
		show(r)
	}
}
