package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ====================================================================
//  CEREMONY AUDITS
// ====================================================================

func auditRegistration(target string, attObj, clientData []byte, o checkOpts) *Report {
	r := newReport(target, "registration")
	defer r.finalize()
	ao, err := parseAttestationObject(attObj)
	if err != nil {
		r.add(SevCritical, "OFIDO-PARSE-001", "parse", "Attestation object does not parse", err.Error(), "")
		return r
	}
	origin := ""
	cdh := []byte(nil)
	if clientData != nil {
		m := checkClientData(r, clientData, "webauthn.create", o)
		origin, _ = m["origin"].(string)
		h := sha256.Sum256(clientData)
		cdh = h[:]
	} else {
		r.add(SevInfo, "OFIDO-CD-007", "clientData", "No clientDataJSON — origin, challenge and attestation signature not checked", "", "Pass --clientdata or a full --response JSON.")
	}
	checkRPID(r, ao.AuthData, o, defaultStr(o.origin, origin))
	checkAuthData(r, ao.AuthData, "registration", o)
	if cdh != nil {
		verifyAttestation(r, ao, cdh, o)
	} else {
		r.fact("format", ao.Fmt)
	}
	return r
}

func auditAuthentication(target string, authData, clientData, sig []byte, o checkOpts) *Report {
	r := newReport(target, "authentication")
	defer r.finalize()
	ad, err := parseAuthData(authData)
	if err != nil {
		r.add(SevCritical, "OFIDO-PARSE-002", "parse", "authenticatorData does not parse", err.Error(), "")
		return r
	}
	origin := ""
	if clientData != nil {
		m := checkClientData(r, clientData, "webauthn.get", o)
		origin, _ = m["origin"].(string)
	}
	checkRPID(r, ad, o, defaultStr(o.origin, origin))
	checkAuthData(r, ad, "authentication", o)
	switch {
	case sig == nil || clientData == nil:
		r.add(SevInfo, "OFIDO-SIG-000", "signature", "Assertion signature not checked", "needs signature + clientDataJSON", "")
	case o.credKey == nil:
		r.add(SevInfo, "OFIDO-SIG-000", "signature", "Assertion signature not checked (no credential key)", fmt.Sprintf("%d-byte signature", len(sig)),
			"Pass --credential with the stored COSE / PEM key or the registration response.")
	case o.credKey.Pub == nil:
		r.add(SevHigh, "OFIDO-SIG-002", "signature", "Stored credential key is unusable", o.credKey.Err, "")
	default:
		h := sha256.Sum256(clientData)
		msg := append(append([]byte(nil), authData...), h[:]...)
		alg := o.credKey.Alg
		if alg == 0 { // PEM keys carry no COSE alg — use the natural one
			alg = map[int64]int64{2: -7, 1: -8, 3: -257}[o.credKey.Kty]
		}
		if err := verifySig(o.credKey.Pub, alg, msg, sig); err != nil {
			r.add(SevCritical, "OFIDO-SIG-001", "signature", "Assertion signature is INVALID", err.Error(), "Reject the login.")
		} else {
			r.fact("signature", algName(alg)+" signature valid ✔")
		}
	}
	return r
}

// ====================================================================
//  RP OPTIONS AUDIT (PublicKeyCredentialCreationOptions / RequestOptions)
// ====================================================================

// optionsDoc accepts the JSON a server sends to the browser: the options
// object itself, or wrapped as {"publicKey": {...}}. Binary fields are
// base64url strings (WebAuthn L3 toJSON form).
func auditOptions(target string, data []byte, o checkOpts) *Report {
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		r := newReport(target, "options")
		r.add(SevCritical, "OFIDO-OPT-000", "options", "Options are not valid JSON", err.Error(), "")
		r.finalize()
		return r
	}
	if pk, ok := raw["publicKey"].(map[string]any); ok {
		raw = pk
	}
	_, isCreate := raw["pubKeyCredParams"]
	if _, ok := raw["user"]; ok {
		isCreate = true
	}
	kind := "request options"
	if isCreate {
		kind = "creation options"
	}
	r := newReport(target, kind)
	defer r.finalize()
	str := func(m map[string]any, k string) string { s, _ := m[k].(string); return s }
	num := func(m map[string]any, k string) (float64, bool) { f, ok := m[k].(float64); return f, ok }

	// challenge
	ch := str(raw, "challenge")
	cb, err := decodeB64(ch)
	switch {
	case ch == "" || err != nil:
		r.add(SevCritical, "OFIDO-OPT-001", "challenge", "No usable challenge", ch, "Send ≥ 16 random bytes (base64url) per ceremony.")
	default:
		r.fact("challenge", fmt.Sprintf("%d bytes, %.2f bits/byte", len(cb), shannonBits(cb)))
		switch {
		case len(cb) < 16:
			r.add(SevHigh, "OFIDO-OPT-002", "challenge", "Challenge shorter than 16 bytes", fmt.Sprintf("%d bytes", len(cb)), "Use 32 bytes from a CSPRNG.")
		case len(cb) >= 16 && shannonBits(cb) < 3.0:
			r.add(SevHigh, "OFIDO-OPT-003", "challenge", "Challenge looks predictable (low entropy)", fmt.Sprintf("%.2f bits/byte", shannonBits(cb)), "Never derive challenges from counters, timestamps or user data.")
		case len(cb) < 32:
			r.add(SevLow, "OFIDO-OPT-004", "challenge", "Challenge shorter than the recommended 32 bytes", fmt.Sprintf("%d bytes", len(cb)), "")
		}
	}

	// RP ID vs origin
	rpID := str(raw, "rpId")
	if rp, ok := raw["rp"].(map[string]any); ok {
		rpID = str(rp, "id")
		r.fact("rp.name", str(rp, "name"))
		if str(rp, "name") == "" {
			r.add(SevLow, "OFIDO-OPT-010", "rp", "rp.name is empty", "", "Browsers show it in the passkey dialog.")
		}
	}
	r.fact("rpId", defaultStr(rpID, "(not set — defaults to the page origin's host)"))
	if net.ParseIP(rpID) != nil {
		r.add(SevHigh, "OFIDO-OPT-011", "rp", "RP ID is an IP address", rpID, "WebAuthn requires a domain; credentials on IPs break on any address change.")
	}
	if o.origin != "" && rpID != "" {
		if u, err := url.Parse(o.origin); err == nil {
			h := u.Hostname()
			if h != rpID && !strings.HasSuffix(h, "."+rpID) {
				r.add(SevCritical, "OFIDO-OPT-012", "rp", "RP ID is not the origin host or a parent domain of it", rpID+" vs "+h,
					"The browser will refuse the ceremony; fix the rpId.")
			} else if h != rpID {
				r.fact("rpId scope", fmt.Sprintf("%s covers every subdomain of it (%s is one)", rpID, h))
			}
		}
	}

	if isCreate {
		user, _ := raw["user"].(map[string]any)
		uid := str(user, "id")
		ub, err := decodeB64(uid)
		switch {
		case user == nil || uid == "" || err != nil:
			r.add(SevCritical, "OFIDO-OPT-020", "user", "user.id missing or not base64url", uid, "")
		default:
			r.fact("user.id", fmt.Sprintf("%d bytes", len(ub)))
			name, disp := str(user, "name"), str(user, "displayName")
			switch {
			case len(ub) > 64:
				r.add(SevHigh, "OFIDO-OPT-021", "user", "user.id longer than 64 bytes", fmt.Sprintf("%d bytes", len(ub)), "Authenticators may reject it; use a 32–64 byte random handle.")
			case isText(ub) && (strings.Contains(string(ub), "@") || string(ub) == name || string(ub) == disp):
				r.add(SevHigh, "OFIDO-OPT-022", "user", "user.id contains personal data", trunc(string(ub), 40),
					"The user handle is stored on the authenticator and returned without consent — use a random opaque ID, never an email or username.")
			case isText(ub) && regexp.MustCompile(`^\d{1,12}$`).Match(ub):
				r.add(SevMedium, "OFIDO-OPT-023", "user", "user.id is a sequential database number", string(ub), "Sequential handles leak account counts and enable correlation; use random bytes.")
			case len(ub) < 16:
				r.add(SevLow, "OFIDO-OPT-024", "user", "user.id shorter than 16 bytes", fmt.Sprintf("%d bytes", len(ub)), "")
			}
			if name == "" {
				r.add(SevLow, "OFIDO-OPT-025", "user", "user.name is empty", "", "Users cannot tell their passkeys apart.")
			}
		}

		// algorithms
		params, _ := raw["pubKeyCredParams"].([]any)
		var algs []int64
		for _, p := range params {
			pm, _ := p.(map[string]any)
			if t := str(pm, "type"); t != "public-key" {
				r.add(SevMedium, "OFIDO-OPT-030", "algorithms", "pubKeyCredParams entry with type "+strconv.Quote(t), "", "")
			}
			if a, ok := num(pm, "alg"); ok {
				algs = append(algs, int64(a))
			}
		}
		var names []string
		for _, a := range algs {
			names = append(names, algName(a))
		}
		r.fact("algorithms", defaultStr(strings.Join(names, ", "), "(none)"))
		has := func(a int64) bool {
			for _, x := range algs {
				if x == a {
					return true
				}
			}
			return false
		}
		switch {
		case len(algs) == 0:
			r.add(SevHigh, "OFIDO-OPT-031", "algorithms", "pubKeyCredParams is empty", "", "List ES256 (-7), EdDSA (-8) and RS256 (-257).")
		default:
			if has(-65535) {
				r.add(SevHigh, "OFIDO-OPT-032", "algorithms", "RS1 (SHA-1) is allowed", "", "Remove -65535.")
			}
			if !has(-7) {
				r.add(SevMedium, "OFIDO-OPT-033", "algorithms", "ES256 (-7) is not allowed", "most security keys and platforms only do ES256", "Add -7.")
			}
			if !has(-257) {
				r.add(SevLow, "OFIDO-OPT-034", "algorithms", "RS256 (-257) is not allowed", "older Windows Hello (TPM) uses RS256", "")
			}
			for _, a := range algs {
				if _, ok := coseAlgDB[a]; !ok {
					r.add(SevLow, "OFIDO-OPT-035", "algorithms", "Unknown COSE algorithm", strconv.FormatInt(a, 10), "")
				}
			}
			if coseAlgDB[algs[0]].KeyType == "RSA" {
				r.add(SevLow, "OFIDO-OPT-036", "algorithms", "RSA is listed first (most preferred)", algName(algs[0]), "Put ES256 / EdDSA first; RSA keys and signatures are much larger.")
			}
		}

		sel, _ := raw["authenticatorSelection"].(map[string]any)
		uv := defaultStr(str(sel, "userVerification"), "preferred")
		rk := str(sel, "residentKey")
		if rk == "" {
			if b, _ := sel["requireResidentKey"].(bool); b {
				rk = "required"
			} else {
				rk = "discouraged"
			}
		}
		if b, ok := sel["requireResidentKey"].(bool); ok && b != (rk == "required") {
			r.add(SevLow, "OFIDO-OPT-040", "selection", "requireResidentKey contradicts residentKey", fmt.Sprintf("%v vs %s", b, rk), "Set both consistently for older browsers.")
		}
		r.fact("userVerification", uv)
		r.fact("residentKey", rk)
		r.fact("attachment", defaultStr(str(sel, "authenticatorAttachment"), "any"))
		if uv == "discouraged" {
			r.add(SevMedium, "OFIDO-OPT-041", "selection", "userVerification is discouraged", "", "Use 'required' (passwordless) or at least 'preferred'.")
		}
		if rk != "discouraged" && uv != "required" {
			r.add(SevMedium, "OFIDO-OPT-042", "selection", "Discoverable credentials without required user verification",
				"rk="+rk+", uv="+uv, "A usernameless login is a single factor unless UV is required.")
		}
		att := defaultStr(str(raw, "attestation"), "none")
		r.fact("attestation", att)
		switch att {
		case "enterprise":
			r.add(SevMedium, "OFIDO-OPT-043", "attestation", "Enterprise attestation requested", "uniquely identifies the device",
				"Only for managed devices on an RP allow-listed by the vendor / policy.")
		case "indirect":
			r.add(SevLow, "OFIDO-OPT-044", "attestation", "attestation 'indirect' is effectively deprecated", "", "Use 'none' or 'direct'.")
		}
		if ex, _ := raw["excludeCredentials"].([]any); len(ex) == 0 {
			r.add(SevLow, "OFIDO-OPT-045", "registration", "excludeCredentials is empty", "the same authenticator can be registered twice",
				"List the user's existing credential IDs.")
		}
		if exts, _ := raw["extensions"].(map[string]any); exts != nil {
			for k := range exts {
				if _, ok := webauthnExtensions[k]; !ok {
					r.add(SevLow, "OFIDO-OPT-046", "extensions", "Unknown extension requested", k, "")
				}
			}
			if _, ok := exts["credProps"]; !ok {
				r.add(SevInfo, "OFIDO-OPT-047", "extensions", "credProps not requested", "", "Request it to learn whether a passkey is discoverable.")
			}
		}
	} else {
		uv := defaultStr(str(raw, "userVerification"), "preferred")
		r.fact("userVerification", uv)
		if uv == "discouraged" {
			r.add(SevMedium, "OFIDO-OPT-041", "selection", "userVerification is discouraged", "", "")
		}
		allow, _ := raw["allowCredentials"].([]any)
		r.fact("allowCredentials", strconv.Itoa(len(allow)))
		switch {
		case len(allow) == 0:
			r.fact("flow", "discoverable credential (passkey / usernameless)")
		case len(allow) > 64:
			r.add(SevLow, "OFIDO-OPT-050", "request", "allowCredentials lists more than 64 credentials", strconv.Itoa(len(allow)), "Authenticators cap the list; filter per user.")
		default:
			r.add(SevInfo, "OFIDO-OPT-051", "request", "allowCredentials reveals the user's credential IDs before authentication",
				"can enable account enumeration", "Return them only after a user-specific, rate-limited lookup, or use discoverable credentials.")
		}
		if m := str(raw, "mediation"); m != "" {
			r.fact("mediation", m)
		}
	}

	if t, ok := num(raw, "timeout"); ok {
		r.fact("timeout", fmt.Sprintf("%.0f s", t/1000))
		switch {
		case t < 30000:
			r.add(SevLow, "OFIDO-OPT-060", "timeout", "Timeout shorter than 30 s", fmt.Sprintf("%.0f ms", t), "Users with assistive technology need more time (WebAuthn recommends 5–10 min).")
		case t > 600000:
			r.add(SevMedium, "OFIDO-OPT-061", "timeout", "Timeout longer than 10 minutes", fmt.Sprintf("%.0f ms", t), "The challenge should expire with the ceremony; keep it ≤ 10 min.")
		}
	}
	if hints, _ := raw["hints"].([]any); len(hints) > 0 {
		for _, h := range hints {
			if s, _ := h.(string); s != "security-key" && s != "client-device" && s != "hybrid" {
				r.add(SevLow, "OFIDO-OPT-062", "hints", "Unknown hint", fmt.Sprint(h), "")
			}
		}
	}
	return r
}

// ====================================================================
//  CREDENTIAL STORE AUDIT
// ====================================================================

type storedCred struct {
	User, ID, Key, AAGUID, Created, LastUsed, Fmt string
	Count                                         uint64
	BE, BS                                        *bool
}

var credAliases = map[string][]string{
	"user":    {"user", "user_id", "userid", "username", "user_handle", "userhandle", "account", "email"},
	"id":      {"credential_id", "credentialid", "id", "cred_id", "raw_id", "rawid"},
	"key":     {"public_key", "publickey", "credential_public_key", "cose_key", "key", "pubkey"},
	"count":   {"sign_count", "signcount", "counter", "sign_counter"},
	"aaguid":  {"aaguid", "authenticator_aaguid"},
	"created": {"created", "created_at", "registered", "registered_at"},
	"last":    {"last_used", "last_used_at", "lastused", "last_login"},
	"be":      {"backup_eligible", "be", "backupeligible"},
	"bs":      {"backup_state", "bs", "backed_up", "backupstate"},
	"fmt":     {"fmt", "attestation_format", "attestation_fmt"},
}

func loadCredStore(path string) ([]storedCred, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rows []map[string]string
	t := bytes.TrimSpace(data)
	if len(t) > 0 && t[0] == '[' {
		var arr []map[string]any
		if err := json.Unmarshal(t, &arr); err != nil {
			return nil, fmt.Errorf("credential JSON: %v", err)
		}
		for _, a := range arr {
			m := map[string]string{}
			for k, v := range a {
				switch x := v.(type) {
				case string:
					m[strings.ToLower(k)] = x
				case nil:
				default:
					m[strings.ToLower(k)] = strings.Trim(fmt.Sprint(x), "\"")
				}
			}
			rows = append(rows, m)
		}
	} else {
		rd := csv.NewReader(bytes.NewReader(data))
		rd.FieldsPerRecord = -1
		recs, err := rd.ReadAll()
		if err != nil || len(recs) < 2 {
			return nil, fmt.Errorf("credential CSV needs a header row and data (%v)", err)
		}
		for _, rec := range recs[1:] {
			m := map[string]string{}
			for i, h := range recs[0] {
				if i < len(rec) {
					m[strings.ToLower(strings.TrimSpace(h))] = strings.TrimSpace(rec[i])
				}
			}
			rows = append(rows, m)
		}
	}
	get := func(m map[string]string, k string) string {
		for _, a := range credAliases[k] {
			if v, ok := m[a]; ok {
				return v
			}
		}
		return ""
	}
	boolp := func(s string) *bool {
		switch strings.ToLower(s) {
		case "1", "true", "yes", "t":
			b := true
			return &b
		case "0", "false", "no", "f":
			b := false
			return &b
		}
		return nil
	}
	var out []storedCred
	for _, m := range rows {
		c := storedCred{User: get(m, "user"), ID: get(m, "id"), Key: get(m, "key"), AAGUID: get(m, "aaguid"),
			Created: get(m, "created"), LastUsed: get(m, "last"), Fmt: get(m, "fmt"), BE: boolp(get(m, "be")), BS: boolp(get(m, "bs"))}
		c.Count, _ = strconv.ParseUint(get(m, "count"), 10, 64)
		out = append(out, c)
	}
	if len(out) > 0 && out[0].ID == "" && out[0].Key == "" {
		return nil, errors.New("no credential_id / public_key columns found")
	}
	return out, nil
}

func parseDate(s string) (time.Time, bool) {
	for _, l := range []string{time.RFC3339, "2006-01-02 15:04:05", "2006-01-02"} {
		if t, err := time.Parse(l, strings.TrimSpace(s)); err == nil {
			return t, true
		}
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 1e9 {
		if n > 1e12 {
			n /= 1000
		}
		return time.Unix(n, 0), true
	}
	return time.Time{}, false
}

// auditCredStore looks across every stored credential for what a single
// ceremony cannot show: shared keys, duplicate IDs, compromised models,
// lockout-prone users and stale credentials.
func auditCredStore(target string, cs []storedCred) *Report {
	r := newReport(target, "credential store")
	defer r.finalize()
	users := map[string][]int{}
	ids, keys := map[string][]int{}, map[string][]int{}
	algs, models := map[string]int{}, map[string]int{}
	var weak, unusable, shortID, stale, badModel, bigCount []string
	now := time.Now()
	for i, c := range cs {
		users[c.User] = append(users[c.User], i)
		if c.ID != "" {
			ids[c.ID] = append(ids[c.ID], i)
			if b, err := decodeText(c.ID); err == nil && len(b) < 16 {
				shortID = append(shortID, c.User)
			}
		}
		label := fmt.Sprintf("%s/%s", defaultStr(c.User, "?"), trunc(c.ID, 12))
		if c.Key != "" {
			ck, err := loadCredentialKey(c.Key)
			switch {
			case err != nil || ck.Pub == nil:
				unusable = append(unusable, label)
				algs["unusable"]++
			default:
				spki, _ := x509.MarshalPKIXPublicKey(ck.Pub)
				h := sha256.Sum256(spki)
				keys[hex.EncodeToString(h[:])] = append(keys[hex.EncodeToString(h[:])], i)
				name := algName(ck.Alg)
				if ck.Alg == 0 {
					name = coseKtyNames[ck.Kty]
				}
				algs[name]++
				if coseAlgDB[ck.Alg].Status == "legacy-u2f" || ck.Kty == 3 && new(big.Int).SetBytes(ck.N).BitLen() < 2048 {
					weak = append(weak, label+" ("+name+")")
				}
			}
		}
		if c.AAGUID != "" {
			if b, err := hex.DecodeString(strings.ReplaceAll(c.AAGUID, "-", "")); err == nil && len(b) == 16 {
				name := canonAAGUID(b)
				if info, ok := lookupAAGUID(b); ok {
					name = info.Name
					if badStatus[info.Status] {
						badModel = append(badModel, label+" — "+info.Name+" ("+info.Status+")")
					}
				} else if bytes.Equal(b, make([]byte, 16)) {
					name = "(zero AAGUID)"
				}
				models[name]++
			}
		}
		if t, ok := parseDate(c.LastUsed); ok && now.Sub(t) > 365*24*time.Hour {
			stale = append(stale, label)
		}
		if c.Count > 1<<31 {
			bigCount = append(bigCount, fmt.Sprintf("%s=%d", label, c.Count))
		}
	}
	for id, xs := range ids {
		if len(xs) > 1 {
			var us []string
			for _, i := range xs {
				us = append(us, cs[i].User)
			}
			r.add(SevCritical, "OFIDO-STORE-001", "store", "Credential ID stored more than once", trunc(id, 24)+" → "+strings.Join(us, ", "),
				"Credential IDs must be unique; a duplicate lets one authenticator log in as several users.")
		}
	}
	for _, xs := range keys {
		if len(xs) > 1 {
			var us []string
			for _, i := range xs {
				us = append(us, cs[i].User+"/"+trunc(cs[i].ID, 10))
			}
			r.add(SevCritical, "OFIDO-STORE-002", "store", "Same public key behind different credentials", strings.Join(us, ", "),
				"Every credential has its own key pair: a shared key means a cloned / test authenticator or a registration bug.")
		}
	}
	list := func(xs []string) string {
		if len(xs) > 4 {
			return strings.Join(xs[:4], ", ") + fmt.Sprintf(" … +%d", len(xs)-4)
		}
		return strings.Join(xs, ", ")
	}
	if len(badModel) > 0 {
		r.add(SevCritical, "OFIDO-STORE-003", "metadata", fmt.Sprintf("%d credential(s) on models flagged in the FIDO MDS", len(badModel)), list(badModel), "Force re-registration on a different authenticator.")
	}
	if len(weak) > 0 {
		r.add(SevHigh, "OFIDO-STORE-004", "keys", fmt.Sprintf("%d credential(s) with weak keys / algorithms", len(weak)), list(weak), "Ask these users to register a new authenticator.")
	}
	if len(unusable) > 0 {
		r.add(SevHigh, "OFIDO-STORE-005", "keys", fmt.Sprintf("%d stored key(s) cannot be parsed", len(unusable)), list(unusable), "These users cannot log in — check the storage encoding.")
	}
	if len(shortID) > 0 {
		r.add(SevMedium, "OFIDO-STORE-006", "store", fmt.Sprintf("%d credential ID(s) shorter than 16 bytes", len(shortID)), list(shortID), "")
	}
	var lonely []string
	for u, xs := range users {
		if len(xs) != 1 {
			continue
		}
		c := cs[xs[0]]
		if c.BE == nil || !*c.BE {
			lonely = append(lonely, defaultStr(u, "?"))
		}
	}
	sort.Strings(lonely)
	if len(lonely) > 0 {
		r.add(SevMedium, "OFIDO-STORE-007", "recovery", fmt.Sprintf("%d user(s) rely on a single device-bound credential", len(lonely)), list(lonely),
			"Losing that key locks them out: prompt them to add a second authenticator or a synced passkey.")
	}
	if len(stale) > 0 {
		r.add(SevLow, "OFIDO-STORE-008", "hygiene", fmt.Sprintf("%d credential(s) unused for over a year", len(stale)), list(stale), "Review and offer to remove dormant credentials.")
	}
	if len(bigCount) > 0 {
		r.add(SevLow, "OFIDO-STORE-009", "store", "Implausibly large signCount values", list(bigCount), "Check for corrupted counters (clone detection depends on them).")
	}
	syncd := 0
	for _, c := range cs {
		if c.BE != nil && *c.BE {
			syncd++
		}
	}
	r.fact("credentials", strconv.Itoa(len(cs)))
	r.fact("users", strconv.Itoa(len(users)))
	r.fact("synced passkeys", fmt.Sprintf("%d (%.0f%%)", syncd, 100*float64(syncd)/math.Max(1, float64(len(cs)))))
	top := func(m map[string]int) string {
		type kv2 struct {
			k string
			n int
		}
		var xs []kv2
		for k, n := range m {
			xs = append(xs, kv2{k, n})
		}
		sort.Slice(xs, func(i, j int) bool { return xs[i].n > xs[j].n || xs[i].n == xs[j].n && xs[i].k < xs[j].k })
		var p []string
		for i, x := range xs {
			if i == 5 {
				break
			}
			p = append(p, fmt.Sprintf("%s %d", x.k, x.n))
		}
		return strings.Join(p, " · ")
	}
	r.fact("algorithms", top(algs))
	if len(models) > 0 {
		r.fact("authenticators", top(models))
	}
	return r
}

// ====================================================================
//  CTAP2 authenticatorGetInfo
// ====================================================================

var getInfoKeys = map[int64]string{1: "versions", 2: "extensions", 3: "aaguid", 4: "options", 5: "maxMsgSize", 6: "pinUvAuthProtocols",
	7: "maxCredentialCountInList", 8: "maxCredentialIdLength", 9: "transports", 10: "algorithms", 11: "maxSerializedLargeBlobArray",
	12: "forcePINChange", 13: "minPINLength", 14: "firmwareVersion", 15: "maxCredBlobLength", 16: "maxRPIDsForSetMinPINLength",
	17: "preferredPlatformUvAttempts", 18: "uvModality", 19: "certifications", 20: "remainingDiscoverableCredentials",
	21: "vendorPrototypeConfigCommands", 22: "attestationFormats", 23: "uvCountSinceLastPinEntry", 24: "longTouchForReset",
	25: "encIdentifier", 26: "transportsForReset", 27: "pinComplexityPolicy", 28: "pinComplexityPolicyURL", 29: "maxPINLength"}

// auditGetInfo grades an authenticatorGetInfo response (CTAP 2.1 §6.4):
// what the key can enforce (PIN, built-in UV, discoverable credentials).
func auditGetInfo(target string, b []byte) *Report {
	r := newReport(target, "authenticatorGetInfo")
	defer r.finalize()
	if len(b) > 0 && b[0] == 0x00 && len(b) > 1 && b[1]>>5 == 5 {
		b = b[1:] // CTAP status byte (success) in front of the map
	}
	v, err := decodeCBOR(b)
	if err != nil || v.Type != cborMap {
		r.add(SevCritical, "OFIDO-INFO-000", "parse", "Not a getInfo CBOR map", fmt.Sprint(err), "")
		return r
	}
	get := func(k int64) (cborValue, bool) { return v.mapGetInt(k) }
	strs := func(x cborValue) []string {
		var out []string
		for _, it := range x.Items {
			if s, ok := it.asText(); ok {
				out = append(out, s)
			}
		}
		return out
	}
	var versions []string
	if x, ok := get(1); ok {
		versions = strs(x)
	}
	r.fact("versions", strings.Join(versions, ", "))
	hasV := func(s string) bool { return slicesContains(versions, s) }
	switch {
	case len(versions) == 0:
		r.add(SevHigh, "OFIDO-INFO-001", "versions", "No versions reported", "", "")
	case !hasV("FIDO_2_0") && !hasV("FIDO_2_1") && !hasV("FIDO_2_1_PRE") && !hasV("FIDO_2_2"):
		r.add(SevHigh, "OFIDO-INFO-002", "versions", "U2F-only authenticator", strings.Join(versions, ", "), "No user verification or passkeys — FIDO2 is required for passwordless.")
	case !hasV("FIDO_2_1") && !hasV("FIDO_2_2"):
		r.add(SevLow, "OFIDO-INFO-003", "versions", "Pre-CTAP 2.1 authenticator", strings.Join(versions, ", "), "No credential management / minPINLength / alwaysUv on older firmware.")
	}
	if x, ok := get(3); ok {
		if a, ok := x.asBytes(); ok && len(a) == 16 {
			name := "unknown model"
			if info, ok := lookupAAGUID(a); ok {
				name = info.Name
				if badStatus[info.Status] {
					r.add(SevCritical, "OFIDO-INFO-004", "metadata", "Model flagged in the FIDO MDS: "+info.Status, info.Name, "")
				}
			}
			r.fact("aaguid", canonAAGUID(a)+" — "+name)
		}
	}
	opts := map[string]bool{}
	present := map[string]bool{}
	if x, ok := get(4); ok {
		for _, p := range x.Pairs {
			k, _ := p.K.asText()
			present[k] = true
			opts[k] = p.V.Type == cborSimple && p.V.Simple == 21
		}
	}
	var on, off []string
	for _, k := range []string{"plat", "rk", "clientPin", "up", "uv", "pinUvAuthToken", "credMgmt", "bioEnroll", "largeBlobs", "ep", "alwaysUv", "makeCredUvNotRqd", "setMinPINLength", "authnrCfg"} {
		if present[k] {
			if opts[k] {
				on = append(on, k)
			} else {
				off = append(off, k)
			}
		}
	}
	r.fact("options on", strings.Join(on, " "))
	if len(off) > 0 {
		r.fact("options off", strings.Join(off, " "))
	}
	switch {
	case !present["clientPin"] && !present["uv"]:
		r.add(SevHigh, "OFIDO-INFO-010", "uv", "No user verification capability (no PIN, no biometrics)", "", "Cannot satisfy userVerification: required — not suitable for passwordless.")
	case present["clientPin"] && !opts["clientPin"] && !opts["uv"]:
		r.add(SevMedium, "OFIDO-INFO-011", "uv", "PIN supported but not set", "clientPin=false", "Set a PIN, otherwise UV-required logins fail and anyone holding the key passes.")
	}
	if opts["makeCredUvNotRqd"] {
		r.add(SevMedium, "OFIDO-INFO-012", "uv", "Credentials can be created without user verification", "makeCredUvNotRqd=true", "Enable alwaysUv if the key's policy allows it.")
	}
	if opts["alwaysUv"] {
		r.fact("alwaysUv", "every operation needs PIN / biometrics ✔")
	}
	if !opts["rk"] {
		r.add(SevInfo, "OFIDO-INFO-013", "passkeys", "No discoverable credentials (passkeys)", "", "Only second-factor use with allowCredentials.")
	}
	if present["credMgmt"] == false && present["credentialMgmtPreview"] == false && opts["rk"] {
		r.add(SevLow, "OFIDO-INFO-014", "passkeys", "Passkeys without credential management", "", "Users cannot list or delete single passkeys — only a full reset.")
	}
	if opts["ep"] {
		r.fact("enterprise attestation", "enabled")
	}
	if x, ok := get(13); ok {
		if n, ok := x.asInt(); ok {
			r.fact("minPINLength", strconv.FormatInt(n, 10))
			if n < 6 {
				r.add(SevLow, "OFIDO-INFO-020", "pin", "Minimum PIN length below 6", strconv.FormatInt(n, 10), "Raise it with setMinPINLength where policy allows.")
			}
		}
	}
	if x, ok := get(6); ok {
		var ps []string
		two := false
		for _, it := range x.Items {
			n, _ := it.asInt()
			ps = append(ps, strconv.FormatInt(n, 10))
			two = two || n == 2
		}
		r.fact("pinUvAuthProtocols", strings.Join(ps, ", "))
		if !two && len(ps) > 0 {
			r.add(SevLow, "OFIDO-INFO-021", "pin", "Only pinUvAuthProtocol 1", "", "Protocol 2 (HMAC-SHA-256, AES-CBC with random IV) is preferred.")
		}
	}
	if x, ok := get(10); ok {
		var as []string
		for _, it := range x.Items {
			if a, ok := it.mapGetString("alg"); ok {
				n, _ := a.asInt()
				as = append(as, algName(n))
			}
		}
		r.fact("algorithms", strings.Join(as, ", "))
	}
	if x, ok := get(9); ok {
		r.fact("transports", strings.Join(strs(x), ", "))
	}
	if x, ok := get(2); ok {
		r.fact("extensions", strings.Join(strs(x), ", "))
	}
	if x, ok := get(14); ok {
		if n, ok := x.asInt(); ok {
			r.fact("firmwareVersion", fmt.Sprintf("%d (0x%x)", n, n))
		}
	}
	if x, ok := get(20); ok {
		if n, ok := x.asInt(); ok {
			r.fact("free passkey slots", strconv.FormatInt(n, 10))
			if n < 5 {
				r.add(SevLow, "OFIDO-INFO-022", "passkeys", "Almost no room for new passkeys", strconv.FormatInt(n, 10)+" slots left", "")
			}
		}
	}
	if x, ok := get(12); ok && x.Type == cborSimple && x.Simple == 21 {
		r.add(SevMedium, "OFIDO-INFO-023", "pin", "The authenticator demands a PIN change", "forcePINChange=true", "Change the PIN before use.")
	}
	if x, ok := get(19); ok {
		var cs []string
		for _, p := range x.Pairs {
			k, _ := p.K.asText()
			n, _ := p.V.asInt()
			cs = append(cs, fmt.Sprintf("%s %d", k, n))
		}
		r.fact("certifications", strings.Join(cs, ", "))
	}
	return r
}

// demoGetInfo: a CTAP 2.1 security key with a PIN that is not yet set.
func demoGetInfo() []byte {
	ag, _ := hex.DecodeString("2fc0579f811347eab116bb5a8db9202a")
	t, f := cborValue{Type: cborSimple, Simple: 21}, cborValue{Type: cborSimple, Simple: 20}
	arr := func(xs ...cborValue) cborValue { return cborValue{Type: cborArray, Items: xs} }
	return append([]byte{0}, encodeCBOR(cMap(
		cInt(1), arr(cText("U2F_V2"), cText("FIDO_2_0"), cText("FIDO_2_1")),
		cInt(2), arr(cText("credProtect"), cText("hmac-secret"), cText("largeBlobKey"), cText("credBlob"), cText("minPinLength")),
		cInt(3), cBytes(ag),
		cInt(4), cMap(cText("rk"), t, cText("up"), t, cText("plat"), f, cText("alwaysUv"), f, cText("credMgmt"), t,
			cText("authnrCfg"), t, cText("clientPin"), f, cText("largeBlobs"), t, cText("pinUvAuthToken"), t,
			cText("setMinPINLength"), t, cText("makeCredUvNotRqd"), t),
		cInt(6), arr(cInt(2), cInt(1)),
		cInt(9), arr(cText("nfc"), cText("usb")),
		cInt(10), arr(cMap(cText("alg"), cInt(-7), cText("type"), cText("public-key")), cMap(cText("alg"), cInt(-8), cText("type"), cText("public-key"))),
		cInt(13), cInt(4),
		cInt(14), cInt(328707),
		cInt(20), cInt(97),
	))...)
}
