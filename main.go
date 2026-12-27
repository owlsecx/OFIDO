// ============================================================
//
//	OFIDO — FIDO2 / WebAuthn Inspector & Verifier
//	Author  : khaled.s.haddad
//	Website : owlsec.org
//	Language: Go (stdlib only) — OWL suite
//
//	Verifies WebAuthn ceremonies offline the way a relying party must:
//	clientDataJSON (type, origin, challenge, crossOrigin), rpIdHash,
//	authenticator flags (UP/UV/BE/BS), signCount clone detection,
//	credential COSE keys, and the cryptographic signatures — attestation
//	statements (packed, fido-u2f, apple, android-key, tpm, none) with
//	x5c chain checks against --roots or the FIDO MDS3 blob, and
//	assertion signatures against the stored credential key.
//	Accepts raw CBOR / hex / base64 or a browser's PublicKeyCredential
//	JSON. Nothing is sent anywhere.
//
// ============================================================
package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
)

const APPNAME = "OFIDO"

const SUITE = "Owl Identity Suite"

const TAGLINE = "FIDO2 / WebAuthn Inspector & Verifier"

const SUBLINE = "Signatures · Attestation · MDS · RP Options · Credential Store · getInfo · Test Gen"

const VERSION = "2.0.0"

const AUTHOR = "khaled.s.haddad"

const WEBSITE = "owlsec.org"

func defaultStr(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// ====================================================================
//  INTERACTIVE TUI
// ====================================================================

var lastReport *Report

var policy checkOpts

// ====================================================================
//  CLI
// ====================================================================

func usage() {
	banner()
	fmt.Print(`USAGE:
  OFIDO --response FILE [policy]                 browser PublicKeyCredential JSON
  OFIDO --attestation X [--clientdata Y]         registration (X/Y: file, hex or base64)
  OFIDO --authdata X --signature S --clientdata Y --credential KEY   login
  With no flags the interactive TUI starts.

POLICY:
  --origin URL          Expected origin (exact match)
  --rpid ID             Expected RP ID (default: origin host or a parent domain)
  --challenge B64       Challenge the server issued (base64url or hex)
  --prev-count N        Stored signCount (detects cloned authenticators)
  --credential KEY      Stored credential key: COSE, PEM/DER SPKI, attestation object or registration JSON
  --require-uv          Missing UV is HIGH instead of MEDIUM
  --device-bound        Reject synced (backup-eligible) passkeys
  --roots PEM           Trusted attestation roots for x5c chains
  --mds FILE            FIDO MDS3 BLOB (JWT or JSON): model names, roots, status reports

RELYING-PARTY AUDITS:
  --options FILE        Audit the creation / request options JSON your server sends
                        (challenge, rp.id vs --origin, user.id PII, algorithms, UV, timeout)
  --credstore FILE      Audit stored credentials (CSV or JSON array): duplicate IDs, shared
                        keys, weak algorithms, MDS-flagged models, single-key users, stale
  --getinfo X           Grade a CTAP2 authenticatorGetInfo response (CBOR file / hex / base64)
  --gen-tests DIR       Write signed good + malicious registration / login vectors for
                        your server (needs --origin; --rpid, --challenge optional)

TOOLS:
  --cbor X              Decode CBOR to diagnostic notation
  --cose X              Inspect a COSE / PEM key
  --aaguid HEX          Look up an authenticator model
  --ref TOPIC           flags | formats | algs | ctap | extensions | getinfo | aaguids | flow

OUTPUT:
  --format FMT          txt | md | json | csv | sarif   (default: coloured report)
  --output FILE         Write the report to FILE
  --demo                Registration, a valid login and a phished login (real signatures)
  --selftest            Every attestation format and algorithm with real keys, plus fuzzing
  --no-color, --version

EXIT CODES:
  0 accept · 1 error · 3 reject (HIGH or CRITICAL finding)

EXAMPLES:
  OFIDO --response reg.json --origin https://example.com --challenge Zm9vYmFy...
  OFIDO --response login.json --origin https://example.com --credential reg.json --prev-count 41
  OFIDO --attestation attobj.b64 --clientdata cdj.json --mds blob.jwt
  OFIDO --cbor a363666d74...
  OFIDO --options create-options.json --origin https://example.com
  OFIDO --credstore credentials.csv --mds blob.jwt
  OFIDO --gen-tests ./webauthn-vectors --origin https://example.com
`)
}

func main() { os.Exit(run()) }

func run() int {
	fs := flag.NewFlagSet(APPNAME, flag.ContinueOnError)
	fs.Usage = usage
	var (
		response    = fs.String("response", "", "")
		attestation = fs.String("attestation", "", "")
		authdata    = fs.String("authdata", "", "")
		clientdata  = fs.String("clientdata", "", "")
		signature   = fs.String("signature", "", "")
		credential  = fs.String("credential", "", "")
		origin      = fs.String("origin", "", "")
		rpid        = fs.String("rpid", "", "")
		challenge   = fs.String("challenge", "", "")
		prevCount   = fs.Uint("prev-count", 0, "")
		requireUV   = fs.Bool("require-uv", false, "")
		deviceBound = fs.Bool("device-bound", false, "")
		roots       = fs.String("roots", "", "")
		mds         = fs.String("mds", "", "")
		cborIn      = fs.String("cbor", "", "")
		coseIn      = fs.String("cose", "", "")
		aaguid      = fs.String("aaguid", "", "")
		ref         = fs.String("ref", "", "")
		format      = fs.String("format", "", "")
		output      = fs.String("output", "", "")
		demo        = fs.Bool("demo", false, "")
		self        = fs.Bool("selftest", false, "")
		nocol       = fs.Bool("no-color", false, "")
		ver         = fs.Bool("version", false, "")
		optionsIn   = fs.String("options", "", "")
		credstore   = fs.String("credstore", "", "")
		getinfo     = fs.String("getinfo", "", "")
		gentests    = fs.String("gen-tests", "", "")
		auto        = fs.String("auto", "", "")
		batch       = fs.String("batch", "", "")
	)
	if err := fs.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}
	if *nocol {
		noColor = true
	}
	fail := func(err error) int { errMsg(err.Error()); return 1 }
	if *mds != "" {
		n, err := loadMDS(*mds)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(os.Stderr, "# MDS: %d models from %s\n", n, mdsLoaded)
	}
	o := checkOpts{origin: *origin, rpID: *rpid, prevCount: uint32(*prevCount), requireUV: *requireUV, deviceBound: *deviceBound}
	if *challenge != "" {
		b, err := decodeText(*challenge)
		if err != nil {
			return fail(fmt.Errorf("--challenge: %v", err))
		}
		o.challenge = b
	}
	if *roots != "" {
		rs, err := loadRoots(*roots)
		if err != nil {
			return fail(err)
		}
		o.roots = rs
	}
	if *credential != "" {
		ck, err := loadCredentialKey(*credential)
		if err != nil {
			return fail(fmt.Errorf("--credential: %v", err))
		}
		o.credKey = ck
	}
	var r *Report
	switch {
	case *ver:
		fmt.Printf("%s v%s — %s\n", APPNAME, VERSION, TAGLINE)
		return 0
	case *batch != "":
		return runBatch(*batch, o, *format, *output)
	case *auto != "":
		r2, kind, err := autoFromArg(*auto, o)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(os.Stderr, "# auto-detected: %s\n", kind)
		r = r2
	case *self:
		if runSelfTest() != 0 {
			return 1
		}
		return 0
	case *demo:
		banner()
		for i, x := range runDemo() {
			if i > 0 {
				fmt.Println()
			}
			printReport(x)
		}
		return 0
	case *ref != "":
		banner()
		if err := printRef(*ref); err != nil {
			return fail(err)
		}
		return 0
	case *cborIn != "":
		b, err := loadBytes(*cborIn)
		if err != nil {
			return fail(err)
		}
		v, err := decodeCBOR(b)
		if err != nil {
			return fail(err)
		}
		fmt.Println(v.pretty(0))
		return 0
	case *coseIn != "":
		ck, err := loadCredentialKey(*coseIn)
		if err != nil {
			return fail(err)
		}
		r = newReport(*coseIn, "cose")
		r.Stats = ck.summarize()
		if ck.Err != "" {
			r.add(SevHigh, "OFIDO-COSE-000", "cose", "Key is not usable", ck.Err, "")
		}
		r.finalize()
	case *gentests != "":
		if *origin == "" {
			return fail(errors.New("--gen-tests DIR needs --origin https://your.site (and optionally --rpid, --challenge)"))
		}
		m, err := genTests(*gentests, *origin, *rpid, o.challenge)
		if err != nil {
			return fail(err)
		}
		if *format == "json" {
			b, _ := json.MarshalIndent(m, "", "  ")
			writeOut(string(b)+"\n", *output)
		} else {
			banner()
			sectionHeader("Relying-Party Test Vectors")
			printGen(*gentests, m)
		}
		return 0
	case *optionsIn != "":
		data, err := os.ReadFile(*optionsIn)
		if err != nil {
			return fail(err)
		}
		r = auditOptions(*optionsIn, data, o)
	case *credstore != "":
		cs, err := loadCredStore(*credstore)
		if err != nil {
			return fail(err)
		}
		r = auditCredStore(*credstore, cs)
	case *getinfo != "":
		b, err := loadBytes(*getinfo)
		if err != nil {
			return fail(err)
		}
		r = auditGetInfo(*getinfo, b)
	case *aaguid != "":
		b, err := hex.DecodeString(strings.ReplaceAll(*aaguid, "-", ""))
		if err != nil || len(b) != 16 {
			return fail(errors.New("--aaguid needs 16 bytes of hex"))
		}
		r = newReport(canonAAGUID(b), "aaguid")
		if x, ok := lookupAAGUID(b); ok {
			r.fact("authenticator", x.Name)
			r.fact("source", x.Source)
			if x.Status != "" {
				r.fact("mds status", x.Status)
			}
			if badStatus[x.Status] {
				r.add(SevCritical, "OFIDO-MDS-001", "metadata", "Model has status "+x.Status, x.Name, "")
			}
		} else {
			r.add(SevInfo, "OFIDO-AAGUID-001", "metadata", "AAGUID unknown", canonAAGUID(b), "Load the MDS blob with --mds.")
		}
		r.finalize()
	case *response != "":
		data, err := os.ReadFile(*response)
		if err != nil {
			return fail(err)
		}
		c, err := parseResponseJSON(data)
		if err != nil {
			return fail(err)
		}
		r = auditCeremony(*response, c, o)
	case *attestation != "":
		b, err := loadBytes(*attestation)
		if err != nil {
			return fail(err)
		}
		var cd []byte
		if *clientdata != "" {
			cd = loadClientData(*clientdata)
		}
		r = auditRegistration(*attestation, b, cd, o)
	case *authdata != "":
		b, err := loadBytes(*authdata)
		if err != nil {
			return fail(err)
		}
		var cd, sig []byte
		if *clientdata != "" {
			cd = loadClientData(*clientdata)
		}
		if *signature != "" {
			if sig, err = loadBytes(*signature); err != nil {
				return fail(fmt.Errorf("--signature: %v", err))
			}
		}
		r = auditAuthentication(*authdata, b, cd, sig, o)
	case len(os.Args) == 1 || *mds != "":
		policy = o
		mainMenu()
		return 0
	default:
		usage()
		return 1
	}
	if *format == "" && *output == "" {
		banner()
		printReport(r)
	} else {
		s, err := render(r, *format)
		if err != nil {
			return fail(err)
		}
		if err := writeOut(s, *output); err != nil {
			return fail(err)
		}
	}
	if strings.HasPrefix(r.Verdict, "REJECT") {
		return 3
	}
	return 0
}
