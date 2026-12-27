<h1 align="center">🦉 OFIDO</h1>

<p align="center"><b>FIDO2 / WebAuthn Inspector &amp; Verifier</b><br/>
CBOR · COSE · Attestation · Assertion · MDS · CTAP2 · Grade</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OPass-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OPass"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Go 1.22+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 2.0.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OFIDO/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Test only systems and credentials you own or are
> authorised to assess. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OFIDO is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OFIDO is an offline **FIDO2 / WebAuthn inspector and verifier** written in Go. It
decodes the raw building blocks of WebAuthn — CBOR, COSE keys, authenticator data,
attestation objects and CTAP2 responses — and **cryptographically verifies** them:
registration attestation (packed, TPM, and the x5c certificate chain) and login
assertions (ECDSA / RSA / Ed25519 signatures), against the origin, RP ID, challenge
and stored signature counter, so it catches cloned authenticators, wrong origins and
weak algorithms. It audits the options JSON your relying party sends, audits a stored
credential store, grades a CTAP2 `authenticatorGetInfo`, looks up authenticator
models via the FIDO MDS, and can generate signed good-and-malicious test vectors for
your server. Every check is graded and reports export as `txt`, Markdown, JSON, CSV
or SARIF.

---

## 💭 Why I built this

WebAuthn is wonderful until something fails, and then you are staring at a wall of
base64url and CBOR with no idea whether the signature is wrong, the origin is wrong,
or the authenticator is cloned. The browser won't tell you, and the server logs say
"verification failed". I wanted a tool that takes the raw credential JSON, decodes
every layer, verifies the crypto itself, and says in plain words exactly which check
failed and why — offline, so I can replay a captured ceremony long after it happened.
That is OFIDO.

— Khaled.s.Haddad

---

## ✨ Features

- **Full decode** — CBOR to diagnostic notation, COSE / PEM keys, authenticator-data
  flags, attestation objects and CTAP2 `authenticatorGetInfo`
- **Cryptographic verification** — registration attestation (packed, TPM, x5c chain)
  and login assertions (ECDSA, RSA, Ed25519), against origin, RP ID, challenge and
  signature counter (clone detection)
- **Relying-party audits** — the creation / request options your server sends
  (challenge, RP ID, user.id PII, algorithms, UV, timeout) and a stored credential
  store (duplicate ids, shared keys, weak algorithms, stale / single-key users)
- **Auto & batch** — auto-detect an artifact and audit it (`--auto FILE`), or audit
  every artifact in a directory in one run (`--batch DIR`)
- **FIDO MDS** — model names, roots and status reports from an MDS3 BLOB, with
  AAGUID lookup
- **Test-vector generation** — signed good and malicious registration / login vectors
  for your server
- **Posture grading** A+ to F with MITRE-style findings; reports as `txt`, `md`,
  `json`, `csv` or `sarif`
- **Reference** — flags, attestation formats, algorithms, CTAP, extensions and flow
- **Interactive menu** with an in-app help page, a demo and a self-test
- Standard library only — no third-party modules, a single static binary

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OFIDO` from the
[v2.0.0 release](https://github.com/owlsecx/OFIDO/releases/tag/v2.0.0):

```bash
chmod +x OFIDO
./OFIDO
```

**From source:**

```bash
git clone https://github.com/owlsecx/OFIDO.git
cd OFIDO
go build -o OFIDO .
./OFIDO
# or install it into your Go bin directory:
go install github.com/owlsecx/OFIDO@latest
```

---

## 🚀 Usage

Run `OFIDO` with no arguments for the interactive menu, or drive it from the command
line (inputs may be a file, hex or base64):

```bash
# verify a browser PublicKeyCredential JSON against an origin
OFIDO --response cred.json --origin https://example.com

# verify a registration attestation
OFIDO --attestation attObj.b64 --clientdata clientData.json --origin https://example.com

# verify a login assertion with clone detection
OFIDO --authdata ad.bin --signature sig.bin --clientdata cd.json \
      --credential key.cose --origin https://example.com --prev-count 7

# audit the options JSON your server issues
OFIDO --options create-options.json --origin https://example.com

# audit a stored credential store
OFIDO --credstore creds.json

# auto-detect an artifact and audit it, or audit a whole directory
OFIDO --auto cred.json --origin https://example.com
OFIDO --batch ./artifacts --origin https://example.com

# decode CBOR / inspect a COSE key / look up a model
OFIDO --cbor a1636b65790d
OFIDO --aaguid f8a011f38c0a4d15800617111f9edc7d

# generate signed test vectors for your server
OFIDO --gen-tests ./vectors --origin https://example.com

# see it work on synthetic data
OFIDO --demo
```

Run `OFIDO --help` for every flag.

---

## 🗂️ Project layout

```
main.go        command-line entry point, flag handling and the run pipeline
ui.go          terminal colours, banner, prompts and tables
report.go      finding model, grading and txt/md/json/csv/sarif export
cbor.go        CBOR decoder / encoder and diagnostic notation
authdata.go    authenticator-data flags and attested-credential parsing
cose.go        COSE key parsing, algorithms and signature verification
mds.go         FIDO MDS and built-in AAGUID lookup
input.go       input loading, decoding and ceremony / response parsing
checks.go      WebAuthn checks: client data, RP ID, auth data, attestation, x5c
tpm.go         TPM attestation statement parsing and verification
audit.go       registration / authentication / options / credstore / getinfo audits
gentests.go    signed good + malicious test-vector generation
ref.go         reference tables (flags, formats, CTAP, extensions, AAGUIDs)
tui.go         interactive menu and screens
help.go        in-app help pages
selftest.go    synthetic credential builders, demo and self-tests
```

---

## 🔍 Transparency

OFIDO is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
It never contacts the network and uses only the Go standard library; it reads the
credentials, options and MDS files you give it and writes a report (or test vectors)
only when you ask. The cryptographic verification is done locally, in code you can
read. Verify it yourself — read `checks.go` and `cose.go`.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OFIDO/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
