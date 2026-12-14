# PatchWarden

**Inspired by the December 2026 IIS and ASP.NET week: CVE-2026-142748 (NemesIIS) and CVE-2026-105519.**

During that week the useful question stopped being "are we exposed?" and became "which servers are actually patched, and which ones are already being attacked?" PatchWarden answers that from the evidence a team already has: an inventory export and the logs it already collects.

It does not scan, probe, contact or test any host. It reads files.

```
$ python3 -m patchwarden triage --inventory fixtures/inventory/fleet.json --logs fixtures/logs
PatchWarden 1.0.0
Catalog: CVE-2026-105519, CVE-2026-142748   |   Inventory: fixtures/inventory/fleet.json (12 hosts)

SUMMARY
  hosts 12   in scope 10   verifiable 80%
  P0 2   P1 3   P2 4   P3 3   compromised 2   attempts seen 4

PRI  SCORE  HOST              STATE           FIND  EXPOSURE
P0     100  WEB-PRD-01        reboot-needed      6  internet
P0      90  WEB-PRD-05        patched            3  internet
P1      85  WEB-PRD-08        vulnerable         0  internet
P1      80  WEB-PRD-03        vulnerable         0  internet
P1      50  LEGACY-APP-02     vulnerable         0  internal
P2      70  WEB-DMZ-04        unverified         0  internet
...
```

## Why another scanner

A vulnerability scanner tells you what a host *might* be running. It cannot tell you whether the patch is installed, and it certainly cannot tell you whether the server was rebooted after the patch, which is exactly what Microsoft required for both of these CVEs. PatchWarden works from the other end: it takes the inventory and patch-management records a team already keeps, decides per host whether the closing update is installed *and active*, then joins that to what the logs already show.

Three outcomes matter, and the third is the one most tools skip:

| State | Meaning |
| --- | --- |
| `PATCHED` | Required update recorded, and the host rebooted after it |
| `VULNERABLE` | Required update missing |
| `PENDING_REBOOT` | Update installed, but the host has not rebooted since; the patch is not active |
| `UNKNOWN` | The evidence needed to decide is missing |
| `NOT_APPLICABLE` | Host is outside the baseline's scope (wrong OS, no IIS, no ASP.NET) |

`UNKNOWN` is a first-class result. A host with no update inventory is not a clean host, and the report says so instead of quietly scoring it green.

## What it does

- Loads CVE baselines from JSON (`catalog/*.json`): who is affected, which update closes it, whether a reboot is required, and which telemetry to look for.
- Reads a host inventory export: OS version, IIS and ASP.NET, installed updates with dates, last reboot, exposure, criticality.
- Reads IIS access logs (W3C extended) and host event logs (JSON lines): process starts, image loads, file creates.
- Fires detection rules for exploitation attempts and post-exploitation evidence, mapped to MITRE ATT&CK.
- Correlates the two: a vulnerable host with attempted exploitation outranks a vulnerable host nobody has touched, and a patched host with a webshell in its web root is still P0.
- Ranks hosts P0 to P3 with a 0-100 score, a factor breakdown, and concrete next actions.
- Names hosts that appear in the logs but not in the inventory. A server nobody inventoried is the one most likely to be missed.
- Writes console, JSON, SARIF 2.1.0 and a self-contained HTML report.
- Exits non-zero on a chosen priority threshold, so it can gate a pipeline.

## What it does not do

- No scanning, no HTTP requests, no exploitation, no credential use. Every input is a file.
- No live host query. If the inventory is wrong, the verdict is wrong, and the tool shows you where it is thin.
- No claim that a patched host is clean. Patching does not remove access an attacker already gained; the report says that on every compromised host.

## Install

Python 3.9 or newer, standard library only.

```
git clone https://github.com/mbambosiphiwamandla-prog/patchwarden
cd patchwarden
python3 -m patchwarden --help
```

## Use

Run the fixture fleet (synthetic data, 12 hosts, 5 log files):

```
python3 -m patchwarden triage --inventory fixtures/inventory/fleet.json --logs fixtures/logs
```

Patch verdicts only, no logs:

```
python3 -m patchwarden verify --inventory fixtures/inventory/fleet.json
```

Detections only, no inventory:

```
python3 -m patchwarden detect --logs fixtures/logs
```

Machine-readable output:

```
python3 -m patchwarden triage --inventory fleet.json --logs logs/ --format json  --out report.json
python3 -m patchwarden triage --inventory fleet.json --logs logs/ --format sarif --out report.sarif
python3 -m patchwarden triage --inventory fleet.json --logs logs/ --format html  --out report.html
```

Gate a pipeline:

```
python3 -m patchwarden triage --inventory fleet.json --logs logs/ --fail-on P1
```

Add or change a baseline:

```
python3 -m patchwarden catalog          # list and validate
```

## Commands

| Command | Purpose |
| --- | --- |
| `triage` | Patch verdicts plus detections, ranked, in console/JSON/SARIF/HTML |
| `verify` | Patch verdicts only |
| `detect` | Detection rules only |
| `catalog` | List and validate the loaded baselines |
| `harness` | Run the fixture fleet and compare it to the recorded expectations |

## Detection rules

| Rule | What it looks for | Severity |
| --- | --- | --- |
| `PW-REQ-001` | Cookieless `(X(` session marker in the URI | high |
| `PW-REQ-002` | Path traversal sequences in the URI | high |
| `PW-REQ-003` | `WebResource.axd` request returning a server error | medium |
| `PW-REQ-004` | Inline code fragment in the URI | critical |
| `PW-REQ-005` | Burst of 5xx responses on one host | medium |
| `PW-HOST-001` | `w3wp.exe` starting `vbc.exe` or `csc.exe` | critical |
| `PW-HOST-002` | `w3wp.exe` loading an `App_Web_*.dll` | high |
| `PW-HOST-003` | `w3wp.exe` starting a shell or reconnaissance binary | critical |
| `PW-HOST-004` | Executable file created under the web root | critical |

Samples in reports are masked: the request path is kept, the query string is replaced with `[query redacted]`, so a report never reproduces a payload. Details and false-positive notes: [docs/DETECTIONS.md](docs/DETECTIONS.md).

## How a verdict is reached

Short version: scope first, then the update, then the reboot. The full reasoning, including every `UNKNOWN` path, is in [docs/METHODOLOGY.md](docs/METHODOLOGY.md).

## Adding a CVE

A baseline is data, not code. Copy a file in `catalog/`, change the CVE, the affected versions and the update that closes it, then run `python3 -m patchwarden catalog` to validate it. See [docs/BASELINES.md](docs/BASELINES.md).

## Tests

```
python3 -m unittest discover -s tests -t .
python3 -m patchwarden harness
```

159 tests cover catalog validation, inventory parsing, every verdict path, both log parsers, every detection rule, prioritisation, scoring, all four report formats and the CLI. The harness runs the 12-host fixture fleet and checks each host's state, priority and fired rules against `fixtures/expected/fleet_triage.json`.

## Honest limits

[docs/LIMITATIONS.md](docs/LIMITATIONS.md) lists what this tool cannot see: inventory gaps, log coverage, rule false positives, and the difference between "patched" and "clean".

## Sources

- Microsoft Security Blog, *Critical ASP.NET and IIS vulnerabilities: Exploitation, mitigation, and Microsoft guidance*, 11 December 2026: https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/
- Searchlight Cyber, *NemesIIS: Pre-Authentication Remote Code Execution in Microsoft IIS and ASP.NET Framework*, 8 December 2026: https://www.slcyber.io/research/nemesiis

## About

Part of my **#100ProjectsOfCybersecurity** series: one project a day, each one built to answer a question I would actually be asked in a security role. I hold the ISC2 Certified in Cybersecurity (CC). I designed this project and built it with AI assistance; the fixtures are synthetic and no real host, account or address appears anywhere in the repository.

MIT licensed. See [LICENSE](LICENSE).
