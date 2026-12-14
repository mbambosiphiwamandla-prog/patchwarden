# Limitations

Written down on purpose. A triage tool is only as good as its evidence, and a report that hides its blind spots is worse than no report.

## Evidence

- **The inventory is assumed true.** PatchWarden does not verify that an update is really installed. If the export says December and the server says November, the report says patched.
- **Reboot confirmation needs a reboot timestamp.** Hosts without one come back `UNKNOWN`, which is honest but not useful until the field is collected.
- **Stale agents lie quietly.** A host whose agent stopped reporting still has an inventory. The tool warns after 72 hours, but a warning is not a correction.
- **Log coverage is uneven.** A host that forwards no IIS logs shows no attempts, which reads as quiet rather than unmonitored.
- **Logs mention hosts the inventory does not.** The report names them, but it cannot rank them, because there is no patch evidence to rank them on.
- **Parsers read whole files into memory.** Rotate or trim a multi-gigabyte log before pointing the tool at it.

## Detection

- **Request rules are signatures.** An attacker who avoids cookieless markers and traversal sequences produces nothing for `PW-REQ-001` to `PW-REQ-004`.
- **Host rules need process telemetry.** Without process and file events, the post-exploitation rules cannot fire, and a compromised host can look patched and quiet.
- **Machine-key theft is invisible here.** Microsoft's guidance is to replace the keys when compromise is suspected; no log rule can confirm or rule it out.
- **False positives are expected.** Build servers, deployments and authorised scanners will fire rules. See [DETECTIONS.md](DETECTIONS.md).

## Scope

- **Two baselines ship.** This is a method with worked examples, not a vulnerability database. Adding a CVE is a data change (see [BASELINES.md](BASELINES.md)); nobody should treat the shipped catalog as coverage.
- **Windows and IIS only.** The model would stretch to other components, but the shipped rules do not.
- **Patched is not clean.** A patched host with a webshell is still compromised, and the report says so rather than closing the ticket.

## What it replaces

Nothing. It sits between the scanner (what is running) and the patch console (what was deployed) and answers the question neither of them answers on its own: is the fix actually in effect, and did anyone try to exploit the gap while it was open.
