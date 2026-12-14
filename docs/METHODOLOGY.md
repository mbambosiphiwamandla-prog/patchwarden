# How PatchWarden reaches a verdict

For each host and each baseline, the tool asks three questions in order and stops at the first one it cannot answer from evidence.

## 1. Is this baseline in scope for this host?

The baseline declares `os_families`, `os_versions`, the roles it applies to, and whether ASP.NET must be present.

- Wrong OS family, wrong Windows Server version, or the host does not run IIS: `NOT_APPLICABLE`.
- The host runs IIS but ASP.NET presence is not recorded: `UNKNOWN`. Guessing here is how a host ends up wrongly marked safe.

## 2. Is the closing update installed?

Each baseline has one or more requirements. A requirement is satisfied by any recorded update whose component matches and whose release is at or after the required month. Requirements can list alternatives, which is how the December 2026 case is modelled: the December 10 out-of-band IIS update supersedes the December 8 Windows update, so either satisfies CVE-2026-105519.

- Any requirement unsatisfied: `VULNERABLE`, with the missing update named.
- No update inventory at all: `UNKNOWN`.

## 3. Is the patch actually active?

Both December 2026 updates required a reboot, and Microsoft was explicit that restarting IIS or recycling an application pool does not count. So the tool compares the host's last reboot to the install time of the newest matched update.

- Installed after the last reboot: `PENDING_REBOOT`. The patch is on disk, not in memory.
- Last reboot not recorded, or install time missing: `UNKNOWN`.
- Rebooted after the install: `PATCHED`.

## Correlation

The worst state across the loaded baselines becomes the host's state. Detections are attached to the host by name, case-insensitively.

| Priority | Condition |
| --- | --- |
| P0 | Any post-exploitation evidence, or a vulnerable or pending-reboot host with exploitation attempts |
| P1 | Vulnerable or pending reboot, no attempts seen |
| P2 | Patch state unverified, or patched with attempts seen |
| P3 | Patched and quiet, or out of scope |

## Score

The score is a capped sum, so it can be explained line by line:

| Factor | Points |
| --- | --- |
| Internet facing | 40, internal 15 |
| Vulnerable | 35, pending reboot 25, unknown 20, patched 0 |
| Post-exploitation evidence | 40, attempts only 15 |
| Criticality | tier1 10, tier2 5, tier3 0 |

Out-of-scope hosts score zero: this run is about the loaded CVEs, not about general host risk.

## Why `UNKNOWN` is not treated as safe

An inventory that has no patch data for a host is not evidence that the host is patched. Reporting it as clean would put the one host nobody checked at the bottom of the list, which is exactly where a real attacker wants it. `UNKNOWN` hosts score 20 points and sit at P2, with the missing evidence named in the action.
