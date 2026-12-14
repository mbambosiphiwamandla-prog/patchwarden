# Detection rules

Every rule reads logs the defender already holds. None of them sends a request, and none of them needs a vulnerable host to test against.

## Request rules (IIS W3C logs)

| Rule | Signal | Severity | ATT&CK |
| --- | --- | --- | --- |
| `PW-REQ-001` | Cookieless `(X(` session marker in the URI | high | T1190 |
| `PW-REQ-002` | Traversal sequences (`..%2f`, `%2e%2e`, `/..?`) | high | T1190 |
| `PW-REQ-003` | `WebResource.axd` request returning 5xx | medium | T1190 |
| `PW-REQ-004` | Inline code fragment in the URI | critical | T1190, T1059 |
| `PW-REQ-005` | Five or more 5xx responses inside a five-minute window | medium | T1190 |

Microsoft's guidance for CVE-2026-105519 points at exactly these request shapes: cookieless markers, traversal sequences, and `WebResource.axd` access that ends in server errors or unexpected access to protected pages.

## Host rules (process, image-load and file-create events)

| Rule | Signal | Severity | ATT&CK |
| --- | --- | --- | --- |
| `PW-HOST-001` | `w3wp.exe` starts `vbc.exe` or `csc.exe` | critical | T1190, T1059 |
| `PW-HOST-002` | `w3wp.exe` loads `App_Web_*.dll` | high | T1190 |
| `PW-HOST-003` | `w3wp.exe` starts `cmd.exe`, `powershell.exe`, `certutil.exe` and similar | critical | T1505.003, T1059 |
| `PW-HOST-004` | Executable file created under `\inetpub\wwwroot\` | critical | T1505.003 |

`PW-HOST-001` and `PW-HOST-002` follow the compile-and-child chain Microsoft named for CVE-2026-142748: the web worker starting a compiler, then loading the assembly it produced.

## Expected false positives

- **Development and build servers.** `w3wp.exe` starting `csc.exe` is normal on a host that compiles on purpose. The host's role should decide whether that is an alert.
- **Deployment tooling.** A file-create rule fires on any `.aspx` written into the web root, including a legitimate release. Correlate with the deployment window.
- **Shared 5xx bursts.** A broken upstream will produce a 5xx burst with no attacker involved. The rule is a prompt to look, not a verdict.
- **Internal scanners.** Authorised scanning will trip the traversal and cookieless rules. Expect internal hosts to show attempts; that is why attempts alone do not make a host P0.

## What these rules cannot see

- Encrypted or unlogged traffic, and any host that does not forward its IIS logs.
- Exploitation that never produces a distinctive request shape, if the attacker's traffic is shaped to look ordinary.
- Post-exploitation that never starts a child process or writes into the web root, such as in-memory activity inside `w3wp.exe`.
- Machine-key theft, which leaves no request signature at all. Microsoft's advice still applies: if compromise is suspected, replace the keys.
