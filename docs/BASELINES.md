# Adding a CVE baseline

A baseline is one JSON file in `catalog/`. Nothing in the code knows about a specific CVE.

```json
{
  "cve": "CVE-2026-142748",
  "name": "NemesIIS",
  "title": "Pre-authentication remote code execution in the ASP.NET runtime compilation pipeline",
  "component": "aspnet",
  "severity": "critical",
  "impact": "Unauthenticated remote code execution with the application's permissions",
  "reboot_required": true,
  "applicability": {
    "os_families": ["windows-server"],
    "os_versions": ["2012", "2012 R2", "2016", "2019", "2022", "2025"],
    "roles_any": ["iis"],
    "requires_aspnet": true
  },
  "requirements": [
    {
      "id": "dotnet-2026-12",
      "component": "dotnet-framework",
      "min_release": "2026-12",
      "label": ".NET Framework security update, December 2026 (released 8 Dec 2026)"
    }
  ],
  "references": ["https://example.invalid/advisory"],
  "telemetry": ["Host: w3wp.exe spawning vbc.exe or csc.exe"],
  "notes": ["Reboot required."]
}
```

## Rules

- `cve` must look like `CVE-YYYY-NNNN`; duplicates across files are rejected.
- `applicability.os_families` and `os_versions` must be non-empty lists.
- Every requirement needs `component`, `min_release` (`YYYY-MM`) and `label`.
- `alternatives` lists other component and release pairs that also satisfy the requirement. Use it for superseded updates and for out-of-band fixes.
- `references` must be non-empty: a baseline without a source is a rumour.
- `reboot_required` decides whether the reboot check runs at all.

Validate after editing:

```
python3 -m patchwarden catalog
```

## Sourcing

Write the baseline from the vendor advisory, not from a news article. For the two shipped baselines, Microsoft's 11 December 2026 post is the source for the affected components, the patch dates, the supersedence rule and the reboot requirement; Searchlight Cyber's research is the source for the affected Windows Server range.
