# Inventory format

`--inventory` takes one JSON file: either an object with a `hosts` list, or a bare list of hosts.

```json
{
  "generated_at": "2026-12-14T18:15:00Z",
  "source": "patch-management export",
  "hosts": [
    {
      "hostname": "WEB-PRD-01",
      "os_family": "windows-server",
      "os_version": "2019",
      "roles": ["iis"],
      "aspnet": {"present": true, "versions": ["4.8"]},
      "internet_facing": true,
      "criticality": "tier1",
      "managed": true,
      "agent_last_seen": "2026-12-14T17:40:00Z",
      "last_reboot": "2026-11-02T03:12:00Z",
      "updates": [
        {
          "component": "dotnet-framework",
          "version": "4.8",
          "release": "2026-12",
          "title": ".NET Framework 4.8 security update (December 2026)",
          "installed_at": "2026-12-09T02:10:00Z"
        }
      ]
    }
  ]
}
```

| Field | Notes |
| --- | --- |
| `hostname` | Matched to log hostnames case-insensitively |
| `os_family` | `windows-server` for the shipped baselines |
| `os_version` | `2012`, `2012 R2`, `2016`, `2019`, `2022`, `2025` |
| `roles` | Lower-case; `iis` is what the baselines look for |
| `aspnet.present` | `true`, `false`, or omit when unknown |
| `internet_facing` | Boolean; anything else is treated as internal and warned about |
| `criticality` | `tier1`, `tier2`, `tier3` |
| `managed` | Whether the agent covers the host |
| `agent_last_seen` | ISO-8601; older than 72 hours raises a staleness warning |
| `last_reboot` | ISO-8601; required to confirm a reboot-dependent patch is active |
| `updates[].component` | `dotnet-framework`, `windows`, `iis`, or your own vocabulary |
| `updates[].release` | `YYYY-MM`, the month the update shipped |
| `updates[].installed_at` | ISO-8601; without it the reboot cannot be checked |

Anything missing is treated as missing evidence, not as a clean result. The tool records a warning and, where the gap blocks the verdict, returns `UNKNOWN` with the reason.

## Turning an export into this shape

Most patch-management, EDR and CMDB exports can produce this with a query. Keep the mapping outside this tool: export, map, then run. If a field cannot be produced, leave it out and let the report show `UNKNOWN` rather than filling it with a default.
