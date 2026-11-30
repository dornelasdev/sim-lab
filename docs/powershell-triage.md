# PowerShell triage on WS01

## Prepare

With Docker Desktop running, reconcile the lab manager so it has the PowerShell
rule mount. Select **PowerShell triage** in either interface, or prepare from the
CLI.

```bash
docker compose -f integrations/wazuh/compose.yaml up -d
uv run simlab prepare powershell-triage
```

Successful preparation should report four evidence events and one Wazuh
rule-test match, `100120`. Open the saved evaluation through `uv run simlab tui`
or `uv run simlab web`. Reviewing the saved case works with Docker stopped.

## Investigate

1. Open the match and inspect the corresponding process creation event.
2. Use **Earlier activity** in Context to compare the two launches. What was
   the same, and what changed?
3. Use **Script blocks**, then correlate by host, nearby time, and process ID.
   Compare the hexadecimal `NewProcessId` in `4688` with the decimal system
   process ID in `4104`.
4. Shortlist supporting records and record what the supplied evidence establishes.
   In the assessment, identify what you would request to verify the script's
   provenance, the user's intent, and subsequent activity.

## Evidence boundaries

- The case reuses the corporate environment and applies a workstation monitoring
  profile to the saved `WS01` snapshot for this exercise.
- The model assumes process creation auditing and command-line capture for
  Windows Security event `4688`. Windows PowerShell 5.1 Script Block Logging
  supplies `4104` in the PowerShell Operational channel.
- Wazuh assesses the two `4688` records using a rule on parent and child process
  images. The two `4104` records are available to the analyst for correlation.
  The rule-test match time is Wazuh processing time.
- All records are synthetic, with harmless script content stored as text.
  Script completion, original file provenance, email delivery, and subsequent
  host activity are outside the supplied timeline.

See [Microsoft's event 4688 reference](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4688)
and [Windows PowerShell logging reference](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging?view=powershell-5.1).
