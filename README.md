# SimLab

A SOC L1 practice lab with reproducible simulated Windows telemetry and real
Wazuh rule-test evaluation. Practice alert triage, evidence correlation, and
assessment without running a complete Active Directory environment.

## Setup

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/). Once dependencies
are installed, exercises marked offline and saved investigations work offline.

```bash
uv sync
uv run simlab tui
```

## Investigation workflow

Choose **Start investigation → Prepare case → Open investigation**.

Choose **Corporate activity (offline)** for the Windows authentication alert or
**Corporate PowerShell (offline)** for the workstation alert. Both cases share
routine Windows, Linux, and firewall records from the same corporate
environment. Each case has its own evidence scope, recorded Wazuh rule-test
results, and assessment. See the [corporate activity guide](docs/corp-activity.md).

Choose **Branch office (offline)** to investigate a workstation alert with a
different inventory and logging coverage. See the [branch office guide](docs/branch-office.md).

Start the local manager with `docker compose -f integrations/wazuh/compose.yaml up -d`
before preparing **Password spray** or **PowerShell triage**.

The first exercise combines repeated single-account failures, a successful
interactive logon, and a suspected NTLM password spray. Preparation supplies
15 Windows events and collects two independent matches from the real Wazuh
4.14.7 engine. Generation and submission happen behind the interface; no manual
export or log pasting is needed.

Work through **Alert → Evidence → Context → Assessment**:

- Review each Wazuh match and its supporting events.
- Filter evidence by time, account, observer host, source IP, or event ID.
- Use inventory context and Windows event-ID notes to guide investigative pivots.
- Select evidence and save your reasoning as a separate assessment and report.

Choose **PowerShell triage** for a workstation investigation on `WS01`. It
contains two process creations and two corresponding script block records.
Wazuh evaluates the process records, and you can pivot to **Script blocks**
in Context to investigate the match. See the [PowerShell exercise](docs/powershell-triage.md).

Choose **Open prepared investigation** to resume without preparing again.
Saved evidence and engine results are read-only. Reopening the same evaluation
restores its latest saved assessment; changed saves retain earlier snapshots.

For command-line preparation:

```bash
uv run simlab prepare password-spray
uv run simlab prepare powershell-triage
uv run simlab prepare corp-activity
uv run simlab prepare corp-powershell
uv run simlab prepare branch-review
```

Docker startup/shutdown stays manual. When finished evaluating:

```bash
docker compose -f integrations/wazuh/compose.yaml down
```

See [first investigation](docs/first-investigation.md) for the timeline,
expected results, filtering, runtime boundaries, and reporting behavior.

## Local dashboard

Open saved investigations with `uv run simlab web` and click the terminal link
in supported terminals. You can also open `http://127.0.0.1:8765` directly.
Select an evaluation, switch between its Wazuh rule-test
matches, and filter the evidence timeline by account, host, event ID, IP, or UTC
time. **Context** offers evidence pivots based on the open case.
Select a row to inspect its source fields and copy its evidence reference.

Use **Add to shortlist** to collect evidence for the assessment. **Save
assessment** saves your disposition, notes, and selected evidence to the same
verified report format used by the TUI. Reopening that evaluation restores the
latest saved assessment. The dashboard prompts before discarding edits.

**Prepare investigation** offers the same exercises as the TUI. Saved
investigations and reports open with Docker stopped.
Use `--output-root` for another saved output directory or `--port` to change the
loopback port. Press Ctrl+C to stop the server.

## Fidelity and limits

Windows events are simulated, not captured endpoint evidence. Values are
classified as documented, derived, synthetic, or unavailable. Host audit policies
are lab monitoring profiles, not Windows defaults.

Wazuh results come from rule testing. Password spray evaluates the 12 NTLM
failures and supplies Kerberos and logon records as context. PowerShell triage
evaluates the two process creation records and supplies script blocks as
context. The JSON decoder adaptation is for isolated rule testing.

Saved recommendations do not create real tickets or perform endpoint response.
Unavailable evidence is explicit; the exercise does not supply a verified
normal-activity baseline or prove compromise.

## Layout

```text
environments/   Lab inventory and audit policies
routes/         Authentication and endpoint exercise inputs
src/simlab/     Case preparation, Wazuh evaluation, investigation UI, reports
integrations/   Pinned Wazuh manager, rules, and evaluation bridge
docs/           Investigation walkthrough, event reference, and rework scope
tests/          Behavior, integrity, UI, and fidelity checks
outputs/        Saved cases, evaluations, and reports (Git-ignored)
```

The active CLI exposes `tui`, `web`, and `prepare`.
Failed-Kerberos generator coverage remains under `tests/fixtures/`; it is not
another selectable investigation.

Cases, evaluations, and analyst assessments are generated locally. A fresh
checkout starts with no saved investigations. Offline exercises ship
the recorded Wazuh results needed for offline preparation.
`outputs/` and `local-notes/` are Git-ignored;
personal exercise notes and saved answers are not required to run the lab.

## Validation

```bash
uv run ruff format --check .
uv run ruff check .
uv run pytest
```

## Status

The first end-to-end SOC investigation is implemented. Final validation and
PR review precede v0.1; see [rework scope](docs/soc-rework.md).
