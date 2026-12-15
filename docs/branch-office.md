# Branch office

In the TUI, choose **Start investigation → Branch office (offline) →
Prepare case → Open investigation**. In the dashboard, choose the same
exercise under **Prepare investigation**. After installing dependencies,
you can also prepare the case from the CLI.

```bash
uv run --offline --no-sync simlab prepare branch-review
```

Start from **Alert**. Use **Context** for the branch inventory and logging
coverage. Review the available evidence, select the records that support
your reasoning, and save a short **Assessment**. Record what you observed,
what you inferred, and what additional evidence would change your decision.

The branch uses a separate inventory and evidence scope. Use the inventory
shown in the open case when interpreting a hostname. The workstation alert
reuses a saved Wazuh rule test of the two supplied process records. The
surrounding branch observations are fictional and work entirely offline.
