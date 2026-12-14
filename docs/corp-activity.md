# Corporate activity

Choose **Corporate activity (offline)** for Windows authentication triage or
**Corporate PowerShell (offline)** for workstation triage. Both are available
from **Start investigation** in the TUI and **Prepare investigation** in the
dashboard. From the CLI, after installing dependencies:

```bash
uv run --offline --no-sync simlab prepare corp-activity
uv run --offline --no-sync simlab prepare corp-powershell
```

The case supplies a sampled 30-minute slice on 14 September 2026 in UTC. The
domain controller, workstations, file server, Linux application server, and
firewall are modeled assets. The timeline contains 105 synthetic Windows
records, five synthetic Linux journal records, and nine synthetic firewall
observations. Two genuine Wazuh 4.14.7 rule-test matches
are carried over from the original 12 evaluated failure records. New activity
is available for investigation without being evaluated by a running manager.
The recorded fixture preserves Wazuh's matching rule fields, timestamps,
submitted logs, and correlation history for those records.

The PowerShell case shares 102 routine records with the authentication case,
with identical timestamps and evidence references. Its four WS01 endpoint
records retain the original 10:20 UTC timestamps, so the timeline has a
coverage gap after the morning sample. Rule 100120 comes from the original
recorded test of the two 4688 records. Use **Script blocks** in Context to find
the 4104 records and compare observer, PID and event time. The Windows
authentication failures and their firewall context belong to the separate
authentication case. Each case saves its own assessment and selected evidence.

Open the alert, then switch to **All events** in Evidence. Try filtering by
source IP and comparing nearby successes with the failed activity. To verify
that a share event belongs to a successful network logon, compare
`SubjectLogonId` in 5140 with `TargetLogonId` in 4624 on the same observer,
then verify the account, address and times. A 5140 record is share-level
evidence. The exercise supplies no individual file-access records.

The Context pane maps workstations to the users segment, `FS01` and `APP01` to servers,
and `DC01` to infrastructure. For a cross-source pivot, select **Firewall flow**
and narrow to the alert's source IP and time window. Compare both endpoints,
ports, and timestamps with the file server's 4625 records. Nearby traffic can
share a source and port of interest, so check the destination before linking
it to a Windows event. Firewall allow and deny decisions describe network
policy observations. Use Windows records for authentication outcome and account.

The firewall and segments exist only in the inventory and fixture data.
Preparation reads inert records locally and sends no traffic.

The recorded Wazuh processing timestamps differ from the exercise timeline.
Use UTC event timestamps for investigative pivots. Reports can cite any
supplied record via its stable evidence reference.

## Linux journal pivot

1. In **Evidence**, turn off **Alert evidence only** in the TUI or choose
   **All events** in the dashboard. Select **Linux journal** and filter the
   event host to `APP01`. The two scheduled-job records show a cache refresh
   start and result. The application health entries have their own journal unit.
2. Open the `sshd.service` record. Record the observer, UTC time, account,
   source address, and source port. Find `APP01`'s address and modeled SSH
   listener in **Context**.
3. Clear the host or account filters. Select **Firewall flow**, set the source
   IP from the journal, and use **09:18:41–09:18:44 UTC**. Compare the source
   port, destination address and port, protocol, and time for both candidates.
   The destination host matters even when flows share a client and destination port.

The Linux records are a normalized sample representing systemd services and
OpenSSH. The SSH entry supplies the accepted account and authentication method.
The inventory supplies the server address and listener for the pivot. The
firewall supplies transport context. The sample has no session commands or
evidence of who used the account. The scheduled job is represented by its
messages, and preparation only reads those records.
