# Corporate activity

Start with **Corporate activity (offline)** in the TUI or dashboard under
**Prepare investigation**. From the CLI, after installing dependencies:

```bash
uv run --offline --no-sync simlab prepare corp-activity
```

The case supplies a sampled 30-minute slice on 14 September 2026 in UTC. The
domain controller, workstations, file server, and firewall are modeled assets.
The timeline contains 105 synthetic Windows records and seven synthetic
firewall observations. Two genuine Wazuh 4.14.7 rule-test matches
are carried over from the original 12 evaluated failure records. New activity
is available for investigation without being evaluated by a running manager.
The recorded fixture preserves Wazuh's matching rule fields, timestamps,
submitted logs, and correlation history for those records.

Open the alert, then switch to **All events** in Evidence. Try filtering by
source IP and comparing nearby successes with the failed activity. To verify
that a share event belongs to a successful network logon, compare
`SubjectLogonId` in 5140 with `TargetLogonId` in 4624 on the same observer,
then verify the account, address and times. A 5140 record is share-level
evidence. The exercise supplies no individual file-access records.

The Context pane maps workstations to the users segment, `FS01` to servers,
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
