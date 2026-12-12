# Corporate activity

Start with **Corporate activity (offline)** in the TUI or dashboard under
**Prepare investigation**. From the CLI, after installing dependencies:

```bash
uv run --offline --no-sync simlab prepare corp-activity
```

The case supplies a sampled 30-minute slice on 14 September 2026 in UTC. The
domain controller, workstations and file server are modeled assets. All 105
Windows records are synthetic. Two genuine Wazuh 4.14.7 rule-test matches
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

The recorded Wazuh processing timestamps differ from the exercise timeline.
Use UTC event timestamps for investigative pivots. Reports can cite any
supplied record via its stable evidence reference.
