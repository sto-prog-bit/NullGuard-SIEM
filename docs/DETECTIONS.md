# Detection engineering

Counts refer to normalized event rows in one lab snapshot. Repeated alerts can refer to the same activity. One most recent example per listed rule is shown when available. Diagnostic rules 100231 and 100232 are excluded.

| Rule | Detection | Rows | Sample |
|---|---|---:|---|
| 100210 | Repeated Windows logon failures by account | 4 | [JSON](../log-samples/windows/100210.json) |
| 100211 | Repeated Windows logon failures by source IP | 0 | No sample in snapshot |
| 100212 | Windows password spraying indicator | 0 | No sample in snapshot |
| 100220 | Local Administrators membership change | 1 | [JSON](../log-samples/windows/100220.json) |
| 100221 | Local account creation | 9 | [JSON](../log-samples/windows/100221.json) |
| 100223 | Local security group member added | 1 | [JSON](../log-samples/windows/100223.json) |
| 100224 | Administrators change by an unrecognized actor | 1 | [JSON](../log-samples/windows/100224.json) |
| 100225 | Unapproved addition to Administrators | 6 | [JSON](../log-samples/windows/100225.json) |
| 100230 | Suspicious encoded PowerShell execution | 16 | [JSON](../log-samples/windows/100230.json) |
| 100249 | Failed sudo authentication | 22 | [JSON](../log-samples/linux/100249.json) |
| 100250 | Repeated sudo authentication failures | 1 | [JSON](../log-samples/linux/100250.json) |
| 100251 | Privileged shell via sudo | 23 | [JSON](../log-samples/linux/100251.json) |
| 100280 | Outbound connection by a transfer-capable process | 16 | [JSON](../log-samples/windows/100280.json) |
| 100281 | Possible Windows upload to an unknown destination | 8 | [JSON](../log-samples/windows/100281.json) |
| 100283 | Windows connection to a denylisted destination | 11 | [JSON](../log-samples/windows/100283.json) |
| 100284 | Possible Windows upload to a denylisted destination | 10 | [JSON](../log-samples/windows/100284.json) |
| 100290 | Possible Linux upload to an unknown destination | 4 | [JSON](../log-samples/linux/100290.json) |
| 100291 | Possible Linux upload to a denylisted destination | 9 | [JSON](../log-samples/linux/100291.json) |

## Reading the evidence

These are selected fields from normalized events. Host, account and IP aliases are local to each JSON file. Raw messages, command lines, paths, original IDs and absolute timestamps are omitted. Process names are limited to a fixed list.

- **Authentication:** compare the affected account and source with later successful sign-ins. Repeated failures can also come from stale credentials.
- **Privilege changes:** verify the actor and target against an approved change. A privileged shell alone does not establish misuse.
- **PowerShell:** check the parent process and approved automation in the private logs. Encoding alone is inconclusive.
- **Network:** verify the process, destination and transfer evidence. An upload indicator does not establish that data left the host.

[Incident investigations](INCIDENT_INVESTIGATION.md) · [MITRE ATT&CK](MITRE_ATTACK.md)
