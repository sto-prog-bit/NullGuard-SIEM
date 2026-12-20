# Incident investigations

Latest complete phase 3 example per stored scenario, ordered by last observation. Event references come from the three phase links in the correlation state. Times are offsets from phase 1 when timestamps include a time zone. Matching aliases identify equal field values within one case. A completed chain alone does not prove compromise.

## NG-CORR-001

[View normalized evidence](../log-samples/correlated-incidents/case-01.json)

| Phase | Offset (s) | Rule | Detection |
|---|---:|---|---|
| 1 | 0.0 | 100210 | Repeated Windows logon failures by account |
| 2 | 39.767 | 60106 | WINDOWS |
| 3 | 47.177 | 100225 | Unapproved addition to Administrators |

## NG-CORR-006

[View normalized evidence](../log-samples/correlated-incidents/case-02.json)

| Phase | Offset (s) | Rule | Detection |
|---|---:|---|---|
| 1 | 0.0 | 5760 | LINUX |
| 2 | 26.024 | 5715 | LINUX |
| 3 | 52.049 | 100251 | Privileged shell via sudo |

## NG-CORR-007

[View normalized evidence](../log-samples/correlated-incidents/case-03.json)

| Phase | Offset (s) | Rule | Detection |
|---|---:|---|---|
| 1 | 0.0 | — | LINUX |
| 2 | 22.84 | 100251 | Privileged shell via sudo |
| 3 | 38.546 | 550 | FIM |

## NG-CORR-008

[View normalized evidence](../log-samples/correlated-incidents/case-04.json)

| Phase | Offset (s) | Rule | Detection |
|---|---:|---|---|
| 1 | 0.0 | 100251 | Privileged shell via sudo |
| 2 | 207.456 | 554 | FIM |
| 3 | 231.539 | 100291 | Possible Linux upload to a denylisted destination |

## NG-CORR-005

[View normalized evidence](../log-samples/correlated-incidents/case-05.json)

| Phase | Offset (s) | Rule | Detection |
|---|---:|---|---|
| 1 | 0.0 | 100230 | Suspicious encoded PowerShell execution |
| 2 | 7.788 | 100283 | Windows connection to a denylisted destination |
| 3 | 76.645 | 100284 | Possible Windows upload to a denylisted destination |

## NG-CORR-004

[View normalized evidence](../log-samples/correlated-incidents/case-06.json)

| Phase | Offset (s) | Rule | Detection |
|---|---:|---|---|
| 1 | 0.0 | 100225 | Unapproved addition to Administrators |
| 2 | 10.437 | 100230 | Suspicious encoded PowerShell execution |
| 3 | 11.433 | 554 | FIM |

## NG-CORR-003

[View normalized evidence](../log-samples/correlated-incidents/case-07.json)

| Phase | Offset (s) | Rule | Detection |
|---|---:|---|---|
| 1 | 0.0 | 100221 | Local account creation |
| 2 | 0.049 | 100225 | Unapproved addition to Administrators |
| 3 | 5.171 | 60118 | WINDOWS |

