# Failed-Logon Triage Report
_Generated 2026-12-12 from synthetic data. Draft notes require analyst review._

* Failed logons parsed (4625): **38**
* Successful logons parsed (4624): **26**
* Lines skipped (unparseable): **0**
* Sources flagged (>= 5 failures in 60s): **2**

| Source IP | Failures | Peak / 60s | Accounts | Pattern | ATT&CK | Tor exit | Geo / ISP / ASN | Success after failures |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `185.220.101.45` | 16 | 13 | 8 | Password spraying suspected | T1110.003 | Yes | Germany / Stiftung Erneuerbare Freiheit / AS60729 Stiftung Erneuerbare Freiheit | No |
| `45.33.32.156` | 12 | 12 | 1 | Brute force suspected | T1110.001 | No | United States / Akamai Technologies, Inc. / AS63949 Akamai Connected Cloud | YES |

## Ticket draft: `185.220.101.45`
```text
SUMMARY: Password spraying suspected from 185.220.101.45 (Germany / Stiftung Erneuerbare Freiheit / AS60729 Stiftung Erneuerbare Freiheit; Tor exit: Yes). 16 failed logons against 8 account(s); peak 13 in 60 seconds.
WINDOW (UTC): 10:30:00 to 10:31:15
ACCOUNTS: a.reyes, admin, guest, jdoe, k.tan, m.santos, r.delacruz, svc_backup
SUCCESSFUL LOGON AFTER FAILURES: None observed
SEVERITY: Medium
RECOMMENDED: block the source at the perimeter; monitor the targeted accounts and review for further attempts.
```

## Ticket draft: `45.33.32.156`
```text
SUMMARY: Brute force suspected from 45.33.32.156 (United States / Akamai Technologies, Inc. / AS63949 Akamai Connected Cloud; Tor exit: No). 12 failed logons against 1 account(s); peak 12 in 60 seconds.
WINDOW (UTC): 11:00:00 to 11:00:33
ACCOUNTS: admin
SUCCESSFUL LOGON AFTER FAILURES: YES - possible compromise
SEVERITY: High
RECOMMENDED: block the source at the perimeter; reset credentials and revoke sessions for the affected account(s); escalate to Tier 2.
```
