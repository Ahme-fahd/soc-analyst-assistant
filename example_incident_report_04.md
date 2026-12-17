# SOC Incident Report
*Generated 2026-12-17 11:23 | mode: rules + playbooks | files: 04_impossible_travel.log*

## Verdict: High
**HIGH - escalate to Tier 2**

| Lines parsed | Time range | Findings | IPs | Users | Hosts |
|---|---|---|---|---|---|
| 29 | 2026-12-14 10:43:00 → 2026-12-17 09:47:40 | 1 | 2 | 1 | 1 |

## 1. Triage
### Findings
| # | Severity | Finding | MITRE | Events | First → Last |
|---|---|---|---|---|---|
| 1 | High | Impossible travel: mona logged in from Cairo, then Amsterdam | T1078 | 2 | 2026-12-17 09:05:12 → 2026-12-17 09:47:40 |

### Timeline
Activity window: **2026-12-17 09:05:12 → 2026-12-17 09:47:40** (duration 42m 28s). Times are as written in the logs (time zone not converted).

| Time | T+ | Severity | Event |
|---|---|---|---|
| 2026-12-17 09:05:12 | +0s | High | Start: Impossible travel: mona logged in from Cairo, then Amsterdam |
| 2026-12-17 09:47:40 | +42m 28s | High | End: Impossible travel: mona logged in from Cairo, then Amsterdam |

### Scope
- Source IPs: 185[.]107[.]56[.]9, 41[.]33[.]10[.]20
- Accounts: mona
- Hosts: VPN01

### IOCs (defanged; raw values in iocs.csv)
- **IP**: `41[.]33[.]10[.]20` (10), `41[.]33[.]10[.]77` (9), `41[.]33[.]10[.]55` (9), `185[.]107[.]56[.]9` (1)

### What to check (per finding)
**Impossible travel: mona logged in from Cairo, then Amsterdam**
- _41.33.10.20 (Cairo, Egypt) -> 185.107.56.9 (Amsterdam, Netherlands): 3282 km in 42 min = ~4637 km/h. Rule out VPN / proxy / cloud egress IPs first (they cause false positives)._
- Contact the user: did they log in from both places? Check VPN, travel, mobile data, cloud/proxy IPs.
- Compare device, user-agent, MFA result and what each session did.

## 2. Containment
- [ ] If the user denies one of the logins: disable mona, revoke sessions/tokens, block 185.107.56.9, 41.33.10.20 (the one the user does not recognize).

## 3. Eradication
- [ ] Review mailbox rules, OAuth app consents, forwarding and any changes made during the suspicious session.

## 4. Recovery
- [ ] Reset password, re-register MFA, monitor mona for 7 days.

## 5. Lessons learned & mitigation report
### Root cause / gaps (to fill with the team)
- How did the activity get in, and which control should have stopped it?
- Time to detect and time to respond (compare first event time with alert/ticket time).

### Recommended mitigations
- [ ] Conditional access (country / device compliance); alert on impossible travel with VPN IP ranges allow-listed.

### MITRE ATT&CK techniques seen
T1078

## Evidence (first lines per finding)
**1. Impossible travel: mona logged in from Cairo, then Amsterdam**
```
04_impossible_travel.log:28  2026-12-17 09:05:12 Computer=VPN01 EventID=4624 Logon successful. Account Name: mona Source Network Address: 41.33.10.20
04_impossible_travel.log:29  2026-12-17 09:47:40 Computer=VPN01 EventID=4624 Logon successful. Account Name: mona Source Network Address: 185.107.56.9
```