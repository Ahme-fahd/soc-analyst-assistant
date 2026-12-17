# SOC Incident Report
*Generated 2026-12-17 11:23 | mode: rules + playbooks | files: 01_bruteforce_to_compromise.log*

## Verdict: Critical
**CRITICAL - declare incident, escalate to Tier 2 now**

| Lines parsed | Time range | Findings | IPs | Users | Hosts |
|---|---|---|---|---|---|
| 90 | 2026-12-16 02:10:06 → 2026-12-16 16:54:58 | 8 | 1 | 7 | 1 |

## 1. Triage
### Findings
| # | Severity | Finding | MITRE | Events | First → Last |
|---|---|---|---|---|---|
| 1 | Critical | SUCCESSFUL login from 91.214.124.77 after 14 failures - possible account compromise | T1110 / T1078 | 3 | 2026-12-16 02:12:20 → 2026-12-16 02:12:49 |
| 2 | Critical | Security/system event log cleared (1 event) | T1070.001 | 1 | 2026-12-16 02:19:49 → 2026-12-16 02:19:49 |
| 3 | High | Password spray: 91.214.124.77 tried 6 different accounts | T1110.003 | 14 | 2026-12-16 02:10:06 → 2026-12-16 02:12:29 |
| 4 | High | Suspicious PowerShell (encoded / download cradle / hidden) (1 event) | T1059.001 | 1 | 2026-12-16 02:15:49 → 2026-12-16 02:15:49 |
| 5 | High | User added to a privileged group (1 event) | T1098 | 1 | 2026-12-16 02:17:49 → 2026-12-16 02:17:49 |
| 6 | Medium | Brute force: 14 failed logins from external 91.214.124.77 (14 within 10 min) | T1110 | 14 | 2026-12-16 02:10:06 → 2026-12-16 02:12:29 |
| 7 | Medium | New user account created (1 event) | T1136 | 1 | 2026-12-16 02:16:49 → 2026-12-16 02:16:49 |
| 8 | Medium | 1 successful login(s) from public IPs between 00:00-05:00 | T1078 | 1 | 2026-12-16 02:12:49 → 2026-12-16 02:12:49 |

### Timeline
Activity window: **2026-12-16 02:10:06 → 2026-12-16 02:19:49** (duration 9m 43s). Times are as written in the logs (time zone not converted).

| Time | T+ | Severity | Event |
|---|---|---|---|
| 2026-12-16 02:10:06 | +0s | High | Start: Password spray: 91.214.124.77 tried 6 different accounts |
| 2026-12-16 02:10:06 | +0s | Medium | Start: Brute force: 14 failed logins from external 91.214.124.77 (14 within 10 min) |
| 2026-12-16 02:12:29 | +2m 23s | High | End: Password spray: 91.214.124.77 tried 6 different accounts |
| 2026-12-16 02:12:29 | +2m 23s | Medium | End: Brute force: 14 failed logins from external 91.214.124.77 (14 within 10 min) |
| 2026-12-16 02:12:49 | +2m 43s | Critical | SUCCESSFUL login from 91.214.124.77 after 14 failures - possible account compromise |
| 2026-12-16 02:12:49 | +2m 43s | Medium | 1 successful login(s) from public IPs between 00:00-05:00 |
| 2026-12-16 02:15:49 | +5m 43s | High | Suspicious PowerShell (encoded / download cradle / hidden) (1 event) |
| 2026-12-16 02:16:49 | +6m 43s | Medium | New user account created (1 event) |
| 2026-12-16 02:17:49 | +7m 43s | High | User added to a privileged group (1 event) |
| 2026-12-16 02:19:49 | +9m 43s | Critical | Security/system event log cleared (1 event) |

### Scope
- Source IPs: 91[.]214[.]124[.]77
- Accounts: admin, administrator, backup, karim, root, sara, svc_update
- Hosts: DC01

### IOCs (defanged; raw values in iocs.csv)
- **IP**: `91[.]214[.]124[.]77` (15)

### What to check (per finding)
**SUCCESSFUL login from 91.214.124.77 after 14 failures - possible account compromise**
- _Treat as a real incident until proven otherwise._
- Confirm the successful login: time, source, host, logon type.
- What did the account do AFTER the login (new processes, files, new accounts, lateral movement)?
- Decision: escalate to Tier 2 now.
**Security/system event log cleared (1 event)**
- Who cleared the log, from which host, and when? Was it an approved change?
- What happened right BEFORE the clearing: that is usually the attack.
**Password spray: 91.214.124.77 tried 6 different accounts**
- _One source, many accounts = spraying, not a single-user guess._
- Compare targeted accounts with your user list: did they hit real accounts?
- Which service was sprayed (VPN, OWA, SSH, RDP)?
**Suspicious PowerShell (encoded / download cradle / hidden) (1 event)**
- Decode the command (base64) and read what it does. Parent process? (Office / browser = phishing).
- User and host involved; any network connection started by the process?
**User added to a privileged group (1 event)**
- Who was added, by whom, and is there an approved request?
**Brute force: 14 failed logins from external 91.214.124.77 (14 within 10 min)**
- _6 distinct account(s) targeted._
- Is the source internal or external? Known scanner / VPN / user's own IP?
- How many accounts were targeted and do they exist?
- Any SUCCESS from the same source (the most important question)?
**New user account created (1 event)**
- Is there a change ticket for this account/service/task? Who created it and from where?
**1 successful login(s) from public IPs between 00:00-05:00**
- _Check if the user normally works at this time / from this country._
- Ask the user / manager. Is it their normal time zone, VPN, or travel?

## 2. Containment
- [ ] Disable account(s): administrator; kill active sessions and revoke tokens/keys.
- [ ] Isolate host(s) DC01 from the network (EDR isolation / VLAN).
- [ ] Block 91.214.124.77 at all perimeter controls.
- [ ] Isolate host(s) DC01; disable account(s) administrator if the action was not authorized.
- [ ] Block 91.214.124.77.
- [ ] Force password reset for any account that was targeted AND is weak/common-password prone.
- [ ] Kill the process and isolate host(s) DC01.
- [ ] Block any URL/IP the command contacts (<none identified>).
- [ ] Remove the unauthorized member from the privileged group; disable the account(s) svc_update.
- [ ] Temporarily block 91.214.124.77 at the firewall / WAF / VPN gateway.
- [ ] Lock or force a password reset on targeted accounts (admin, administrator, backup, karim, root, sara) if they are real.
- [ ] Enable or tighten account lockout on the targeted service.
- [ ] If unauthorized: disable the account/service/task and isolate DC01.
- [ ] If the user denies it: disable the account and revoke sessions.

## 3. Eradication
- [ ] Hunt persistence made by the account: new users, scheduled tasks, services, startup items, SSH authorized_keys.
- [ ] Remove malicious artifacts found; rotate credentials of the account and any secrets it could access.
- [ ] Search the whole environment for logins from 91.214.124.77.
- [ ] Treat the host as compromised: hunt for the attacker's tools and persistence.
- [ ] Rebuild the timeline from other sources (SIEM copy, EDR, network logs).
- [ ] Check whether any sprayed account logged in successfully from 91.214.124.77.
- [ ] Remove dropped files and persistence; scan the host and hunt the same command line elsewhere.
- [ ] Review everything done with the elevated rights; check for backdoor accounts.
- [ ] If no success: nothing to remove. Document the source and close.
- [ ] If success: revoke sessions/tokens and review everything the account did after the login.
- [ ] Delete the unauthorized object and find how it was created (the access that allowed it).
- [ ] Review what the session did.

## 4. Recovery
- [ ] Restore changed systems from a known-good backup if integrity is doubtful.
- [ ] Reset passwords, re-enable with MFA, monitor closely for 7 days.
- [ ] Reimage if integrity cannot be proven; restore logging configuration.
- [ ] Reset affected passwords, enforce MFA, watch for logins in the next 72 hours.
- [ ] Reimage if payload execution is confirmed; reset credentials for administrator.
- [ ] Re-validate group membership against the approved list.
- [ ] Re-enable accounts only after password reset (and MFA if available).
- [ ] Monitor admin, administrator, backup, karim, root, sara and the targeted service for 72 hours.
- [ ] Verify no other persistence exists; restore baseline configuration.
- [ ] Reset password and enforce MFA.

## 5. Lessons learned & mitigation report
### Root cause / gaps (to fill with the team)
- How did the activity get in, and which control should have stopped it?
- Time to detect and time to respond (compare first event time with alert/ticket time).

### Recommended mitigations
- [ ] MFA everywhere remote.
- [ ] Alert: successful login after N failures from the same source.
- [ ] Geo/IP reputation restrictions on remote access.
- [ ] Forward logs to the SIEM in real time (the attacker cannot clear what is already copied).
- [ ] Alert on Event ID 1102 / 104 and wevtutil usage; restrict who can clear logs.
- [ ] Ban common passwords (Azure AD Password Protection / custom list).
- [ ] Alert on one source -> many accounts.
- [ ] PowerShell Script Block Logging + Constrained Language Mode.
- [ ] Alert on encoded commands, hidden windows, download cradles.
- [ ] Application control (AppLocker / WDAC).
- [ ] Alert on any change to Administrators / Domain Admins; periodic privileged-access review.
- [ ] Account lockout + rate limiting per source.
- [ ] MFA on all remote-facing services.
- [ ] Detection rule: >= N failed logins from one source in 10 min.
- [ ] Alert on new accounts / services / scheduled tasks outside change windows.
- [ ] Least privilege: limit who can create them.
- [ ] Conditional access (country / time / device) + alert on unusual login time.

### MITRE ATT&CK techniques seen
T1059.001, T1070.001, T1078, T1098, T1110, T1110.003, T1136

## Evidence (first lines per finding)
**1. SUCCESSFUL login from 91.214.124.77 after 14 failures - possible account compromise**
```
01_bruteforce_to_compromise.log:15  2026-12-16 02:12:49 Computer=DC01 EventID=4624 Logon successful. Account Name: administrator Source Network Address: 91.214.124.77
01_bruteforce_to_compromise.log:13  2026-12-16 02:12:20 Computer=DC01 EventID=4625 Logon failure: An account failed to log on. Account Name: backup Source Network Address: 91.214.124.77
01_bruteforce_to_compromise.log:14  2026-12-16 02:12:29 Computer=DC01 EventID=4625 Logon failure: An account failed to log on. Account Name: karim Source Network Address: 91.214.124.77
```
**2. Security/system event log cleared (1 event)**
```
01_bruteforce_to_compromise.log:19  2026-12-16 02:19:49 Computer=DC01 EventID=1102 The audit log was cleared. Account Name: administrator
```
**3. Password spray: 91.214.124.77 tried 6 different accounts**
```
01_bruteforce_to_compromise.log:1  2026-12-16 02:10:06 Computer=DC01 EventID=4625 Logon failure: An account failed to log on. Account Name: root Source Network Address: 91.214.124.77
01_bruteforce_to_compromise.log:2  2026-12-16 02:10:13 Computer=DC01 EventID=4625 Logon failure: An account failed to log on. Account Name: administrator Source Network Address: 91.214.124.77
01_bruteforce_to_compromise.log:3  2026-12-16 02:10:25 Computer=DC01 EventID=4625 Logon failure: An account failed to log on. Account Name: sara Source Network Address: 91.214.124.77
01_bruteforce_to_compromise.log:4  2026-12-16 02:10:34 Computer=DC01 EventID=4625 Logon failure: An account failed to log on. Account Name: admin Source Network Address: 91.214.124.77
01_bruteforce_to_compromise.log:5  2026-12-16 02:10:45 Computer=DC01 EventID=4625 Logon failure: An account failed to log on. Account Name: sara Source Network Address: 91.214.124.77
01_bruteforce_to_compromise.log:6  2026-12-16 02:11:00 Computer=DC01 EventID=4625 Logon failure: An account failed to log on. Account Name: karim Source Network Address: 91.214.124.77
```
**4. Suspicious PowerShell (encoded / download cradle / hidden) (1 event)**
```
01_bruteforce_to_compromise.log:16  2026-12-16 02:15:49 Computer=DC01 EventID=4688 Account Name: administrator Process: powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA
```
**5. User added to a privileged group (1 event)**
```
01_bruteforce_to_compromise.log:18  2026-12-16 02:17:49 Computer=DC01 EventID=4732 A member was added to a security-enabled local group Administrators Account Name: svc_update
```
**6. Brute force: 14 failed logins from external 91.214.124.77 (14 within 10 min)**
```
01_bruteforce_to_compromise.log:1  2026-12-16 02:10:06 Computer=DC01 EventID=4625 Logon failure: An account failed to log on. Account Name: root Source Network Address: 91.214.124.77
01_bruteforce_to_compromise.log:2  2026-12-16 02:10:13 Computer=DC01 EventID=4625 Logon failure: An account failed to log on. Account Name: administrator Source Network Address: 91.214.124.77
01_bruteforce_to_compromise.log:3  2026-12-16 02:10:25 Computer=DC01 EventID=4625 Logon failure: An account failed to log on. Account Name: sara Source Network Address: 91.214.124.77
01_bruteforce_to_compromise.log:4  2026-12-16 02:10:34 Computer=DC01 EventID=4625 Logon failure: An account failed to log on. Account Name: admin Source Network Address: 91.214.124.77
01_bruteforce_to_compromise.log:5  2026-12-16 02:10:45 Computer=DC01 EventID=4625 Logon failure: An account failed to log on. Account Name: sara Source Network Address: 91.214.124.77
01_bruteforce_to_compromise.log:6  2026-12-16 02:11:00 Computer=DC01 EventID=4625 Logon failure: An account failed to log on. Account Name: karim Source Network Address: 91.214.124.77
```
**7. New user account created (1 event)**
```
01_bruteforce_to_compromise.log:17  2026-12-16 02:16:49 Computer=DC01 EventID=4720 A user account was created. Account Name: svc_update
```
**8. 1 successful login(s) from public IPs between 00:00-05:00**
```
01_bruteforce_to_compromise.log:15  2026-12-16 02:12:49 Computer=DC01 EventID=4624 Logon successful. Account Name: administrator Source Network Address: 91.214.124.77
```