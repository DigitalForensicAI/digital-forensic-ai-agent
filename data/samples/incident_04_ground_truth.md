# incident_04 - ground truth

**SSH brute force -> privilege escalation, persistence and data theft (Linux web server)**

Provenance: synthetic - constructed in the documented style; not a captured real incident.

Constructed Linux incident (auth.log / auditd style) so evaluation covers a second operating system and a different set of techniques.

**Counts:** 15 events, 10 kill-chain stages, 13 distinct MITRE ATT&CK techniques.

## Stage 1: Initial Access

After failed attempts, an SSH logon for the local account deploy was accepted from the external IP 192.0.2.44.

- Supporting events: evt_00004
- Techniques: T1078.003 Valid Accounts: Local Accounts
- Time window: 2021-08-09T22:01:27Z to 2021-08-09T22:01:27Z

## Stage 2: Execution

A downloaded shell script (/tmp/.x.sh) was executed with bash.

- Supporting events: evt_00009
- Techniques: T1059.004 Command and Scripting Interpreter: Unix Shell
- Time window: 2021-08-09T22:04:30Z to 2021-08-09T22:04:30Z

## Stage 3: Persistence

A cron entry (/etc/cron.d/sysupdate) and a new root authorized_keys entry were created to keep access.

- Supporting events: evt_00010, evt_00011
- Techniques: T1053.003 Scheduled Task/Job: Cron, T1098.004 Account Manipulation: SSH Authorized Keys
- Time window: 2021-08-09T22:05:02Z to 2021-08-09T22:05:40Z

## Stage 4: Privilege Escalation

deploy opened a root shell with sudo without a password prompt.

- Supporting events: evt_00007
- Techniques: T1548.003 Abuse Elevation Control Mechanism: Sudo and Sudo Caching
- Time window: 2021-08-09T22:03:10Z to 2021-08-09T22:03:10Z

## Stage 5: Defense Evasion

The archive and the downloaded script were deleted and the shell history was cleared.

- Supporting events: evt_00014, evt_00015
- Techniques: T1070.004 Indicator Removal: File Deletion, T1070.003 Indicator Removal: Clear Command History
- Time window: 2021-08-09T22:07:50Z to 2021-08-09T22:07:55Z

## Stage 6: Credential Access

Three failed SSH logons (root twice, deploy once) from the same external IP show password guessing before the successful logon.

- Supporting events: evt_00001, evt_00002, evt_00003
- Techniques: T1110.001 Brute Force: Password Guessing
- Time window: 2021-08-09T22:01:12Z to 2021-08-09T22:01:19Z

## Stage 7: Discovery

The attacker read OS information and /etc/passwd to learn the system and its local accounts.

- Supporting events: evt_00005, evt_00006
- Techniques: T1082 System Information Discovery, T1087.001 Account Discovery: Local Account
- Time window: 2021-08-09T22:02:05Z to 2021-08-09T22:02:30Z

## Stage 8: Collection

The database backup directory was compressed into /tmp/db.tgz.

- Supporting events: evt_00012
- Techniques: T1560.001 Archive Collected Data: Archive via Utility
- Time window: 2021-08-09T22:06:30Z to 2021-08-09T22:06:30Z

## Stage 9: Command and Control

curl downloaded x.sh from the external IP 192.0.2.44.

- Supporting events: evt_00008
- Techniques: T1105 Ingress Tool Transfer
- Time window: 2021-08-09T22:03:55Z to 2021-08-09T22:03:55Z

## Stage 10: Exfiltration

The archive was copied to 192.0.2.44 with scp over SSH.

- Supporting events: evt_00013
- Techniques: T1048 Exfiltration Over Alternative Protocol
- Time window: 2021-08-09T22:07:10Z to 2021-08-09T22:07:10Z

## Event-by-event labels

| artifact_id | time | host | event | technique | tactic |
|---|---|---|---|---|---|
| evt_00001 | 2021-08-09T22:01:12Z | LNX-WEB01 | LogonFailure | T1110.001 | Credential Access |
| evt_00002 | 2021-08-09T22:01:15Z | LNX-WEB01 | LogonFailure | T1110.001 | Credential Access |
| evt_00003 | 2021-08-09T22:01:19Z | LNX-WEB01 | LogonFailure | T1110.001 | Credential Access |
| evt_00004 | 2021-08-09T22:01:27Z | LNX-WEB01 | LogonSuccess | T1078.003 | Initial Access |
| evt_00005 | 2021-08-09T22:02:05Z | LNX-WEB01 | ProcessCreate | T1082 | Discovery |
| evt_00006 | 2021-08-09T22:02:30Z | LNX-WEB01 | ProcessCreate | T1087.001 | Discovery |
| evt_00007 | 2021-08-09T22:03:10Z | LNX-WEB01 | ProcessCreate | T1548.003 | Privilege Escalation |
| evt_00008 | 2021-08-09T22:03:55Z | LNX-WEB01 | ProcessCreate | T1105 | Command and Control |
| evt_00009 | 2021-08-09T22:04:30Z | LNX-WEB01 | ProcessCreate | T1059.004 | Execution |
| evt_00010 | 2021-08-09T22:05:02Z | LNX-WEB01 | FileCreate | T1053.003 | Persistence |
| evt_00011 | 2021-08-09T22:05:40Z | LNX-WEB01 | FileModify | T1098.004 | Persistence |
| evt_00012 | 2021-08-09T22:06:30Z | LNX-WEB01 | ProcessCreate | T1560.001 | Collection |
| evt_00013 | 2021-08-09T22:07:10Z | LNX-WEB01 | ProcessCreate | T1048 | Exfiltration |
| evt_00014 | 2021-08-09T22:07:50Z | LNX-WEB01 | ProcessCreate | T1070.004 | Defense Evasion |
| evt_00015 | 2021-08-09T22:07:55Z | LNX-WEB01 | ProcessCreate | T1070.003 | Defense Evasion |
