# incident_02 - ground truth

**Phishing -> credential theft -> lateral movement -> exfiltration (Windows domain)**

Provenance: synthetic - constructed in the documented style; not a captured real incident.

Constructed incident extending the Review 1 scenario (same hosts/user) to the kill-chain stages incident_01 lacked: phishing entry, persistence, discovery and lateral movement.

**Counts:** 19 events, 10 kill-chain stages, 16 distinct MITRE ATT&CK techniques.

## Stage 1: Initial Access

A macro-enabled Word attachment (invoice_may.docm) was opened on WORKSTATION5.

- Supporting events: evt_00001
- Techniques: T1566.001 Phishing: Spearphishing Attachment
- Time window: 2020-05-01T18:00:05Z to 2020-05-01T18:00:05Z

## Stage 2: Execution

The macro launched an encoded, hidden PowerShell command; later cmd.exe was run on WORKSTATION12 through WMI.

- Supporting events: evt_00002, evt_00013
- Techniques: T1059.001 Command and Scripting Interpreter: PowerShell, T1047 Windows Management Instrumentation
- Time window: 2020-05-01T18:00:12Z to 2020-05-01T18:03:40Z

## Stage 3: Persistence

A scheduled task (WinUpdateCheck) was created to re-run the dropped executable m.exe at every logon.

- Supporting events: evt_00004
- Techniques: T1053.005 Scheduled Task/Job: Scheduled Task
- Time window: 2020-05-01T18:01:10Z to 2020-05-01T18:01:10Z

## Stage 4: Defense Evasion

The attacker logged on to the domain controller with the stolen account and afterwards deleted the archive and the credential dump file.

- Supporting events: evt_00011, evt_00018, evt_00019
- Techniques: T1078 Valid Accounts, T1070.004 Indicator Removal: File Deletion
- Time window: 2020-05-01T18:03:05Z to 2020-05-01T18:06:30Z

## Stage 5: Credential Access

m.exe (Mimikatz) dumped credentials from LSASS memory, then ran a DCSync against DC01 for the krbtgt account.

- Supporting events: evt_00007, evt_00008, evt_00009, evt_00010
- Techniques: T1003.001 OS Credential Dumping: LSASS Memory, T1003.006 OS Credential Dumping: DCSync
- Time window: 2020-05-01T18:02:30Z to 2020-05-01T18:03:01Z

## Stage 6: Discovery

whoami /all and a Domain Admins group query were run to learn the account's privileges.

- Supporting events: evt_00005, evt_00006
- Techniques: T1033 System Owner/User Discovery, T1069.002 Permission Groups Discovery: Domain Groups
- Time window: 2020-05-01T18:01:40Z to 2020-05-01T18:02:00Z

## Stage 7: Lateral Movement

The attacker connected to the ADMIN$ share of WORKSTATION12 (10.1.2.75) with the stolen account.

- Supporting events: evt_00012
- Techniques: T1021.002 Remote Services: SMB/Windows Admin Shares
- Time window: 2020-05-01T18:03:20Z to 2020-05-01T18:03:20Z

## Stage 8: Collection

Credential output was staged to a local file and compressed into out.zip.

- Supporting events: evt_00014, evt_00015
- Techniques: T1074.001 Data Staged: Local Data Staging, T1560 Archive Collected Data
- Time window: 2020-05-01T18:04:40Z to 2020-05-01T18:05:10Z

## Stage 9: Command and Control

The tool m.exe was written to disk by PowerShell and the perimeter firewall allowed HTTPS to the external IP 203.0.113.55.

- Supporting events: evt_00003, evt_00017
- Techniques: T1105 Ingress Tool Transfer, T1071.001 Application Layer Protocol: Web Protocols
- Time window: 2020-05-01T18:00:40Z to 2020-05-01T18:05:41Z

## Stage 10: Exfiltration

The archive was sent out over an outbound HTTPS connection to 203.0.113.55:443.

- Supporting events: evt_00016
- Techniques: T1041 Exfiltration Over C2 Channel
- Time window: 2020-05-01T18:05:40Z to 2020-05-01T18:05:40Z

## Event-by-event labels

| artifact_id | time | host | event | technique | tactic |
|---|---|---|---|---|---|
| evt_00001 | 2020-05-01T18:00:05Z | WORKSTATION5 | AttachmentOpened | T1566.001 | Initial Access |
| evt_00002 | 2020-05-01T18:00:12Z | WORKSTATION5 | ProcessCreate | T1059.001 | Execution |
| evt_00003 | 2020-05-01T18:00:40Z | WORKSTATION5 | FileCreate | T1105 | Command and Control |
| evt_00004 | 2020-05-01T18:01:10Z | WORKSTATION5 | ProcessCreate | T1053.005 | Persistence |
| evt_00005 | 2020-05-01T18:01:40Z | WORKSTATION5 | ProcessCreate | T1033 | Discovery |
| evt_00006 | 2020-05-01T18:02:00Z | WORKSTATION5 | ProcessCreate | T1069.002 | Discovery |
| evt_00007 | 2020-05-01T18:02:30Z | WORKSTATION5 | ProcessCreate | T1003.001 | Credential Access |
| evt_00008 | 2020-05-01T18:02:31Z | WORKSTATION5 | ProcessAccess | T1003.001 | Credential Access |
| evt_00009 | 2020-05-01T18:03:00Z | WORKSTATION5 | ProcessCreate | T1003.006 | Credential Access |
| evt_00010 | 2020-05-01T18:03:01Z | DC01 | DirectoryReplicationRequest | T1003.006 | Credential Access |
| evt_00011 | 2020-05-01T18:03:05Z | DC01 | LogonSuccess | T1078 | Defense Evasion |
| evt_00012 | 2020-05-01T18:03:20Z | WORKSTATION5 | ProcessCreate | T1021.002 | Lateral Movement |
| evt_00013 | 2020-05-01T18:03:40Z | WORKSTATION12 | ProcessCreate | T1047 | Execution |
| evt_00014 | 2020-05-01T18:04:40Z | WORKSTATION5 | FileCreate | T1074.001 | Collection |
| evt_00015 | 2020-05-01T18:05:10Z | WORKSTATION5 | ProcessCreate | T1560 | Collection |
| evt_00016 | 2020-05-01T18:05:40Z | WORKSTATION5 | NetworkConnect | T1041 | Exfiltration |
| evt_00017 | 2020-05-01T18:05:41Z | PERIMETER-FW | ConnectionAllowed | T1071.001 | Command and Control |
| evt_00018 | 2020-05-01T18:06:10Z | WORKSTATION5 | ProcessCreate | T1070.004 | Defense Evasion |
| evt_00019 | 2020-05-01T18:06:30Z | WORKSTATION5 | FileDelete | T1070.004 | Defense Evasion |
