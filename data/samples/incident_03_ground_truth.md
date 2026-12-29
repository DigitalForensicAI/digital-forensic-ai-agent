# incident_03 - ground truth

**Exposed RDP brute force -> ransomware on a file server (Windows)**

Provenance: synthetic - constructed in the documented style; not a captured real incident.

Constructed ransomware-style incident on a different platform profile (server, external RDP entry, destructive Impact stage) so evaluation is not limited to the credential-theft pattern of incident_01/02.

**Counts:** 16 events, 6 kill-chain stages, 11 distinct MITRE ATT&CK techniques.

## Stage 1: Initial Access

An external IP reached the file server over RDP and, after failed attempts, logged on successfully as svc_backup.

- Supporting events: evt_00001, evt_00005
- Techniques: T1133 External Remote Services, T1078 Valid Accounts
- Time window: 2021-03-14T02:10:11Z to 2021-03-14T02:11:03Z

## Stage 2: Defense Evasion

lockr.exe was deleted from disk after it had run.

- Supporting events: evt_00016
- Techniques: T1070.004 Indicator Removal: File Deletion
- Time window: 2021-03-14T02:16:50Z to 2021-03-14T02:16:50Z

## Stage 3: Credential Access

Three failed logons (administrator twice, svc_backup once) from the same external IP show password guessing before the successful logon.

- Supporting events: evt_00002, evt_00003, evt_00004
- Techniques: T1110.001 Brute Force: Password Guessing
- Time window: 2021-03-14T02:10:40Z to 2021-03-14T02:10:49Z

## Stage 4: Discovery

The attacker ran whoami /all, tasklist /svc and net share to learn the account, running services and shared folders.

- Supporting events: evt_00006, evt_00007, evt_00008
- Techniques: T1033 System Owner/User Discovery, T1057 Process Discovery, T1135 Network Share Discovery
- Time window: 2021-03-14T02:12:30Z to 2021-03-14T02:13:20Z

## Stage 5: Command and Control

certutil was used to download lockr.exe from the external IP 198.51.100.23.

- Supporting events: evt_00009
- Techniques: T1105 Ingress Tool Transfer
- Time window: 2021-03-14T02:14:25Z to 2021-03-14T02:14:25Z

## Stage 6: Impact

The SQL service was stopped, shadow copies and the backup catalog were deleted, and lockr.exe encrypted files under D:\Shares and dropped a ransom-note style file.

- Supporting events: evt_00010, evt_00011, evt_00012, evt_00013, evt_00014, evt_00015
- Techniques: T1489 Service Stop, T1490 Inhibit System Recovery, T1486 Data Encrypted for Impact
- Time window: 2021-03-14T02:14:50Z to 2021-03-14T02:16:06Z

## Event-by-event labels

| artifact_id | time | host | event | technique | tactic |
|---|---|---|---|---|---|
| evt_00001 | 2021-03-14T02:10:11Z | PERIMETER-FW | ConnectionAllowed | T1133 | Initial Access |
| evt_00002 | 2021-03-14T02:10:40Z | SRV-FILE01 | LogonFailure | T1110.001 | Credential Access |
| evt_00003 | 2021-03-14T02:10:44Z | SRV-FILE01 | LogonFailure | T1110.001 | Credential Access |
| evt_00004 | 2021-03-14T02:10:49Z | SRV-FILE01 | LogonFailure | T1110.001 | Credential Access |
| evt_00005 | 2021-03-14T02:11:03Z | SRV-FILE01 | LogonSuccess | T1078 | Initial Access |
| evt_00006 | 2021-03-14T02:12:30Z | SRV-FILE01 | ProcessCreate | T1033 | Discovery |
| evt_00007 | 2021-03-14T02:12:51Z | SRV-FILE01 | ProcessCreate | T1057 | Discovery |
| evt_00008 | 2021-03-14T02:13:20Z | SRV-FILE01 | ProcessCreate | T1135 | Discovery |
| evt_00009 | 2021-03-14T02:14:25Z | SRV-FILE01 | ProcessCreate | T1105 | Command and Control |
| evt_00010 | 2021-03-14T02:14:50Z | SRV-FILE01 | ProcessCreate | T1489 | Impact |
| evt_00011 | 2021-03-14T02:15:02Z | SRV-FILE01 | ProcessCreate | T1490 | Impact |
| evt_00012 | 2021-03-14T02:15:10Z | SRV-FILE01 | ProcessCreate | T1490 | Impact |
| evt_00013 | 2021-03-14T02:15:30Z | SRV-FILE01 | ProcessCreate | T1486 | Impact |
| evt_00014 | 2021-03-14T02:16:05Z | SRV-FILE01 | FileCreate | T1486 | Impact |
| evt_00015 | 2021-03-14T02:16:06Z | SRV-FILE01 | FileCreate | T1486 | Impact |
| evt_00016 | 2021-03-14T02:16:50Z | SRV-FILE01 | FileDelete | T1070.004 | Defense Evasion |
