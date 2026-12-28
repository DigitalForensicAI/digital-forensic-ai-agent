# data/ - where each incident came from

All incidents below are **synthetic**: constructed by hand in the project's canonical event
schema, with a documented narrative. None is a captured real incident, and none claims to be.
Hosts, users and IPs are fictional (IPs use the reserved documentation ranges
203.0.113.0/24, 198.51.100.0/24 and 192.0.2.0/24).

| Incident | Scenario | Platform | Events | Stages | Distinct techniques |
|---|---|---|---|---|---|
| incident_01 | Credential theft -> DCSync -> exfiltration (Review 1 sample) | Windows | see Review 1 files | - | - |
| incident_02 | Phishing -> persistence -> credential theft -> lateral movement -> exfiltration | Windows domain | 19 | 10 | 16 |
| incident_03 | Exposed RDP brute force -> ransomware on a file server | Windows server | 16 | 6 | 11 |
| incident_04 | SSH brute force -> sudo, cron/SSH-key persistence -> data theft | Linux web server | 15 | 10 | 13 |

## Files per incident
- `correlations_incident_0X.json` - the events, same key names as the incident_01 sample
  (`artifact_id, timestamp, event_type, actor, object, command, src_ip, dst_ip, raw, suspicious,
  technique_id, technique_name, reason, confidence`).
- `incident_0X_ground_truth.json` - kill-chain stages. Each stage has `tactic`, `narrative`,
  `supporting_artifact_ids` (the true events) and `techniques[]` (`technique_id`, `technique_name`).
  Extra keys `start_time`/`end_time` are informational.
- `incident_0X_ground_truth.md` - the same information in readable form, with an event-by-event table.

## How labels were checked
Every technique ID, name and tactic was checked programmatically against the official MITRE
ATT&CK enterprise data, and each label was chosen from what the event's own command line or fields
show. Every event belongs to exactly one stage, and every cited `artifact_id` exists.
Run `python tests/test_incident_schema.py` to repeat the structural checks.

## Things to know when using these
- `reason` and `confidence` are **author-assigned**, not model output. Confidence tiers:
  0.95 = the command line or artifact is a direct signature of the technique,
  0.8 = strongly indicative, 0.6 = depends on surrounding context.
- Tactic names are the classic ATT&CK names (e.g. "Defense Evasion"). The newest ATT&CK release
  split this into "Stealth" and "Defense Impairment". Only techniques whose ID and name are
  identical in old and new releases are used, so labels hold under either version.
- Some techniques belong to several tactics in ATT&CK (T1078, T1133, T1053.x). The stage tactic
  chosen for each event is recorded in the ground truth: T1078 is "Initial Access" in incident_03/04
  and "Defense Evasion" in incident_02 (use of a stolen account after DCSync).
- T1105 in incident_02 is inferred from a file written by PowerShell to a temp folder (no transfer
  is visible); it is labelled `ind` (indicative), not a signature.
- Events carry technique labels because the shared schema has them. Evaluating the correlation
  stage on these files means comparing its output with `incident_0X_ground_truth.json`, not with
  the labels inside the events file.
