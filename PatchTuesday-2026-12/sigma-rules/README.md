# Patch Tuesday, December 2026: Sigma rules

Companion to the PenTestIT December 2026 Patch Tuesday post - https://pentestit.com/microsoft-patch-tuesday-december-2026-exploitability-and-patching-priority/ Status: experimental. The Sysmon telemetry these rules expect is in [mayur-esh/sysmon](https://github.com/mayur-esh/sysmon/blob/main/PatchTuesday-2026-12.xml).

## New rules

| File                                                                                                                                 | Level | Logsource | CVE                  |
| ------------------------------------------------------------------------------------------------------------------------------------ | ----- | --------- | -------------------- |
| [proc_creation_win_exchange_indexing_unexpected_child.yml](proc_creation_win_exchange_indexing_unexpected_child.yml)                 | high  | process_c | CVE-2026-130134      |
|                                                                                                                                      |       | reation   | (Visio RCE through   |
|                                                                                                                                      |       |           | Exchange content     |
|                                                                                                                                      |       |           | indexing),           |
|                                                                                                                                      |       |           | CVE-2026-132569      |
|                                                                                                                                      |       |           | (Exchange RCE)       |
| [proc_creation_win_msmpeng_unexpected_child.yml](proc_creation_win_msmpeng_unexpected_child.yml)                                     | high  | process_c | CVE-2026-135332      |
|                                                                                                                                      |       | reation   | (Defender RCE        |
|                                                                                                                                      |       |           | through a scanned    |
|                                                                                                                                      |       |           | file)                |
| [win_security_ds_consistencyguid_modified_by_non_sync_account.yml](win_security_ds_consistencyguid_modified_by_non_sync_account.yml) | high  | security  | CVE-2026-20961       |
|                                                                                                                                      |       | 5136      | (Entra Connect Sync  |
|                                                                                                                                      |       |           | hard-match takeover) |
| [proc_creation_win_narrator_spawns_child.yml](proc_creation_win_narrator_spawns_child.yml)                                           | mediu | process_c | CVE-2026-135312      |
|                                                                                                                                      | m     | reation   | (Narrator            |
|                                                                                                                                      |       |           | lock-screen bypass)  |
| [azure_activity_apim_secret_read_2026_12.yml](azure_activity_apim_secret_read_2026_12.yml)                                           | mediu | azure     | CVE-2026-139934      |
|                                                                                                                                      | m     | activityl | (Azure API           |
|                                                                                                                                      |       | ogs       | Management,          |
|                                                                                                                                      |       |           | exploited, KEV)      |
| [web_iis_shortname_config_probe_2026_12.yml](web_iis_shortname_config_probe_2026_12.yml)                                             | mediu | webserver | CVE-2026-145705      |
|                                                                                                                                      | m     | (IIS W3C) | (HTTP.sys,           |
|                                                                                                                                      |       |           | iis2bleed)           |
| [win_application_error_service_crash_2026_12.yml](win_application_error_service_crash_2026_12.yml)                                   | mediu | applicati | DNS, OpenSSH,        |
|                                                                                                                                      | m,    | on 1000   | Defender,            |
|                                                                                                                                      | plusa |           | SharePoint,          |
|                                                                                                                                      | high  |           | Exchange, Kerberos,  |
|                                                                                                                                      | corre |           | Hyper-V              |
|                                                                                                                                      | latio |           |                      |
|                                                                                                                                      | n     |           |                      |

## Related rules (linked, not copied)

| Rule                                                                                                               | ID  | Note                                                 |
| ------------------------------------------------------------------------------------------------------------------ | --- | ---------------------------------------------------- |
| [ Suspicious Process By Web Server                                                                                 | 820 | SharePoint RCEs (w3wp.exe                            |
| Process](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creati on/proc_creation_win_           |     |                                                      |
| webshell_susp_process_spawned_from_webserver.yml)                                                                  | 207 | children)                                            |
|                                                                                                                    | 0f  |                                                      |
| [ Suspicious File Write to SharePoint Layouts                                                                      | 1f0 | SharePoint webshell drop; matches only when the      |
| Directory](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/f                                            |     |                                                      |
| ile/file_event/file_event_win_susp_filewrite_in_sharepoint_layouts_dir.yml)                                        | 489 | writer is cmd, PowerShell or w3wp                    |
|                                                                                                                    | be  |                                                      |
| [ Unusual Child Process of                                                                                         | a4e | DNS CVE-2026-122851 and                              |
| dns.exe](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_ creation_win_dns_susp   |     |                                                      |
| _child_process.yml)                                                                                                | 3d7 | CVE-2026-122206                                      |
|                                                                                                                    | 76  |                                                      |
| [ Microsoft Malware Protection Engine                                                                              | 545 | failed attempts at                                   |
| Crash](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/appli cation/application_er              |     |                                                      |
| ror/win_application_error_msmpeng_crash.yml)                                                                       | a5d | CVE-2026-135332                                      |
|                                                                                                                    | a6  |                                                      |
| [ Suspicious Process By Web Server                                                                                 | 820 | .NET Framework CVE-2026-142748 (ASP.NET runtime      |
| Process](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creati                                 |     |                                                      |
| on/proc_creation_win_webshell_susp_process_spawned_from_webserver.yml)                                             | 207 | compilation); w3wp.exe starting csc.exe is normal    |
|                                                                                                                    | 0f  | there, anything else is not                          |
| [ Hyper-V Worker Process Spawns A Child Process                                                                    | thi | Hyper-V guest-to-host RCEs CVE-2026-116709,          |
| (October)](../PatchTuesday-2026-10/proc_creation_win_vmwp_child_proce                                              |     |                                                      |
| ss.yml)                                                                                                            | s   | CVE-2026-118284                                      |
|                                                                                                                    | rep |                                                      |
|                                                                                                                    | osi |                                                      |
|                                                                                                                    | tor |                                                      |
|                                                                                                                    | y   |                                                      |
| [ Windows Search Process Spawns An Unexpected Child Process                                                        | thi | Windows Search CVE-2026-124096; second place to      |
| (November)](../PatchTuesday-2026-11/proc_creation_win_win                                                          |     |                                                      |
| dows_search_unexpected_child.yml)                                                                                  | s   | look for CVE-2026-130134                             |
|                                                                                                                    | rep |                                                      |
|                                                                                                                    | osi |                                                      |
|                                                                                                                    | tor |                                                      |
|                                                                                                                    | y   |                                                      |
| [Script File Written To Exchange Web Directory (October)](../PatchTuesday-2026-10/file_event_win_exchange_webdir_s | thi | Exchange CVE-2026-132569 webshell drop               |
| cr ipt_write.yml)                                                                                                  | s   |                                                      |
|                                                                                                                    | rep |                                                      |
|                                                                                                                    | osi |                                                      |
|                                                                                                                    | tor |                                                      |
|                                                                                                                    | y   |                                                      |

## Tests

`tests/events.yml` holds 18 synthetic events and 2 generated bursts (positive and negative). Validated with pySigma validators (the D3FEND tag validator could not load its data offline and was skipped), Splunk and Kusto conversion (Kusto has no correlation support, so only the base crash rule converts), the Sysmon overlay evaluated against the same events, and every rule and the correlation executed against the events in SQLite. Result: PASS.

## Not proven

- CVE-2026-145705: the rule finds the 8.3 short-name request only. The over-read itself is a multipart 206 with a backwards Content-Range, which IIS W3C logs do not record; join 206 responses to the same c-ip in your SIEM, or watch for it on a TLS-terminating proxy. Sysmon cannot see HTTP.sys.

- CVE-2026-139934: Microsoft has not said whether exploitation used Azure Resource Manager, which the Activity Log records, or the APIM direct management API, which it does not. The rule checks secret reads in the exposure window; it cannot clear an instance. Rotation is the fix.
- The Azure operation names come from Microsoft's resource-provider operations list; confirm the casing your SIEM stores.

- Sysmon loading the overlay (`sysmon64 -c` on Windows) and the SIEM field mappings.
- Real exploit traffic. No public exploit exists for these CVEs at the time of writing.
- CVE-2026-130134: Microsoft does not name the Exchange process that parses the Visio attachment. The rule covers the Exchange search, indexing and scanning hosts; baseline each server before alerting.
- CVE-2026-20961: the 5136 rule needs Directory Service Changes auditing and a SACL on mS-DS-ConsistencyGuid. If your Entra Connect uses objectGUID or a custom attribute as the source anchor, change the attribute name.
- CVE-2026-135312: Narrator child processes are rare but not impossible in a signed-in session. Keep the logon correlation.
