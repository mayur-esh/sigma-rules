# Patch Tuesday, December 2026: Sysmon overlay

[`PatchTuesday-2026-12.xml`](PatchTuesday-2026-12.xml) is an include-only overlay (schema 4.90, Sysmon v15+). It collects telemetry and tags it with a `RuleName`; alert in your SIEM. Sysmon runs one config at a time, so merge these RuleGroups into your baseline instead of loading this file alone. Companion to the PenTestIT December 2026 Patch Tuesday post - https://pentestit.com/microsoft-patch-tuesday-december-2026-exploitability-and-patching-priority/

| RuleName                                 | Event | CVE                                                                                                                          |
| ---------------------------------------- | ----- | ---------------------------------------------------------------------------------------------------------------------------- |
| CVE-2026-135332-MsMpEng-child            | 1     | CVE-2026-135332                                                                                                              |
| CVE-2026-130134-Exchange-indexing-child  | 1     | CVE-2026-130134, CVE-2026-132569                                                                                             |
| CVE-2026-135312-Narrator-child           | 1     | CVE-2026-135312                                                                                                              |
| CriticalService-crash-WerFault-2026-12   | 1     | CVE-2026-122851, CVE-2026-122206 (DNS); CVE-2026-125570 (OpenSSH); CVE-2026-135332 (Defender); CVE-2026-136562 (SharePoint); |
|                                          |       | CVE-2026-132569, CVE-2026-130134 (Exchange); CVE-2026-132566 (Kerberos); Hyper-V                                             |
| NetworkService-spawns-shell-2026-12      | 1     | DNS, Defender, SharePoint and Exchange (w3wp), Hyper-V, Exchange indexing                                                    |
| CVE-2026-125570-sshd-connection          | 3     | CVE-2026-125570                                                                                                              |
| CVE-2026-130196-SharePoint-layouts-write | 11    | CVE-2026-130196, CVE-2026-136562, CVE-2026-141571                                                                            |

The November overlay already collects the Windows Search hosts (`CVE-2026-116928-WindowsSearch-child`), the second place to look for CVE-2026-130134. The Entra Connect rule for CVE-2026-20961 uses Security event 5136, not Sysmon.

Alerting logic and tests: [mayur-esh/sigma-rules](https://github.com/mayur-esh/sigma-rules/tree/main/PatchTuesday-2026-12).
