# NemesIIS (CVE-2026-142748) hunts and host triage

All of it is read-only on the host. Built from the Huntress and Searchlight Cyber descriptions; field names checked against Microsoft Defender and Sentinel schemas as far as stated below. Not tested on a live tenant.

## 1. Preserve evidence first (copies out, changes nothing on the source)

```powershell
$dst = "E:\IR\$env:COMPUTERNAME-$(Get-Date -Format yyyyMMddHHmm)"   # external or network drive
New-Item -ItemType Directory -Path $dst -Force | Out-Null
robocopy C:\inetpub\logs\LogFiles "$dst\iislogs" /E /COPY:DAT /R:1 /W:1
robocopy C:\Windows\System32\LogFiles\HTTPERR "$dst\httperr" /E /COPY:DAT /R:1 /W:1
robocopy "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files" "$dst\tmpaspnet64" /E /COPY:DAT /R:1 /W:1
robocopy "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files" "$dst\tmpaspnet32" /E /COPY:DAT /R:1 /W:1
robocopy C:\Windows\Temp "$dst\wintemp" o_*.txt *.bat *.exe /COPY:DAT /R:1 /W:1
wevtutil epl Security "$dst\Security.evtx"
wevtutil epl Microsoft-Windows-Sysmon/Operational "$dst\Sysmon.evtx"   # if Sysmon is installed
```

## 2. Patch state

```powershell
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' | Select-Object Release, Version
Get-ChildItem "$env:WINDIR\Microsoft.NET\Framework*\v*\System.Web.dll" | ForEach-Object { '{0}  {1}' -f $_.FullName, $_.VersionInfo.FileVersion }
# Fixed: 4.8.9366.0 (4.8.1), 4.8.4813.0 (4.8), 4.7.4152.0 (4.6.2 to 4.7.2), 2.0.50727.9192/.9077/.8990 (3.5, by OS). Compare the build number, not the release key.
Get-ChildItem C:\inetpub\wwwroot -Recurse -Filter web.config -ErrorAction SilentlyContinue | Select-String -Pattern 'targetFramework|UseLegacyPathHandling|UseLegacySuspiciousPhysicalPathCheck'
```

## 3. Request indicators in IIS and HTTPERR logs

```powershell
$p = 'aspnet_webadmin_b03f5f7f11d50a3a','(/\.\.\.){7,}/','o_[a-z0-9]{6}\.txt','^\S+ \S+ \S+ \S+ \S+ /:'
Select-String -Path C:\inetpub\logs\LogFiles\W3SVC*\*.log, C:\Windows\System32\LogFiles\HTTPERR\*.log -Pattern $p |
  Select-Object Path, LineNumber, Line | Export-Csv "$env:TEMP\nemesiis-log-hits.csv" -NoTypeInformation
```

Limits: Huntress saw 66 of 128 exploit requests return 500, so status codes do not mark success. IIS may log a normalised path; HTTPERR catches requests HTTP.sys rejected.

## 4. Files

```powershell
Get-ChildItem C:\Windows\Temp -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^o_[a-z0-9]{6}\.txt$' -or $_.Name -eq 'gp.exe' -or $_.Extension -eq '.bat' } | Select-Object FullName, Length, CreationTimeUtc
Get-ChildItem "$env:WINDIR\Microsoft.NET\Framework*\v*\Temporary ASP.NET Files" -Recurse -Include *.vb,*.cmdline,*.dll -ErrorAction SilentlyContinue |
  Select-String -Pattern 'aspnet_webadmin_b03f5f7f11d50a3a' -List | Select-Object Path
```

Whether the generated .vb files persist after a failed request is not published. A miss here proves nothing.

## 5. Process events (Security 4688 with command line, or Sysmon 1)

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1} -ErrorAction SilentlyContinue |
  Where-Object { $_.Message -match 'ParentImage: .*\\w3wp\.exe' -and $_.Message -match 'Image: .*\\(vbc|cmd|whoami|hostname|certutil|findstr|powershell)\.exe' } |
  Select-Object TimeCreated, Id, Message
```

## 6. Microsoft Defender XDR (KQL)

```kusto
DeviceProcessEvents
| where Timestamp > datetime(2026-12-08)
| where InitiatingProcessFileName =~ "w3wp.exe"
| where FileName in~ ("vbc.exe","cmd.exe","whoami.exe","hostname.exe","certutil.exe","findstr.exe","powershell.exe")
| extend TempOut = ProcessCommandLine matches regex @"(?i)\\temp\\o_[a-z0-9]{6}\.txt"
| summarize first=min(Timestamp), last=max(Timestamp), n=count(), cmds=make_set(ProcessCommandLine, 20) by DeviceName, FileName, TempOut
| order by first asc
```

## 7. Sentinel IIS logs (KQL)

```kusto
W3CIISLog
| where TimeGenerated > datetime(2026-12-08)
| where csUriStem has "aspnet_webadmin_b03f5f7f11d50a3a" or csUriStem matches regex @"(/\.\.\.){7,}/" or csUriStem matches regex @"o_[a-z0-9]{6}\.txt"
| project TimeGenerated, Computer, cIP, csMethod, csUriStem, csUriQuery, scStatus, csUserAgent
```

## 8. Splunk (SPL)

```
index=iis (cs_uri_stem="*aspnet_webadmin_b03f5f7f11d50a3a*" OR cs_uri_query="*aspnet_webadmin_b03f5f7f11d50a3a*")
| stats earliest(_time) as first latest(_time) as last count values(sc_status) as status by c_ip, cs_uri_stem
```

```
index=edr (ParentImage="*\\w3wp.exe") (Image="*\\vbc.exe" OR Image="*\\cmd.exe" OR Image="*\\whoami.exe" OR Image="*\\hostname.exe")
| stats count values(CommandLine) by host, Image
```
