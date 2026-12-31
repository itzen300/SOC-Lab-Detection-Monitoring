# Detection coverage: before-l7

- Tests run: **25**
- Detected by a rule mapped to the technique: **5** (20%, 95% CI 9% to 39%)
- Any alert in the window: **16** (64%)
- Median time to detect (mapped alerts): **4.2 s**
- Window grace after each test: 120 s; minimum alert level: 7

| Technique | Test | Mapped | Any | MTTD (s) | Top rules |
| --- | --- | --- | --- | --- | --- |
| T1059.003 | Suspicious Execution via Windows Command Shell | **NO** | yes | - | 91822:Powershell script used "Invoke-command" cmdlet to execute sub script x1 |
| T1027 | Execute base64-encoded PowerShell | yes | yes | 2.1 | 92213:Executable file dropped in folder commonly used by malware x3; 92057:Powershell.exe spawned a powershell process which executed a base64 encoded command x2 |
| T1053.005 | Scheduled task Local | **NO** | no | - | - |
| T1053.005 | Scheduled Task Executing Base64 Encoded Commands From Registry | **NO** | yes | - | 92041:Value added to registry key has Base64-like pattern x1 |
| T1547.001 | Reg Key Run | **NO** | yes | - | 92041:Value added to registry key has Base64-like pattern x1 |
| T1547.001 | Suspicious vbs file run from startup Folder | yes | yes | 8.8 | 92213:Executable file dropped in folder commonly used by malware x2; 92201:C:\\WINDOWS\\System32\\WindowsPowerShell\\v1.0\\powershell.exe created a new scripting file under Windows Temp or User data folder x1; 92226:Powershell process has copied an executable file to Windows start-up folder x1 |
| T1543.003 | Service Installation CMD | **NO** | no | - | - |
| T1546.003 | Persistence via WMI Event Subscription - CommandLineEventConsumer | yes | yes | 17.6 | 92213:Executable file dropped in folder commonly used by malware x2; 89501:WmiConsumerEvent created, possible persistence tactic x2 |
| T1003.001 | Dump LSASS.exe Memory using comsvcs.dll | **NO** | yes | - | 92213:Executable file dropped in folder commonly used by malware x2 |
| T1003.002 | Registry dump of SAM, creds, and secrets | yes | yes | 4.2 | 92026:Reg.exe used to dump SAM hive x1 |
| T1136.001 | Create a new user in a command prompt | yes | yes | 2.0 | 60109:User account enabled or created x2; 92040:net1.exe executed a user creation command x1; 60110:User account changed x1 |
| T1218.011 | Rundll32 advpack.dll Execution | **NO** | no | - | - |
| T1218.005 | Mshta executes VBScript to execute malicious command | **NO** | yes | - | 92213:Executable file dropped in folder commonly used by malware x1 |
| T1218.010 | Regsvr32 local COM scriptlet execution | **NO** | no | - | - |
| T1105 | certutil download (urlcache) | **NO** | yes | - | 92058:Application Compatibility Database launched x1 |
| T1047 | WMI Execute Local Process | **NO** | yes | - | 91822:Powershell script used "Invoke-command" cmdlet to execute sub script x1 |
| T1047 | Create a Process using WMI Query and an Encoded Command | **NO** | yes | - | 92213:Executable file dropped in folder commonly used by malware x1 |
| T1569.002 | Execute a Command as a Service | **NO** | yes | - | 92205:Powershell process created an executable file in Windows root folder x1 |
| T1021.002 | Map admin share | **NO** | no | - | - |
| T1112 | Change Powershell Execution Policy to Bypass | **NO** | yes | - | 92213:Executable file dropped in folder commonly used by malware x2 |
| T1082 | System Information Discovery | **NO** | no | - | - |
| T1087.001 | Enumerate all accounts on Windows (Local) | **NO** | no | - | - |
| T1016 | System Network Configuration Discovery on Windows | **NO** | no | - | - |
| T1057 | Process Discovery - tasklist | **NO** | no | - | - |
| T1055.001 | Process Injection via mavinject.exe | **NO** | yes | - | 92213:Executable file dropped in folder commonly used by malware x2 |
