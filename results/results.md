# Detection coverage: before

- Tests run: **25**
- Detected by a rule mapped to the technique: **9** (36%, 95% CI 20% to 55%)
- Any alert in the window: **25** (100%)
- Median time to detect (mapped alerts): **2.2 s**
- Window grace after each test: 120 s; minimum alert level: 3

| Technique | Test | Mapped | Any | MTTD (s) | Top rules |
| --- | --- | --- | --- | --- | --- |
| T1059.003 | Suspicious Execution via Windows Command Shell | yes | yes | 2.4 | 67027:A process was created. x11; 92052:Windows command prompt started by an abnormal process x2; 91822:Powershell script used "Invoke-command" cmdlet to execute sub script x1 |
| T1027 | Execute base64-encoded PowerShell | yes | yes | 2.1 | 67027:A process was created. x14; 92213:Executable file dropped in folder commonly used by malware x3; 92057:Powershell.exe spawned a powershell process which executed a base64 encoded command x2 |
| T1053.005 | Scheduled task Local | **NO** | yes | - | 67027:A process was created. x14; 92032:Suspicious Windows cmd shell execution x2; 92004:Powershell process spawned Windows command shell instance x1 |
| T1053.005 | Scheduled Task Executing Base64 Encoded Commands From Registry | **NO** | yes | - | 67027:A process was created. x19; 92052:Windows command prompt started by an abnormal process x2; 92032:Suspicious Windows cmd shell execution x2 |
| T1547.001 | Reg Key Run | yes | yes | 2.2 | 67027:A process was created. x15; 92052:Windows command prompt started by an abnormal process x2; 92041:Value added to registry key has Base64-like pattern x1 |
| T1547.001 | Suspicious vbs file run from startup Folder | yes | yes | 8.8 | 67027:A process was created. x12; 92213:Executable file dropped in folder commonly used by malware x2; 91826:Powershell executed "Copy-Item" x2 |
| T1543.003 | Service Installation CMD | yes | yes | 2.1 | 67027:A process was created. x17; 92032:Suspicious Windows cmd shell execution x4; 92052:Windows command prompt started by an abnormal process x2 |
| T1546.003 | Persistence via WMI Event Subscription - CommandLineEventConsumer | yes | yes | 17.6 | 67027:A process was created. x20; 92027:Powershell process spawned powershell instance x2; 92213:Executable file dropped in folder commonly used by malware x2 |
| T1003.001 | Dump LSASS.exe Memory using comsvcs.dll | **NO** | yes | - | 67027:A process was created. x23; 92027:Powershell process spawned powershell instance x2; 92213:Executable file dropped in folder commonly used by malware x2 |
| T1003.002 | Registry dump of SAM, creds, and secrets | yes | yes | 4.2 | 67027:A process was created. x18; 92052:Windows command prompt started by an abnormal process x2; 92026:Reg.exe used to dump SAM hive x1 |
| T1136.001 | Create a new user in a command prompt | yes | yes | 2.0 | 67027:A process was created. x16; 92052:Windows command prompt started by an abnormal process x2; 92036:A C:\\Windows\\System32\\net.exe binary was started by a Windows cmd shell x2 |
| T1218.011 | Rundll32 advpack.dll Execution | **NO** | yes | - | 67027:A process was created. x20; 92052:Windows command prompt started by an abnormal process x2; 92032:Suspicious Windows cmd shell execution x1 |
| T1218.005 | Mshta executes VBScript to execute malicious command | **NO** | yes | - | 67027:A process was created. x16; 92052:Windows command prompt started by an abnormal process x2; 92032:Suspicious Windows cmd shell execution x1 |
| T1218.010 | Regsvr32 local COM scriptlet execution | **NO** | yes | - | 67027:A process was created. x15; 92052:Windows command prompt started by an abnormal process x2; 92032:Suspicious Windows cmd shell execution x1 |
| T1105 | certutil download (urlcache) | **NO** | yes | - | 67027:A process was created. x22; 92052:Windows command prompt started by an abnormal process x2; 92058:Application Compatibility Database launched x1 |
| T1047 | WMI Execute Local Process | **NO** | yes | - | 67027:A process was created. x12; 92052:Windows command prompt started by an abnormal process x2; 91822:Powershell script used "Invoke-command" cmdlet to execute sub script x1 |
| T1047 | Create a Process using WMI Query and an Encoded Command | **NO** | yes | - | 67027:A process was created. x19; 92052:Windows command prompt started by an abnormal process x2; 92032:Suspicious Windows cmd shell execution x1 |
| T1569.002 | Execute a Command as a Service | **NO** | yes | - | 67027:A process was created. x19; 92032:Suspicious Windows cmd shell execution x4; 92052:Windows command prompt started by an abnormal process x3 |
| T1021.002 | Map admin share | **NO** | yes | - | 67027:A process was created. x55; 92052:Windows command prompt started by an abnormal process x2; 92032:Suspicious Windows cmd shell execution x1 |
| T1112 | Change Powershell Execution Policy to Bypass | **NO** | yes | - | 67027:A process was created. x12; 92027:Powershell process spawned powershell instance x2; 92213:Executable file dropped in folder commonly used by malware x2 |
| T1082 | System Information Discovery | **NO** | yes | - | 67027:A process was created. x60; 92217:Executable dropped in Windows root folder x9; 92052:Windows command prompt started by an abnormal process x2 |
| T1087.001 | Enumerate all accounts on Windows (Local) | yes | yes | 1.8 | 67027:A process was created. x18; 92036:A C:\\Windows\\System32\\net.exe binary was started by a Windows cmd shell x3; 92031:Discovery activity executed x3 |
| T1016 | System Network Configuration Discovery on Windows | **NO** | yes | - | 67027:A process was created. x20; 92032:Suspicious Windows cmd shell execution x3; 92052:Windows command prompt started by an abnormal process x2 |
| T1057 | Process Discovery - tasklist | **NO** | yes | - | 67027:A process was created. x13; 92052:Windows command prompt started by an abnormal process x2; 92032:Suspicious Windows cmd shell execution x1 |
| T1055.001 | Process Injection via mavinject.exe | **NO** | yes | - | 67027:A process was created. x11; 92027:Powershell process spawned powershell instance x2; 92213:Executable file dropped in folder commonly used by malware x2 |
