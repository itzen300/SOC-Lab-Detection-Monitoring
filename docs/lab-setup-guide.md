# Lab setup guide (first-time, step by step)

This guide builds the lab on one Windows laptop using VMware Workstation, from nothing to a first measured result. It assumes you have never built a lab like this. Every step ends with a **Check** so you know it worked before moving on. Take the screenshots marked **[S##]**; see `docs/evidence/README.md` for how to save them.

Plan on one full day the first time. Most of it is downloading and waiting for installers.

## 0. What you are building

```
Your Windows laptop (host)
 ├─ VMware Workstation
 │   ├─ VM 1: "wazuh"   Ubuntu Server + Docker   -> Wazuh manager, indexer, dashboard, and tools/evaluate.py
 │   └─ VM 2: "victim"  Windows 10 evaluation    -> Sysmon, Wazuh agent, Atomic Red Team tests
 └─ Browser on the host -> Wazuh dashboard at https://<wazuh VM host-only IP>

 Network: both VMs share one "host-only" network (VMnet1), which has no route to your home or college network.
          Each VM also has a temporary NAT adapter for downloads during setup.
 Kali stays powered off until phase 2.
```

### Values you will collect as you go

Write these in a notepad. Commands below use the example values; **replace them with yours and type no `<` or `>` characters** (in Windows `cmd` those characters mean something else).

| Name | Example (yours will differ) | Where you find it |
| --- | --- | --- |
| Ubuntu username | `soclab` | You choose it in step 4 |
| Wazuh VM host-only IP | `192.168.92.130` | `ip -br a` in step 5 |
| Windows VM name | `WIN-VICTIM` | Windows setup, step 6 |

## 1. Check your laptop first

1. Task Manager > Performance > **CPU**. Bottom right must say **Virtualization: Enabled**. If it says Disabled, enable Intel VT-x / "Virtualization Technology" in your BIOS/UEFI settings and come back. **[S01]**
2. Same CPU page: note **Logical processors**. You need at least 6; 8 or more is comfortable.
3. Task Manager > **Memory**. Total should be about 16 GB. Close heavy apps (browsers with many tabs, Docker Desktop, WSL, editors, chat apps) until **Available is at least 9 GB**. If WSL is running, `wsl --shutdown` in Command Prompt releases its memory. The two VMs need 8 GB between them, and Windows itself needs the rest. Do not power on the VMs below this. **[S02]**
4. File Explorer > This PC: the drive that will hold the VMs needs **at least 100 GB free**.

**Note for Windows 11 with Memory integrity / VBS on:** `systeminfo` shows "A hypervisor has been detected". VMware then runs on top of Windows' own hypervisor, which typically makes VMs somewhat slower. It works (your Kali VM already runs this way). Leave the security setting on unless the lab is unusably slow.

**Check:** virtualization enabled, at least 9 GB available RAM, enough disk. If not, stop and tell me your numbers.

## 2. Downloads (start these first, they are large)

| What | Where | Notes |
| --- | --- | --- |
| VMware Workstation Pro | support.broadcom.com (free Broadcom account, choose the **Personal Use** build) | Free for personal use |
| Ubuntu Server 24.04 LTS ISO | ubuntu.com/download/server | About 2 GB |
| Windows 10 Enterprise **LTSC 2021** evaluation ISO | microsoft.com/evalcenter, search "Windows 10 Enterprise" | 90-day evaluation, 64-bit ISO |

Why Windows 10 LTSC and not Windows 11: Windows 11 demands a virtual TPM and Secure Boot, which in VMware means encrypting the VM and extra setup. Windows 10 LTSC installs plainly and needs less RAM, which matters on a 16 GB laptop. The evaluation runs 90 days; you can rebuild or reset it later.

Install VMware Workstation Pro (accept defaults, reboot if asked).

## 3. VMware network

1. Open VMware Workstation > **Edit > Virtual Network Editor** > **Change Settings** (accept the admin prompt).
2. Select **VMnet1**. Type must be **Host-only**. Tick "Use local DHCP service to distribute IP address to VMs". Note its subnet (for example `192.168.92.0`). **[S03]** On your laptop it should already be `192.168.92.0`, so the Wazuh VM will get an address like `192.168.92.1xx`. VMnet8 (NAT) is `192.168.244.0`.
3. Select **VMnet8**. Type **NAT**. Leave it as is.
4. OK.

**Check:** VMnet1 is Host-only with DHCP, VMnet8 is NAT.

## 4. Create the Ubuntu (Wazuh) VM

1. **File > New Virtual Machine > Typical**. Choose **I will install the operating system later**.
2. Guest OS: **Linux**, version **Ubuntu 64-bit**.
3. Name: `wazuh`. Store it on the drive with free space.
4. Disk: **50 GB**, **Store virtual disk as a single file**.
5. Click **Customize Hardware**:
   - Memory: **5120 MB**
   - Processors: **2**
   - New CD/DVD: **Use ISO image file** > pick the Ubuntu Server ISO
   - Network Adapter: **NAT**
   - **Add > Network Adapter**, then set the new one to **Custom: VMnet1 (Host-only)**
   - Remove devices you do not need (Printer, Sound Card, USB Controller) to save RAM
6. Finish, then check Settings: it must show **two** network adapters. **[S04]**
7. Power on and follow the Ubuntu installer:
   - Language and keyboard: your choice
   - Install type: **Ubuntu Server** (not minimized)
   - Network: both adapters should show an IP from DHCP; accept
   - Proxy: blank. Mirror: default
   - Storage: **Use an entire disk**, accept the defaults and confirm
   - Profile: your name, server name `wazuh`, a username (example `soclab`), a password you will remember
   - **Install OpenSSH server: tick it** (this lets you paste commands from Windows later)
   - Featured snaps: select none
8. When it says installation complete, choose **Reboot Now**. If it asks you to remove the installation medium, press Enter. Log in on the VM console.

**Check:** you can log in at the console.

## 5. Make the Wazuh VM ready

### 5.1 Find its IP and connect from Windows

On the VM console run:

```bash
ip -br a
```

You will see two lines with addresses (names like `ens33` and `ens37`). The one whose address is in your VMnet1 subnet (example `192.168.92.130`) is the **host-only IP**. Write it down. **[S05]**

Now on your **Windows laptop**, open Command Prompt:

```bat
ssh soclab@192.168.92.130
```

Type `yes` for the fingerprint question, then your password. From here on, run commands in this SSH window (copy and paste works).

### 5.2 Install the tools

```bash
sudo apt update && sudo apt -y upgrade
sudo apt -y install ca-certificates curl git python3 python3-venv
curl -fsSL https://get.docker.com -o get-docker.sh
sudo sh get-docker.sh
sudo usermod -aG docker $USER
echo 'vm.max_map_count=262144' | sudo tee /etc/sysctl.d/99-wazuh.conf
sudo sysctl --system
exit
```

`exit` ends the SSH session so the new Docker group takes effect. Reconnect with the same `ssh` command, then:

```bash
docker compose version
docker run --rm hello-world
sysctl vm.max_map_count
```

**Check:** compose prints a version, hello-world prints "Hello from Docker!", and max_map_count is `262144`. **[S06]**

### 5.3 Get the project and start Wazuh

```bash
git clone https://github.com/itzen300/soc-lab-detection-coverage.git
cd soc-lab-detection-coverage
chmod +x scripts/*.sh
./scripts/setup_wazuh.sh
```

The first run downloads several GB and takes 5 to 15 minutes. When it finishes:

```bash
cd .lab/wazuh-docker/single-node
docker compose ps
free -h
```

All three services (`wazuh.manager`, `wazuh.indexer`, `wazuh.dashboard`) should be **running**; give it two more minutes if the dashboard is still starting. `free -h` should leave at least 500 MB "available". **[S07]**

### 5.4 Open the dashboard

On your Windows laptop, open a browser to `https://192.168.92.130` (your IP). The browser warns about the certificate; choose Advanced > proceed (it is your own lab). Log in with user `admin` and the default password from the upstream Wazuh Docker file (`SecretPassword`). Those are public defaults, acceptable here only because the network is isolated. **[S08]** (do not capture the password)

**Check:** you see the Wazuh dashboard. If the page does not load, wait two minutes and retry; then see Troubleshooting.

Take a VMware **snapshot** of `wazuh` named `wazuh-working` (VM > Snapshot > Take Snapshot).

## 6. Create the Windows (victim) VM

1. **New Virtual Machine > Typical > I will install the operating system later**.
2. Guest OS **Microsoft Windows**, version **Windows 10 x64**. Name `victim`. Disk **40 GB**, single file.
3. Customize Hardware: Memory **3072 MB**, Processors **2**, CD/DVD = the Windows ISO, Network Adapter **NAT**, **add** a second adapter on **VMnet1 (Host-only)**. **[S09]**
4. Power on, install Windows: choose **Custom install**, select the unallocated disk, finish. When it asks for a product key choose "I don't have a product key".
5. At the account step choose a **local account** (offline / domain join if offered); username e.g. `labuser`, set a password.
6. After first boot: **VM > Install VMware Tools** (inside the VM run the installer from the virtual CD, reboot).
7. VM > Settings > Options > **VMware Tools**: tick **Synchronize guest time with host**.
8. Rename the PC if you like (Settings > System > About > Rename). Remember the name: it becomes the Wazuh agent name.
9. In the VM, open PowerShell and test:

```powershell
ipconfig
ping 192.168.92.130
```

**Check:** you see two adapters (one NAT, one in your VMnet1 range) and the ping to the Wazuh VM replies. **[S10]**

## 7. Turn the Windows VM into a monitored victim

1. In the VM, open PowerShell **as Administrator** (Start, type powershell, right-click, Run as administrator).
2. Get the project:

```powershell
cd $env:USERPROFILE
Invoke-WebRequest -Uri "https://github.com/itzen300/soc-lab-detection-coverage/archive/refs/heads/main.zip" -OutFile repo.zip
Expand-Archive repo.zip -DestinationPath . -Force
cd soc-lab-detection-coverage-main
```

3. Run the setup, using the Wazuh VM's host-only IP:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\windows\setup_victim.ps1 -ManagerIp 192.168.92.130
```

It installs logging settings, Sysmon, the Wazuh agent and Atomic Red Team, and adds a Defender exclusion for the atomics folder. That last item weakens this VM on purpose; this VM is disposable. **[S11]**

4. In the dashboard: **Agents**. Your VM should appear as **Active** within a minute or two. **[S12]**
5. In the dashboard open **Threat Hunting > Events** (or Discover), pick the agent, and search for `sysmon`. You should see Sysmon events. **[S13]**

**Check:** agent Active and Sysmon events arriving. If not, see Troubleshooting.

### 7.1 Smoke test: prove an attack leaves a trace

Still in the VM PowerShell, make a few failed logons and run a harmless encoded command:

```powershell
1..5 | ForEach-Object { net use \\localhost\c$ /user:nosuchuser wrongpassword 2>$null }
powershell -NoProfile -EncodedCommand dwBoAG8AYQBtAGkA
```

(The second command decodes to `whoami`.) In the dashboard, look for alerts from this agent in the last few minutes: a logon-failure alert is expected; others may appear. **[S14]**

**Check:** at least one alert appeared. This proves telemetry, alerting and your time window all work.

### 7.2 Lock down, then snapshot

1. VM > Settings > **Network Adapter** (the NAT one) > untick **Connected** / **Connect at power on**. Keep the host-only adapter connected.
2. Confirm the VM still pings the Wazuh VM.
3. Take a snapshot named `clean-ready`. **[S15]**

Two tests (`certutil` download and `bitsadmin` download) need internet. Temporarily reconnect the NAT adapter only while those run, or accept that they report an error and note it in your results.

### 7.3 Time check (important)

All timestamps are compared across machines. On the Ubuntu VM run `date -u`; in the Windows VM PowerShell run `(Get-Date).ToUniversalTime()`. They must agree within a few seconds. If not, fix VMware Tools time sync before continuing.

## 8. Measure the baseline (noise)

1. Leave the victim VM logged in and idle for **1 to 2 hours**. Use that time for other work.
2. Note the start and end in UTC (run `date -u` on the Wazuh VM at both moments).
3. On the Wazuh VM (SSH), from the project folder:

```bash
cd ~/soc-lab-detection-coverage
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
export WAZUH_INDEXER_PASSWORD='SecretPassword'
python3 tools/evaluate.py baseline --label before --agent WIN-VICTIM --start 2026-12-28T10:00:00Z --end 2026-12-28T12:00:00Z --insecure
```

Replace the agent name and times with yours (UTC, format exactly as shown). **[S16]**

## 9. The attack run

In the victim VM, elevated PowerShell, project folder:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\windows\run_atomics.ps1 -DryRun
```

**Check:** it lists the tests and prints SKIP for the destructive ones. Then run for real (about 70 to 90 minutes; keep the VM awake):

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\windows\run_atomics.ps1
```

When it ends it writes `data\runs.csv`. **[S17]**

Copy it to the Wazuh VM (from the victim's PowerShell):

```powershell
scp .\data\runs.csv soclab@192.168.92.130:~/soc-lab-detection-coverage/data/runs.csv
```

Then on the Wazuh VM:

```bash
python3 tools/evaluate.py coverage --label before --insecure
cat results/before/results.md
```

**[S18]** Upload `results/before/navigator_layer.json` to https://mitre-attack.github.io/attack-navigator/ (Open Existing Layer) for the coverage map. **[S19]**

Optionally revert the victim snapshot to `clean-ready` and run again with `-IncludeDestructive`, using `--label before-destructive` for that evaluation. Do these last, and do not mix them into the first result.

## 10. Investigate the misses, then tune

For each test marked **NO** in `results.md`:

1. Dashboard > Events, filter to the agent and the test's time window (see `runs.csv`).
2. Search for the test's tool or command (for example `vssadmin`, `mshta`).
3. **Event is there but no alert:** a *detection gap*. Write a rule in `rules/local_rules.xml`.
4. **No event at all:** a *telemetry gap*. Fix logging or the Sysmon config first.

Note which kind each miss was. **[S20]**

Test a rule before deploying it (on the Wazuh VM):

```bash
cd ~/soc-lab-detection-coverage/.lab/wazuh-docker/single-node
docker compose exec wazuh.manager /var/ossec/bin/wazuh-logtest
```

Paste a sample event when prompted and confirm your rule id fires. **[S21]** Then deploy:

```bash
cd ~/soc-lab-detection-coverage
./scripts/deploy_rules.sh
```

Revert the victim to `clean-ready`, re-run step 9 with `--label after`, take a new idle baseline (step 8 with `--label after`), then:

```bash
python3 tools/evaluate.py coverage --label after --insecure
python3 tools/evaluate.py compare --before results/before --after results/after
```

**[S22]** `results/comparison.md` holds your before/after numbers and the McNemar p-value. Quote them honestly with the Limitations from the README.

## 11. Put your evidence into the repo

On the Wazuh VM, commit the results from there, or copy files to your laptop first. Simplest: from your laptop's `cmd`, pull the files over:

```bat
cd C:\Users\KIIT0001\Documents\GitHub\soc-lab-detection-coverage\soc-lab-detection-coverage
scp -r soclab@192.168.92.130:~/soc-lab-detection-coverage/results .
scp soclab@192.168.92.130:~/soc-lab-detection-coverage/data/runs.csv data/
scp soclab@192.168.92.130:~/soc-lab-detection-coverage/rules/local_rules.xml rules/
```

Save your screenshots into `docs\evidence\` (naming in `docs/evidence/README.md`), fill `docs/learning-log.md`, then:

```bat
git add .
git commit -m "Add lab evidence, first coverage results and learning log"
git push
```

## 12. Safety and hygiene

- Keep the victim on **host-only** networking during runs. Never use Bridged mode on either VM.
- The victim has a Defender exclusion and runs attack simulations. Never copy real files or accounts into it.
- Keep Kali **off** this network until phase 2.
- Before each screenshot: hide passwords, tokens and anything personal.
- Revert the victim to `clean-ready` before each full run so runs are comparable.

## Troubleshooting

| Symptom | Likely cause and fix |
| --- | --- |
| VM will not start: "VT-x is not available" | Virtualization disabled in BIOS, or another hypervisor (Hyper-V, WSL2 features) holding it. Enable in BIOS; if it persists, ask me. |
| `./scripts/setup_wazuh.sh: Permission denied` | Run `chmod +x scripts/*.sh`, or `bash scripts/setup_wazuh.sh` |
| Script says `vm.max_map_count` too low | Repeat the `sysctl` commands in step 5.2 |
| Indexer container restarts or exits | Out of memory: `free -h`; close host apps; give the VM 6 GB if the host allows |
| Dashboard page does not load | Wait 2 to 5 minutes; `docker compose ps`; use `https://` and the host-only IP |
| Agent never becomes Active | Ping the Wazuh VM from Windows; ports 1514/1515; agent name; `Get-Service WazuhSvc` |
| No Sysmon events | `Get-Service Sysmon64`; confirm the two `localfile` blocks in `C:\Program Files (x86)\ossec-agent\ossec.conf`; restart `WazuhSvc` |
| Every test shows NO | Clock mismatch between VMs (step 7.3), or wrong `--agent`/host name |
| `evaluate.py` cannot connect | `WAZUH_INDEXER_PASSWORD` not exported in this shell, or indexer still starting |
| Windows PowerShell blocks the script | Use `powershell -ExecutionPolicy Bypass -File ...` as written |
