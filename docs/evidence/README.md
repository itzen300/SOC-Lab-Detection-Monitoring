# Evidence: screenshots from the lab build

Screenshots prove you built and measured the lab yourself. Keep them honest and tidy.

## Rules

- Save as **PNG** in this folder, named `S##-short-description.png` (for example `S12-agent-active.png`).
- Crop to the relevant window. Resize wide images to about 1400 px so the repo stays light.
- **Hide before saving:** passwords, tokens, personal accounts, email addresses. A blurred or boxed region is fine.
- Capture real results, including misses and errors you fixed. They show more skill than a spotless run.
- Show each screenshot in `docs/learning-log.md` with a one-line caption: `![S12 agent active](evidence/S12-agent-active.png)`.

## Checklist

| ID | What to capture | Guide step |
| --- | --- | --- |
| S01 | Task Manager CPU tab: Virtualization Enabled | 1 |
| S02 | Task Manager Memory before starting | 1 |
| S03 | VMware Virtual Network Editor: VMnet1 host-only | 3 |
| S04 | `wazuh` VM settings: 5 GB RAM, 2 CPUs, two adapters | 4 |
| S05 | `ip -br a` on the Wazuh VM | 5.1 |
| S06 | Docker, hello-world and max_map_count checks | 5.2 |
| S07 | `docker compose ps` and `free -h` | 5.3 |
| S08 | Wazuh dashboard home (no credentials visible) | 5.4 |
| S09 | `victim` VM settings: 3 GB RAM, two adapters | 6 |
| S10 | `ipconfig` and ping to the Wazuh VM | 6 |
| S11 | End of `setup_victim.ps1` output | 7 |
| S12 | Agents page showing the victim as Active | 7 |
| S13 | Sysmon events in the dashboard | 7 |
| S14 | First alert from the smoke test | 7.1 |
| S15 | VMware snapshot manager showing `clean-ready` | 7.2 |
| S16 | Baseline command output (alerts per hour) | 8 |
| S17 | `run_atomics.ps1` progress or finished output | 9 |
| S18 | `evaluate.py coverage` summary | 9 |
| S19 | ATT&CK Navigator coverage map | 9 |
| S20 | One miss investigated in the dashboard | 10 |
| S21 | `wazuh-logtest` firing your new rule | 10 |
| S22 | `results/comparison.md` before/after | 10 |
| S23 | Host Task Manager during the attack run (shows the lab fits) | 9 |
