# SOC Lab Detection Coverage

A reproducible home SOC that answers one question with numbers: **of the attack techniques I simulate, how many does my detection stack catch, how fast, and how much noise does it make?**

It runs 29 real [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) tests against a Windows VM monitored by [Wazuh](https://wazuh.com) + Sysmon, matches each test to the alerts it produced, and reports detection rate (with a 95% confidence interval), time to detect, alert noise, and a before/after comparison after rule tuning.

> Results below are filled in from real runs. Until you run it, the table is empty on purpose.

## Architecture

```mermaid
flowchart LR
    subgraph Host["Lab host (Linux, Docker)"]
        M[Wazuh manager] --> I[(Wazuh indexer)]
        I --> D[Dashboard]
        E[tools/evaluate.py]
    end
    subgraph VM["Windows VM (host-only network)"]
        S[Sysmon + Security + PowerShell logs] --> A[Wazuh agent]
        R[run_atomics.ps1] --> T[Atomic Red Team tests]
        T --> S
    end
    A -->|1514/1515| M
    R -->|runs.csv: UTC start/end per test| E
    I -->|alerts in each test window| E
    E --> O[results.md, results.csv, ATT&CK Navigator layer]
```

## Method

1. Each test runs alone, with a quiet gap after it. The runner records UTC start and end times.
2. The evaluator pulls every alert from that agent between start and end + a grace window (default 120 s), at or above a minimum rule level (default 3).
3. A test counts as **detected (mapped)** if at least one alert is tagged with the test's ATT&CK technique (or its parent technique, or its pre-v19 id; see below). It counts as **detected (any)** if any alert fired at all.
4. **MTTD** is the time from test start to the first mapped alert.
5. **Noise** is measured separately: alerts per hour in a window with no attack activity.
6. After writing rules for the misses, re-run the same tests under a new label and compare. The comparison uses an exact McNemar test on paired outcomes.

Why two detection numbers: "any alert" flatters the stack (Sysmon noise fires on almost anything). "Mapped" is the honest one, because it shows the rule recognised the technique. Report both.

### ATT&CK v19 note

ATT&CK v19 (April 2026) split Defense Evasion and renumbered some techniques; for example T1562.001 became part of T1685. Atomic Red Team uses the new ids, while Wazuh 4.14 rules still tag the old ones. `data/techniques.csv` carries a `legacy_technique` column so those detections still match. The `T1070.001` legacy mapping for T1685.005 is inferred from the technique name; verify it in the dashboard if that row looks wrong.

## Quick start

Requirements: a Linux host with Docker and 16 GB RAM (about 6 GB for Wazuh, 4 GB for the VM), and a Windows 10/11 evaluation VM on a **host-only** network. Full steps are in [`docs/runbook.md`](docs/runbook.md).

```bash
# 1. Wazuh stack
sudo sysctl -w vm.max_map_count=262144
./scripts/setup_wazuh.sh

# 2. In the Windows VM (elevated PowerShell), then snapshot it:
#    .\scripts\windows\setup_victim.ps1 -ManagerIp <host-ip>

# 3. Baseline: leave the VM idle for a while, note the UTC window, then:
export WAZUH_INDEXER_PASSWORD='<indexer admin password>'
python3 tools/evaluate.py baseline --label before --agent <agent-name> \
    --start 2026-01-01T10:00:00Z --end 2026-01-01T12:00:00Z --insecure

# 4. In the VM: run the tests (about 90 minutes), copy runs.csv to data/
#    .\scripts\windows\run_atomics.ps1 -DryRun            # preview
#    .\scripts\windows\run_atomics.ps1                    # safe tests
#    .\scripts\windows\run_atomics.ps1 -IncludeDestructive  # after a snapshot

# 5. Evaluate
python3 tools/evaluate.py coverage --label before --insecure
```

No indexer access? Use `./scripts/export_alerts.sh` and add `--alerts-file data/alerts_export.json`.

Then tune: write rules only for measured misses in `rules/local_rules.xml`, run `./scripts/deploy_rules.sh`, revert the VM snapshot, re-run, and:

```bash
python3 tools/evaluate.py coverage --label after --insecure
python3 tools/evaluate.py compare --before results/before --after results/after
```

Upload `results/<label>/navigator_layer.json` to [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) for a coverage heat map.

## Results

| Run | Tests | Detected (mapped) | 95% CI | Detected (any) | Median MTTD | Benign alerts/h |
| --- | --- | --- | --- | --- | --- | --- |
| before tuning | | | | | | |
| after tuning | | | | | | |

Gaps I closed, and the rule behind each: _fill in from `results/comparison.md`_.

## Repository layout

| Path | Purpose |
| --- | --- |
| `tools/evaluate.py` | coverage, baseline and compare commands |
| `tools/build_technique_list.py` | regenerates `data/techniques.csv` from the Atomic catalog |
| `data/techniques.csv` | the 29 selected tests: technique, GUID, tactic, legacy id, destructive flag |
| `scripts/setup_wazuh.sh` | pinned Wazuh single-node stack |
| `scripts/windows/` | VM setup and the test runner |
| `scripts/deploy_rules.sh` | validate and load custom rules |
| `rules/local_rules.xml` | custom Wazuh rules |
| `tests/` | offline unit and end-to-end tests of the evaluator (`python3 -m unittest discover -s tests`) |

## Limitations (read before quoting numbers)

- 29 tests is a small sample, so the confidence interval is wide. One test per technique says little about how a technique is detected in general; real attackers vary the method.
- Atomic tests are noisy, textbook behaviour. Passing them does not mean a real intruder would be caught.
- The VM is a single, clean, workgroup Windows host: no Active Directory, no real user activity, no email or cloud. Kerberos, lateral movement across hosts, and brute force are not covered.
- Windows Defender is excluded from the atomics folder so payloads run. That changes the environment.
- Tuning on the same tests you evaluate against overfits. The before/after delta shows you can close known gaps, not that detection generalises. A fair next step is holding out tests you did not tune against.
- Baseline noise comes from an idle VM and understates production noise.
- The PowerShell scripts need a Windows VM to run; the evaluator is fully tested offline.

## Safety

Run the attack simulations only in a disposable VM on an isolated network that you own. Never run the runner on a machine you care about. Several tests change security settings, delete shadow copies or clear logs.

## License

MIT, see `LICENSE`. Atomic Red Team, Wazuh, Sysmon and the Sysmon configuration belong to their respective authors and are downloaded at setup time, not redistributed here.
