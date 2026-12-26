# Runbook

## 0. Lab design

| Component | Where | Notes |
| --- | --- | --- |
| Wazuh manager, indexer, dashboard | Docker on a Linux host | Pinned to wazuh-docker `v4.14.12` |
| Victim | Windows 10/11 evaluation VM | 4 GB RAM, 2 vCPU, 40 GB disk is enough |
| Network | Host-only (or internal) | No route to the internet during attack runs, except where a test downloads a file; see below |

Sizing for a smaller machine: with 8 GB RAM, give the VM 3 GB, set the indexer heap to 512 MB in the compose file (`OPENSEARCH_JAVA_OPTS`), and expect slow dashboards.

Version note: this repo pins Wazuh 4.14.x. Upstream also has a 5.0.0 tag; it was not tested here, so do not switch without re-checking the setup scripts.

## 1. Host

1. Install Docker Engine and the compose plugin.
2. `sudo sysctl -w vm.max_map_count=262144` (persist it in `/etc/sysctl.d/`).
3. `./scripts/setup_wazuh.sh`. The first start takes a few minutes. Open `https://localhost`.

### Credentials

The upstream compose file ships default credentials (indexer `admin`, API `wazuh-wui`), documented in the upstream README. That is acceptable only on an isolated lab. To change them, follow the upstream Wazuh Docker documentation for your pinned tag, then export the new password as `WAZUH_INDEXER_PASSWORD`. Never commit passwords; `.env` is git-ignored.

## 2. Victim VM

1. Create the VM from a Microsoft evaluation image. Set the network to host-only.
2. Make sure the VM can reach the host on TCP 1514 and 1515, and that the host and VM clocks agree (they are compared to each other).
3. Elevated PowerShell: `.\scripts\windows\setup_victim.ps1 -ManagerIp <host-ip>`.
4. In the dashboard, confirm the agent is **Active** and that Sysmon events arrive (search `rule.groups: sysmon`).
5. **Snapshot the VM.**

Some tests download tools or files (for example `certutil` and `bitsadmin`). Those two need internet. Either allow it temporarily or accept that they will report errors and note that in your results.

## 3. Baseline (noise)

Leave the VM idle and logged in for at least one to two hours. Record the UTC window, then run `evaluate.py baseline`. Do this before and after tuning, with the same window length.

## 4. Attack run

```powershell
.\scripts\windows\run_atomics.ps1 -DryRun
.\scripts\windows\run_atomics.ps1                       # non-destructive tests
# revert snapshot, then if you want the destructive ones:
.\scripts\windows\run_atomics.ps1 -IncludeDestructive
```

Destructive rows (shadow copy deletion, log clearing, Defender tampering) are flagged in `data/techniques.csv`. The log-clearing test removes the very logs you are measuring, so run it last and expect its detection to depend on the alert having been shipped before the clear.

Copy the generated `runs.csv` into `data/` on the host. If you ran in two sessions, concatenate them (keep one header row) and keep a record of why.

## 5. Evaluate and investigate misses

```bash
python3 tools/evaluate.py coverage --label before --insecure
```

For each miss in `results/before/results.md`:

1. Open the dashboard and search the window for the test's process or command line. Did Sysmon log it at all?
2. If the event exists but no alert fired, write a rule (that is a **detection gap**).
3. If the event does not exist, fix the logging or Sysmon config first (that is a **telemetry gap**). Record which kind it was; the distinction is the most useful thing to say in an interview.

## 6. Tuning

1. Edit `rules/local_rules.xml`. Test each rule with `wazuh-logtest` inside the manager container using a sample event.
2. `./scripts/deploy_rules.sh`.
3. Revert the snapshot, re-run the same tests, evaluate under `--label after`, then `compare`.

Keep a short log of each rule you added: the gap, the rule id, the false-positive risk, and what you checked.

## 7. Publishing

- Commit `data/runs.csv`, `results/`, and your rules. Do not commit `alerts_export.json` if it contains anything you would not share.
- Fill the README results table from `results/comparison.md`, and keep the Limitations section.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Indexer container exits | `vm.max_map_count`, free RAM |
| Agent not connecting | VM can reach host on 1514/1515; agent name; time sync |
| No Sysmon alerts | `ossec.conf` has the Sysmon `eventchannel` block; agent restarted |
| Every test shows missed | Clock skew between VM and host; check timestamps in `runs.csv` against alert times |
| `evaluate.py` TLS error | Set `WAZUH_CA_CERT` to the indexer root CA, or use `--insecure` in the lab |
| Test errors with `exit_status` starting `error:` | Prerequisite download blocked, or Defender removed the payload |
