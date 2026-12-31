<p align="center"><img src="docs/app-icon.png" width="160" alt="Pingfence XDR icon"></p>

# Pingfence XDR

A native macOS app that runs a complete SIEM/XDR platform on your Mac: the **server (manager)**, the **indexer**, and the **dashboard**, based on **Wazuh 4.14.10**. You control everything from one window.

![Pingfence XDR overview](docs/screenshots/overview.png)

> **Built on Wazuh.** The images are built on your Mac from the official Wazuh images of
> [wazuh/wazuh-docker](https://github.com/wazuh/wazuh-docker) (tag `v4.14.10`), with the name and artwork replaced
> (see [Resources/stack/branding](Resources/stack/branding)).
> Pingfence XDR is not affiliated with or endorsed by Wazuh, Inc. Wazuh is licensed under GPLv2, and so is this project.

## Why Docker?

The manager only runs on Linux, and it can't be compiled for macOS. So this app does what the official single-node deployment does: it runs the three official components as Linux containers through Docker Desktop. On Apple silicon those containers run natively as arm64 images. No features are removed: rules, decoders, FIM, SCA, vulnerability detection, active response, the API, agent enrollment and the dashboard are the official ones, with the name and artwork changed. A fourth container, the XDR engine, is added by this app.

## Features

| | |
|---|---|
| **Overview** | Start, stop, and restart the stack. Shows live container state and endpoint health for the manager, indexer, and dashboard. Shows access credentials. |
| **Dashboard** | The full dashboard inside the app, with downloads, file uploads, and session persistence. |
| **Deploy Agents** | Install commands for macOS, Linux (DEB/RPM), and Windows agents. Also: the agent `ossec.conf` `<client>` block, a one-line command to re-point an installed agent, firewall and port rules for the server and endpoints, **one-click "enable all scans"** for every agent, endpoint verification commands for each OS, and a connection and scan check covering every agent. |
| **Respond** | Fix findings on a computer with one click: update vulnerable Linux packages, correct failed settings, quarantine files, stop processes, block addresses, or isolate the computer. Every request and result is kept in the **Fix Log**. |
| **Incidents** | Related alerts are grouped into one incident with a score, the reasons for it, a timeline, the computers, users and files involved, and response buttons. With notes, owner, status and export. |
| **Hunt** | One search language over alerts, incidents, processes, connections, software, services, users, vulnerabilities and the audit log. |
| **Playbooks** | Suggested responses that wait for your approval, or run by themselves if you choose so. Each can be undone. |
| **Detections** | Your own searches as detections, with a test over the last 30 days. Imports Sigma rules. |
| **Threat List** | Known bad addresses, domains and file hashes, also checked against stored alerts. Optional public feeds. |
| **Coverage** | Which ATT&CK techniques your rules can see. |
| **Devices, Connectors, Reports** | Devices without an agent; Microsoft 365, Entra, GitHub, syslog and Slack; evidence reports for PCI DSS, HIPAA, ISO 27001, SOC 2, NIST and CMMC. |
| **Audit Log** | Every action taken in the app, in a chain that shows later changes. |
| **Logs** | Live logs for each container, plus the app's own activity log. |
| **Settings** | Stack folder, ports, and a full data reset. |
| **Menu bar** | Shield icon showing status, with quick start and stop. |

## Screenshots

Computer names, addresses and similar details are covered in gray.

<table>
<tr>
<td width="50%" valign="top"><b>Incidents</b><br>Related alerts grouped into one scored incident, with a timeline and response buttons.<br><img src="docs/screenshots/incidents.png" alt="Incidents page"></td>
<td width="50%" valign="top"><b>Hunt</b><br>One search over alerts, processes, connections, software, users and vulnerabilities.<br><img src="docs/screenshots/hunt.png" alt="Hunt page"></td>
</tr>
<tr>
<td width="50%" valign="top"><b>Respond</b><br>Vulnerabilities and failed settings on a computer, and what can be done about each.<br><img src="docs/screenshots/respond.png" alt="Respond page"></td>
<td width="50%" valign="top"><b>Playbooks</b><br>Suggested responses. Each asks first unless you choose Automatic.<br><img src="docs/screenshots/playbooks.png" alt="Playbooks page"></td>
</tr>
<tr>
<td width="50%" valign="top"><b>Detections</b><br>Your own searches as detections, plus Sigma import.<br><img src="docs/screenshots/detections.png" alt="Detections page"></td>
<td width="50%" valign="top"><b>Threat List</b><br>Known bad addresses, domains and checksums, with optional public feeds.<br><img src="docs/screenshots/threat-list.png" alt="Threat List page"></td>
</tr>
<tr>
<td width="50%" valign="top"><b>Coverage</b><br>ATT&amp;CK techniques with at least one active rule, by tactic.<br><img src="docs/screenshots/coverage.png" alt="Coverage page"></td>
<td width="50%" valign="top"><b>Reports</b><br>Audit evidence for each requirement of a standard.<br><img src="docs/screenshots/reports.png" alt="Reports page"></td>
</tr>
<tr>
<td width="50%" valign="top"><b>Deploy Agents</b><br>Guided agent setup, with every scan turned on from one place.<br><img src="docs/screenshots/deploy-agents.png" alt="Deploy Agents page"></td>
<td width="50%" valign="top"><b>Devices</b><br>Devices on the network that have no agent.<br><img src="docs/screenshots/devices.png" alt="Devices page"></td>
</tr>
<tr>
<td width="50%" valign="top"><b>Connectors</b><br>Microsoft 365, Entra and Defender, GitHub, syslog and Slack.<br><img src="docs/screenshots/connectors.png" alt="Connectors page"></td>
<td width="50%" valign="top"><b>Audit Log</b><br>Every action, in a chain that shows later changes.<br><img src="docs/screenshots/audit-log.png" alt="Audit Log page"></td>
</tr>
<tr>
<td width="50%" valign="top"><b>Dashboard</b><br>The full dashboard, inside the app.<br><img src="docs/screenshots/dashboard.png" alt="Dashboard page"></td>
</tr>
</table>

## Install

1. Install [Docker Desktop](https://www.docker.com/products/docker-desktop/) and give it at least **6 GB of memory** (8 GB recommended).
2. Download the latest `Pingfence-XDR-*-macOS-arm64.dmg` from [Releases](../../releases), open it, and drag **Pingfence XDR** to Applications.
3. The app is ad-hoc signed, not notarized. macOS blocks the first launch: open it once, then choose **System Settings → Privacy & Security → Open Anyway**. Or run:
   ```bash
   xattr -dr com.apple.quarantine "/Applications/Pingfence XDR.app"
   ```
4. Click **Start Pingfence XDR**. On the first run the app generates TLS certificates and downloads and prepares about 3 GB of images. That takes a few minutes.
5. Log in to the dashboard as `admin`, with the password shown in the app under **Overview → Access**.

### Passwords

A new installation creates its own random passwords before the services first start. The app shows them under **Overview → Access**, and they are saved in `.env` in the stack folder. Keep that file private.

| Component | URL | User |
|---|---|---|
| Dashboard | https://localhost | `admin` |
| Server API | https://localhost:55000 | `wazuh-wui` |
| Indexer | https://localhost:9200 | `admin` |

To replace all of them, run this while the services are running. It checks that every new password works, and puts the previous ones back if one doesn't:

```bash
bash ~/Library/Application\ Support/PingfenceXDR/stack/change-passwords.sh
```

An installation that was set up before this keeps the passwords it had. If the app says they are the default credentials, they are public: run the command above.

## Setting up an agent

**Deploy Agents** is a guided, numbered flow. Choose *This Mac* or *Another computer* (macOS, Debian/Ubuntu, RHEL-family Linux or Windows). Each **Copy** button copies one complete, single-line command, safe to paste into zsh, bash or PowerShell, and every step can be re-run. On this Mac, each step also has **Run on this Mac**, which uses the standard macOS administrator prompt.

1. Turn on all scans on the server (once per group).
2. Remove any previous agent: an uninstall command, plus removal of the old registration on the server.
3. Download and install the agent. The processor type is detected automatically; Linux uses apt/dnf so dependencies are installed.
4. Allow the server's scan policies (`sca.remote_commands=1`).
5. Start the agent and connect. The page watches live until it's connected.
6. Check that every scan is running.

## Enable all scans

**Deploy Agents → step 1, Turn on all scans on the server** pushes one centralized `agent.conf` to an agent group (default: `default`). It has separate `<agent_config os="Darwin|Linux|Windows">` blocks, so every agent in the group gets the right settings for its OS and restarts itself within about a minute. Wazuh's `verify-agent-conf` validates the file before it's installed, and the previous version is backed up.

| Capability | macOS | Linux | Windows |
|---|---|---|---|
| File integrity monitoring | scheduled every 30 min: system binaries, `/private/etc`, LaunchAgents/Daemons, Applications, Downloads | real-time: `/etc`, binaries, `/boot`, cron, `.ssh` | real-time: hosts file, Tasks, Startup folders, Downloads, Program Files |
| Registry monitoring | — | — | Run/RunOnce, Policies, Winlogon, Services, Security |
| Rootkit & malware (rootcheck) | ✔ | ✔ | ✔ |
| CIS configuration assessment (SCA) | ✔ (adapted CIS macOS 15 benchmark for macOS 15 and later) | ✔ | ✔ |
| Inventory: hardware, OS, network, packages, ports, processes, users, groups, services, browser extensions | ✔ | ✔ | ✔ (+ hotfixes) |
| Vulnerability detection (server side, from inventory) | ✔ | ✔ | ✔ |
| Security logs | unified log (agent default), install.log | journald, auditd, auth/secure, dpkg | Sysmon, Defender, PowerShell, Task Scheduler, Firewall, System, Application |
| osquery / Docker events (optional) | osquery | osquery, Docker | osquery |

Prefer configuring a single endpoint? **Troubleshooting → Configure scans on one agent** gives a one-line command for each OS that writes the block into that agent's `ossec.conf` (replacing any earlier copy) and restarts it.

**Step 6, Check that every scan is running** lists every registered agent with its OS, version, group, config sync state and last keep-alive, plus advice for Disconnected or Never-connected agents. Expand an agent to see evidence that each scan type has actually run.

![Agent scan status](docs/screenshot-agent-scans.png)

## Fixing findings remotely

1. Open **Respond** and choose **Turn On Remote Fixes**. This adds the log rules to the server and offers the fix script to all agents. The server restarts for a few seconds.
2. Choose a computer, copy the command shown there and run it once on that computer as an administrator. It installs the script only if its checksum matches the one in the app. Press **Test**.
3. Use the **Fix** buttons. After fixes, the agent scans again and the lists are updated.

| | macOS | Linux | Windows |
|---|---|---|---|
| Update vulnerable software | by hand (macOS updates need the user's approval) | packages from apt, dnf or yum | not yet |
| Correct failed settings | 10 checks | 21 checks (Ubuntu 24.04 policy) | not yet |
| Quarantine and restore files, stop processes | ✔ | ✔ | not yet |
| Block addresses, isolate the computer | ✔ (pf) | needs `nftables` | not yet |

- The agent accepts only the fixed list of actions in [pingfence-fix.sh](Resources/stack/response/pingfence-fix.sh), never free-form commands. It runs them as root, so anyone with the server API password can use them: keep that password private.
- A fix counts as done only when the script has checked the change. Findings marked **By hand** have no safe automatic fix.
- An isolated computer can reach only the server. Blocks and isolation end when it restarts.
- Startup items can be turned off, local accounts locked, and evidence collected. **Several Computers…** runs one action on many computers.
- To switch remote fixes off on a computer, delete `active-response/bin/pingfence-fix` in the agent's folder (`/Library/Ossec` or `/var/ossec`).

## XDR engine

A fourth container, `engine`, reads new alerts every 20 seconds, also while the app is closed. It writes only to its own `pingfence-*` indexes. Its rules and tests are in [Resources/stack/xdr](Resources/stack/xdr) and [Tests/xdr](Tests/xdr):

```bash
swift build -c release                                  # test_recorder.py uses the built recorder
for t in Tests/xdr/test_*.py; do python3 "$t"; done     # test_engine.py needs the "yaml" module
bash Tests/xdr/test_rules.sh; bash Tests/xdr/test_fix.sh  # in throwaway containers
```

**Recorder.** By default, agents list programs once an hour. The recorder also reports each program as it starts, with its parents, plus logins, new startup items and connections. Copy the command from **Respond → Processes**.
- macOS: needs Full Disk Access for `/Library/Application Support/PingfenceXDR/pingfence-sensor`. After an update of the recorder, macOS may ask for this again. It reads Apple's `eslogger`, whose format Apple may change.
- Linux: uses `auditd`, on the host and not inside containers.
- Windows: install Microsoft Sysmon.
- Passwords, keys and tokens in the usual forms are removed from command lines before they are stored. An unusual form can still get through.

**What it does not do**
- It detects and responds after a program has started. It does not stop programs beforehand, and has no machine-learning antivirus, memory capture or ransomware rollback.
- The macOS recorder does not record DNS lookups, file writes or library loading.
- It cannot disable cloud accounts, end cloud sessions or delete email.
- There is one kind of user, the administrator: no roles, single sign-on or multi-tenancy.
- There is no free remote shell, on purpose: it would give anyone with the API password full control of every computer.
- Reports are evidence, not certificates. There is no mapping for SOX. It has not been tested by an independent lab.

## Agent not showing up?

Open **Deploy Agents** and follow the steps: step 2 cleanly removes any old agent and its old registration on the server (a reinstall under the same name is otherwise refused as a "Duplicate agent name"), and step 6 shows the connection and scan status of every agent. **Troubleshooting** at the bottom has commands for each common problem. The usual cause is an agent pointed at the wrong address, for example after DHCP changes this Mac's IP.
- Agent on the same Mac as the server: use `127.0.0.1` as the server address.
- Other machines: use this Mac's Bonjour hostname (`<name>.local`), or reserve its IP on your router.
- Re-point an installed macOS agent:
  ```bash
  sudo sed -i '' 's|<address>[^<]*</address>|<address>127.0.0.1</address>|' /Library/Ossec/etc/ossec.conf && sudo /Library/Ossec/bin/wazuh-control restart
  ```
- Agents need outbound TCP 1514 and 1515 to this Mac. If the macOS firewall is on, allow `/Applications/Docker.app/Contents/MacOS/com.docker.backend`.

## Ports

`443` dashboard · `1514/tcp` agent events · `1515/tcp` enrollment · `514/udp` syslog · `55000` server API · `9200` indexer

All of them accept connections from your network, not only from this Mac. If nobody else needs the dashboard, the API or the indexer, put `127.0.0.1:` before `443`, `55000` and `9200` in `docker-compose.yml` in the stack folder. An app update replaces that file.

## Where things live

- Compose stack and config: `~/Library/Application Support/PingfenceXDR/stack`. Edit `config/manager/ossec.conf` and so on, then restart the service in the app. Changes to `ossec.conf` made in the dashboard are lost at the next restart.
- Data (alerts, agents, indexes): Docker volumes in the `pingfence-xdr` compose project.
- Upgrading from the app's earlier "Wazuh" version: the first **Start** copies your data and configuration to the new names. The old `wazuh-mac_*` volumes and the `WazuhMac` folder are kept as a backup; delete them once you are happy.
- The first **Start** also renames the server's internal host from `wazuh.manager` to `pingfence.manager`, in stored alerts and inventory too.
- Still named `wazuh`: the indexer and dashboard host names, index names, configuration keys and the agent packages. Certificates, stored alerts and agents depend on them.
- Command-line access works too:
  ```bash
  cd ~/Library/Application\ Support/PingfenceXDR/stack && docker compose -p pingfence-xdr ps
  ```

## Build from source

Requires the Xcode Command Line Tools (Swift 5.9+) on an Apple silicon Mac.

```bash
./scripts/build_app.sh   # -> dist/Pingfence XDR.app
./scripts/make_dmg.sh    # -> dist/Pingfence-XDR-4.14.10-macOS-arm64.dmg
```

The project is a Swift package (`Sources/PingfenceXDR`, SwiftUI + WebKit). `scripts/make_icon.swift` renders the app icon: the Pingfence logo (`scripts/assets/pingfence-logo.png`) centered on a white macOS icon tile. The bundled stack lives in `Resources/stack` and is adapted from `wazuh-docker/single-node` at `v4.14.10`. `scripts/make_brand_assets.swift` generates the dashboard artwork. After changing anything in `branding/`, raise the `-r1` revision in the image tags and in `StackManager.swift`.

## License

GPLv2. See [LICENSE](LICENSE). Wazuh © Wazuh, Inc. The Wazuh name and logo are trademarks of Wazuh, Inc., used here only to identify the software this app is built on.
