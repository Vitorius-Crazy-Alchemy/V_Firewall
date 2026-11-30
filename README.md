# V Firewall (v4.0 — Codename: Gibson)

**V Firewall** is a Linux desktop security management suite built with **Python 3**, **GTK 4**, and **Libadwaita**. Rather than replacing Linux packet filtering, it acts as a desktop control plane around **`firewalld`** (`firewall-cmd` and read-only D-Bus), **`nftables`**, **`systemd`/cgroups**, **`iproute2` (`ss`/`ip`/`tc`)**, **`flatpak`**, and **Polkit (`pkexec`)**, combined with a multidimensional **IDS 3D Cyber-City** forensic visualizer, **Photonic MTP** security orchestration, process ancestry auditing (**LineageGuard**), offline IPSet geo-blocking, always-on kernel log IDS monitoring, and an unprivileged async **Deception & Honeypot** engine.

> **Version:** `4.0` (`Gibson`) • **Package Version:** `4.0.0` • **Author:** Vitorius • **License:** [MIT](LICENSE)

---

## What's New in v4.0 (Gibson)

- **IDS 3D Cyber-City & Full Forensic Probe Ledger (`backend/ids.py`, `ui/cyber_city.py`)**:
  - **Unified Multidimensional Forensic Ledger (`IdsForensicLedger`)**: Persists every denied kernel probe packet from `journalctl -k` (`~/.local/share/v-firewall/ids/ids_forensic.jsonl`)—not just 5-port scan bursts—alongside correlated **Honeypot** decoy hits, **Photonic MTP** coherence/refraction alerts, and **LineageGuard** ancestry anomalies with 5D coordinates (`sector_x`, `sector_z`, `elevation_y`, `spectral_color`, `epoch_ts`), TCP flags, `TTL`/`HOPLIMIT`, mDNS/multicast classification, RFC-5737 probe simulation (`simulate_probe_wave`), and **JSONL / CSV / JSON** export.
  - **Interactive 3D "Gibson" Matrix (`CyberCityWidget`, `IdsCyberCityPage`)**: Pure Cairo 3D cyber-city renderer with near-plane clipping (`NEAR_Z`), glowing sector grid, orbiting Photonic coherence shield rings around `GIBSON HOST CORE`, Z-sorted translucent attacker & service skyscrapers, animated parabolic attack beams, mouse/keyboard fly-through (`WASD` / Arrows / `Q` / `E` / `Space` / `R`), **4D temporal history scrubber**, and click-to-inspect tower isolation (`Block IP`, `Refract λ3`).
  - **Always-On IDS & Kernel `log-denied` Control**: Hydrates recent kernel packet history on startup, suppresses benign LAN mDNS/SSDP multicast from false burst alerts, adds `ids_always_monitor` (`SettingsPage` toggle + `sync_ids_for_profile`), and exposes `firewalld` `--get-log-denied` / `--set-log-denied=all` in the UI (`FirewallCore.get_log_denied` / `set_log_denied`).

## Previous Highlights (v3.5 PHOTON / v3.4 GEOS)

- **Photonic MTP Security Fabric (`backend/photonic/`)**:
  - **MTP Micro-Transfer Policy Coupons (`coupons.py`)**: Alignment-checked, SHA-256 stamped security policy coupons (`Optical Path Lock`, `Dark-Fiber Stealth Shield`, `Alien-Wavelength Redirect Guard`, `Prism Cleartext Egress Suppressor`) bonded onto `nftables` (`inet vfw_photon_*`).
  - **Optical Coherence & Tap Guard (`coherence.py`)**: Unprivileged sysfs/ARP/route sensor detecting `IFF_PROMISC` taps, gateway MAC shifts, link speed downgrades, SFP DOM metrics, and VPN tunnel eclipses.
  - **Photonic Phase-Lock (`phaselock.py`)**: Time-synchronized HMAC-SHA256 moving-target UDP knock gate (`32000–60998`) with anti-replay nonces (`--photon-knock`).
  - **WDM Spectral Lane Policer (`wavelength.py`)**: Classifies flows across $\lambda_0$–$\lambda_3$ (`1310nm`–`1610nm`) in `inet vfw_photon_mtp` with $\lambda_3$ Dark Sinkhole refraction.
- **LineageGuard Live Enforcement (`LineageEnforcer`)**: Connects `NetworkMonitor` snapshots to `/proc/[pid]` process-tree analysis (`LineageResolver`, `LineagePolicyEngine`, `ProcessFreezer`, `EphemeralLeaseManager`).
- **Country Geo-Blocking (`GeoBlockManager`)**: Builds `firewalld` `hash:net` IPSets (`vfw_geo_<CC>`) and zone drop rich rules from local `.zone` files or offline fallback CIDRs.
- **Immutable Linux / Bazzite Compatibility & D-Bus Helper**: Native `org.fedoraproject.FirewallD1` read path (`FirewallDbusClient`) plus allowlisted Polkit helper (`backend/privileged_helper.py`) installed to `/usr/libexec` or `/usr/local/libexec`.

---

## What This App Actually Does

### 1. Core Firewall Orchestration (`backend/core.py`)
- **Zones, Services, Ports & Rich Rules**: Reads and modifies `firewalld` runtime and `--permanent` rules, NAT masquerading, ICMP block rules/inversion, port forwarding, and rate limits.
- **Transactional Write Batching**: Groups multi-step configuration changes into a single `pkexec` prompt (`execute_batch` / `execute_structured`) with per-instance response caching and cache invalidation.
- **IP & CIDR Blocking**: Validates IPv4/IPv6 addresses and CIDRs via Python `ipaddress`, rejects traffic in both zone rich rules (`source`/`destination`) and `--direct` `INPUT`/`OUTPUT` chains, and terminates active sockets via `ss -K`.
- **Multi-Layer Application Blocking (`block_application` / `block_app`)**: Blocking a service or desktop application does not rely on a single mechanism:
  - Kills active application sockets with `ss -K`.
  - Applies Flatpak network restrictions (`flatpak override --unshare=network` and `flatpak kill`) for discovered Flatpak apps.
  - Injects `iptables` cgroup path (`-m cgroup --path ...`) and `systemctl [--user] set-property --runtime ... IPAddressDeny=any` constraints while skipping protected system units (`init.scope`, `systemd-`, `dbus`, `NetworkManager`, `polkit`, `firewalld`, session scopes).
  - Applies UID owner blocks only for non-interactive dedicated service UIDs (`uid != os.getuid()`).
- **Panic Lockdown Mode**: Runs `firewall-cmd --panic-on` / `--panic-off` to cut or restore all host network traffic immediately from the GUI header, system tray menu, or CLI (`--unpanic`).
- **Rule Snapshots**: Exports all zone configurations to versioned JSON (`version: "4.0"`, `codename: "Gibson"`) and imports backups compatible with versions `1.0` through `4.0`.

### 2. Security Profiles & Geo/IDS Automation (`backend/profiles.py`, `data/default_config.json`)
- **Clean Fresh Install**: Starts with **no active profile** (`active_profile: ""`) so existing system firewall rules are never overwritten until you explicitly activate a tier. Switching profiles backs up current rules automatically before applying a clean slate for that profile's target zone:

| Profile | Target Zone | Tier | Included Rules & Security Controls |
| :--- | :--- | :--- | :--- |
| **Home** | `home` | Standard | Allows `dhcpv6-client`, `mdns`, `samba-client`, `ssh`; minimal logging |
| **Public** | `public` | Standard | Allows `dhcpv6-client`; `log-denied=all` |
| **Corporate** | `work` | Premium | Compliance `SOC2`; allows `dhcpv6-client`, `dns`, `https` + TCP `443`, `8443`; `log-denied=all`, ICMP block inversion, `10/m` rate limiting, Geo-Block (`CN`, `RU`, `KP`, `IR`), IDS kernel monitor |
| **Gaming** | `home` | Standard | Allows `dhcpv6-client`, `mdns` + Steam/STUN/VOIP ports (`27015-27030/tcp+udp`, `3478-3480/udp`, `27000-27100/udp`, `4380/udp`) |
| **Maximum Security** | `drop` | Premium | Compliance `HIPAA`; zero services allowed; outbound/explicit ports `443/tcp`, `53/udp`; `log-denied=all`, ICMP block inversion, `10/m` rate limiting, Geo-Block (`CN`, `RU`, `KP`, `IR`, `SY`, `CU`), IDS kernel monitor |

- `ProfileManager` also supports programmatic creation, duplication, update, and deletion of custom profiles in `config.json`.

### 3. Live Network Monitor & Bandwidth Tracker (`backend/monitor.py`)
- Reads `/proc/net/tcp`, `/proc/net/tcp6`, `/proc/net/udp`, and `/proc/net/udp6` (plus `psutil` fallback) in a background polling loop to build cached `ConnectionInfo` snapshots (protocol, local/remote endpoints, port service label, socket state, PID, and process name) while skipping unspecified wildcard sockets.
- Computes per-interface RX/TX throughput and byte totals directly from `/proc/net/dev` (`BandwidthTracker`, excluding `lo`).

### 4. Service & Application Discovery (`backend/scanner.py`)
- Inventories running system daemons, `firewalld` XML service definitions (`/usr/lib/firewalld/services`, `/etc/firewalld/services`), `systemd` units, listening sockets, Flatpak applications (with sandbox override inspection), and desktop `.desktop` entries so users can toggle access without writing manual `firewall-cmd` commands.

### 5. LineageGuard (`backend/lineage/`)
- **Ancestry Reconstruction (`resolver.py`)**: Walks parent PIDs from `/proc/[pid]` up to PID `1`, checking `starttime` to stop on PID-reuse races, and builds a SHA-256 chain hash from executable paths and UIDs. Recognizes terminal emulators (such as `ptyxis`, `konsole`, `alacritty`, `kitty`, `wezterm-gui`, `foot`, `tilix`, `xterm`, `kgx`, `gnome-terminal-`, etc.), shells, dev tools, and browsers.
- **Anomaly Detection (`policy.py` & `enforcer.py`)**: Evaluates non-loopback `ESTABLISHED` / `SYN_SENT` / `ACTIVE` sockets for the current user UID and flags:
  - `DEV_SUPPLY_CHAIN_ANOMALY` (e.g., `npm`, `node`, `pip`, `cargo`, `gem`, `composer` spawning `curl`, `wget`, `nc`, `python`, `ssh`, `bash`, etc.)
  - `BROWSER_ESCAPE_SPAWN` (browsers spawning shells or network tools)
  - `HIDDEN_EXEC_ANOMALY` (binaries running from `/tmp`, `/var/tmp`, `/dev/shm`, or `/.cache/`)
  - `UNSANCTIONED_LINEAGE`
- **Micro-Freezing & Ephemeral Leases (`freezer.py`, `leases.py`)**: Suspends or terminates offending process groups (`SIGSTOP` / `SIGCONT` / `SIGKILL`), stores approved lineage hashes in `lineage_trust.json`, and manages temporary non-permanent `firewalld` runtime rich rules across 4 presets (`5m`, `15m` default, `1h`, or `Process Lifetime`), automatically reaping rules and killing sockets (`ss -K`) on expiration or PID exit.

### 6. Deception Engine & Honeypot (`backend/honeypot/`)
- **Unprivileged Async Listeners (`engine.py`)**: Runs `asyncio` TCP decoys bound to high unprivileged ports (`12000`–`12590`), optionally paired with `firewalld` port redirection via `HoneypotArbiter`:
  - **Static Decoys**: `SSH` (`22` → `12022`), `HTTP` (`80` → `12080`), `SMB` (`445` → `12445`), `Telnet` (`23` → `12023`), `MySQL` (`3306` → `12306`), `Redis` (`6379` → `12379`), and `Sticky TCP Tarpit` (`8888` → `12000`, trickling 1 byte every 8s).
  - **Liquid Protocol Fabric (`liquid.py`)**: Synthesizes handshakes and harvests credential probes on `FTP` (`21` → `12021`), `SMTP` (`25` → `12025`), `VNC` (`5900` → `12590`), and `RDP` (`3389` → `12389`).
- **Collision Arbitration (`arbiter.py`)**: Verifies target external ports against `ServiceAppScanner`, `NetworkMonitor`, and `ss -Htlun` before configuring `firewalld` port forwards so real local daemons are never overridden.
- **Anti-Reconnaissance (`morph.py`, `deflator.py`, `honeyfiles.py`)**:
  - `OSMorpher`: Returns intentionally contradictory banners across services in `polymorphic` mode, or emulates `fedora`, `windows_server`, `freebsd`, or `cisco`.
  - `ScannerDeflator`: Flags automated web fuzzers (`sqlmap`, `nikto`, `dirbuster`, `gobuster`, `nmap`, rapid request bursts, traversal/SQLi/XSS paths) and streams chunked `Content-Encoding: gzip` null-byte payloads.
  - `HoneyFileManager`: Stages realistic dummy encrypted files (`.kdbx`, `.sql.gpg`, `.enc`, PKCS#8 PEM) on disk and streams `/backups/<file>` downloads throttled to ~40 KB/s (`4096` bytes every `0.1s`).
- **Score-Based Auto-Quarantine (`quarantine.py`, `telemetry.py`)**: Normalizes IPv4-mapped IPv6 addresses, whitelists `127.0.0.1`, `::1`, default gateway, and `/etc/resolv.conf` nameservers, logs JSONL incidents, accumulates threat scores (`port_probe: +15`, `credential_attempt: +25`, `port_scan_multiple: +30`, `exploit_url_probe: +40`, `canary_download: +50`), and calls `FirewallCore.block_ip()` when `honeypot_ban_threshold` (default `75`) is reached.

---

## User Interface & Desktop Integration

The main window (`ui/app.py`, `ui/pages.py`) uses an adaptive `Adw.NavigationSplitView` with **11 sections**, plus global header controls (**Panic**, **Reload**, **Settings**, **About**):

1. **Dashboard** — Firewall status summary cards, quick IP block, auto-scanned services/apps summary, Honeypot, Photonic MTP & IDS 3D Cyber-City shortcuts, live interface RX/TX rates, and recent audit events.
2. **Firewall Rules** — Per-zone editor for allowed services, allowed ports, explicitly blocked IPs/subnets, and custom rich rules.
3. **Network Monitor** — Real-time searchable socket table with TCP/UDP and state filters (`ESTABLISHED`, `LISTEN`, `TIME_WAIT`) and quick actions.
4. **Services & Applications** — Rescan, filter by category/status, add custom rules, and toggle network permissions for system services, daemons, Flatpaks, and desktop apps.
5. **LineageGuard** — Toggle live enforcement and `SIGSTOP` micro-freezing, choose lease duration presets, inspect current shell ancestry, triage frozen process groups, revoke/manage active leases, and manage approved SHA-256 lineage signatures.
6. **Honeypot & Decoys** — Master deception toggle, kernel port redirection control, 24h metrics, Scanner Deflator toggle, OS Morphing mode selector, individual switches for all 11 decoys, staged canary vault listing, live incident feed, and quarantined IP release controls.
7. **Photonic MTP** — Optical Coherence & Tap Guard interface telemetry, MTP Micro-Transfer Policy Coupon bonding/transfer, Photonic Phase-Lock rotating UDP knock gate (`Test Self-Knock`, seed rotation, client CLI), and WDM Spectral Lane ($\lambda_0$–$\lambda_3$) monitoring & dark refraction.
8. **IDS 3D Cyber-City** — Interactive *Hackers*-inspired 3D cyber-city matrix with camera orbit/fly-through controls, 4D temporal history scrubber, kernel `--set-log-denied=all` toggle, RFC-5737 probe simulator, selected tower inspection (`Block IP` / `Refract λ3`), and expandable forensic packet log with JSONL/CSV/JSON export.
9. **Security Profiles** — Activate `Home`, `Public`, `Corporate`, `Gaming`, or `Maximum Security`, view tier capabilities, and create/restore JSON rule backups.
10. **Event Log** — Searchable firewall/IDS/honeypot/photonic audit trail with severity filters (`info`, `warning`, `alert`, `critical`), JSON/CSV/TXT export, and log clear.
11. **Settings** — Start minimized, panic confirmation toggle, XDG login autostart, minimize-to-tray on close, monitor refresh interval (`1s`, `2s`, `4s`), startup auto-scan toggle, always-on IDS capture toggle, `firewalld`/`nftables`/platform diagnostics, About/License dialogs, and reset to defaults.

Desktop integration (`main.py`, `ui/tray.py`) also includes:
- **System Tray Indicator**: Native `org.kde.StatusNotifierItem` + `com.canonical.dbusmenu` implementation showing active status (`• v4.0 Gibson`), desktop notifications, quick Monitor/Photonic/IDS 3D Cyber-City/Profile actions, and Panic toggle.
- **Single-Instance IPC**: UNIX domain socket server (`$XDG_RUNTIME_DIR/vitorius-firewall.sock` or `/tmp/vitorius-firewall-$UID.sock`) that brings the existing window to focus on repeat launches.

---

## Requirements & Installation

### System & Python Dependencies
- **OS**: Linux with `firewalld` and kernel `nftables` (built and tested primarily for Fedora Linux / RHEL / CentOS Stream / Bazzite).
- **Runtime**: Python `>= 3.10`, GTK 4, Libadwaita `>= 1.0`, `PyGObject >= 3.44`, `psutil >= 5.9`.
- **System Tools**: `firewalld` (`firewall-cmd`), `nftables` (`nft`), `iproute` (`ss`, `ip`), `polkit` (`pkexec`), `systemd` (`systemctl`, `journalctl`), `flatpak` (optional, for Flatpak sandbox overrides).

### Install & Launch
```bash
cd ~/Desktop/Vitorius/V_Firewall_4_0   # or your cloned directory

# Install application menu entry, desktop shortcut, and hicolor icons
bash install.sh

# Optional: also install the allowlisted Polkit helper
# (uses /usr/libexec + /usr/share/polkit-1/actions on mutable systems,
#  or /usr/local/libexec + /etc/polkit-1/actions on immutable Bazzite/ostree)
bash install.sh --install-policy

# Launch the GUI (writes launcher diagnostics to $XDG_RUNTIME_DIR/v-firewall.log)
./run.sh
```

### CLI Options
```bash
python3 main.py --minimized                  # Also accepts -m, --tray, --start-minimized
python3 main.py --unpanic                    # Also accepts --disable-panic (restores network traffic)
python3 main.py --photon-knock HOST PORT     # Send HMAC-SHA256 Photonic Phase-Lock UDP knock
```

### Uninstall
```bash
bash uninstall.sh
```

---

## Runtime Data Locations & Project Layout

### User Data & Config Paths
- Config & lineage trust DB: `~/.config/v-firewall/config.json`, `~/.config/v-firewall/lineage_trust.json`
- Audit logs, forensic IDS ledger, rule backups & GeoIP `.zone` files: `~/.local/share/v-firewall/logs/`, `~/.local/share/v-firewall/ids/ids_forensic.jsonl`, `~/.local/share/v-firewall/backups/rules/`, `~/.local/share/v-firewall/geoip/`
- Honeypot telemetry & canary vault: `~/.local/share/vitorius-firewall/honeypot/honeypot_events.jsonl`, `~/.local/share/vitorius-firewall/honeypot/canary_vault/`
- Autostart entry (when enabled): `~/.config/autostart/v-firewall.desktop`
- Launcher log: `$XDG_RUNTIME_DIR/v-firewall.log` (or `~/.local/share/v-firewall/logs/launcher.log`)

### Repository Structure
```text
V_Firewall_4_0/
├── main.py                     # CLI entry point (--photon-knock, --unpanic), IPC wakeup, Adw init
├── pyproject.toml              # Package metadata (v-firewall 4.0.0) and Python dependencies
├── install.sh / run.sh / uninstall.sh
├── policy/
│   └── com.v.firewall.policy   # Polkit action definition for v-firewall-helper
├── data/
│   ├── default_config.json     # Built-in security profiles & default settings (4.0 Gibson)
│   └── icons/ & *.svg          # Normal and panic-mode SVG/PNG application icons
├── backend/
│   ├── version.py              # Centralized version & release codename (4.0 Gibson)
│   ├── core.py                 # FirewallCore, nft/firewall-cmd/tc/ss/cgroup/Flatpak orchestration
│   ├── dbus_client.py          # FirewallDbusClient (Gio.DBusProxy read path)
│   ├── privileged_helper.py    # Allowlisted argv-based Polkit helper (firewall-cmd, photon nft, tc)
│   ├── geoblock.py             # GeoBlockManager (country IPSets & .zone loader)
│   ├── ids.py                  # IdsForensicLedger & IdsLogMonitor (full 5D telemetry + burst alerts)
│   ├── monitor.py              # NetworkMonitor (/proc/net + psutil) & BandwidthTracker
│   ├── profiles.py             # ProfileManager, FirewallLogger & backup/restore
│   ├── scanner.py              # ServiceAppScanner (services, sockets, Flatpaks, .desktop apps)
│   ├── lineage/                # Resolver, PolicyEngine, Enforcer, ProcessFreezer, EphemeralLeases
│   ├── honeypot/               # DeceptionEngine, Arbiter, Morph, Deflator, HoneyFiles, Quarantine, Decoys
│   └── photonic/               # PhotonicMtpEngine, MtpCouponEngine, CoherenceGuard, PhaseLockServer, WdmSpectralPolicer
├── tests/                      # Unit & integration tests (core, Photonic MTP, IDS 3D Cyber-City)
└── ui/
    ├── app.py                  # VitoriusFirewallApp, MainWindow, SingleInstanceServer, Lineage triage
    ├── cyber_city.py           # Pure Cairo 3D Cyber-City matrix renderer & interactive GTK4 canvas
    ├── pages.py                # 11 Libadwaita pages (including PhotonicPage & IdsCyberCityPage)
    └── tray.py                 # StatusNotifierItem & dbusmenu system tray indicator
```
