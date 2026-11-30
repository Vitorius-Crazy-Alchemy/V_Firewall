#!/usr/bin/env python3
"""
V Firewall - Main Executable Entry Point
Next-Generation Linux Firewall with Process Lineage Provenance, Micro-Freezing & Deception Honeypot
Created by Vitorius
License: MIT
"""

import sys
import os
from pathlib import Path
import logging

# Ensure project root is in sys.path before local imports
PROJECT_DIR = Path(__file__).resolve().parent
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

from backend.version import VERSION, CODENAME, AUTHOR, LICENSE

__version__ = VERSION
__codename__ = CODENAME
__author__ = AUTHOR
__license__ = LICENSE


def _run_photon_knock_cli(argv: list[str]) -> int:
    """Headless CLI client for sending an authenticated Photonic Phase-Lock knock."""
    import argparse
    from backend.photonic.phaselock import send_phase_knock

    parser = argparse.ArgumentParser(prog='main.py --photon-knock', add_help=True)
    parser.add_argument('--photon-knock', nargs=2, metavar=('HOST', 'PORT'), required=True)
    parser.add_argument('--proto', choices=['tcp', 'udp'], default='tcp')
    parser.add_argument('--epoch-sec', type=int, default=30)
    parser.add_argument('--seed-hex', default='')
    parser.add_argument('--seed-file', default=str(Path.home() / '.config' / 'v-firewall' / 'photonic_seed.key'))
    args = parser.parse_args(argv)

    host, port_raw = args.photon_knock
    target_port = int(port_raw)
    if args.seed_hex:
        seed = bytes.fromhex(args.seed_hex.strip())
    else:
        seed = bytes.fromhex(Path(args.seed_file).expanduser().read_text(encoding='utf-8').strip())

    ok, udp_port, detail = send_phase_knock(
        seed=seed,
        host=host,
        target_port=target_port,
        protocol=args.proto,
        epoch_sec=args.epoch_sec,
    )
    if ok:
        print(f"✓ Photonic Phase-Lock ACK via UDP :{udp_port} — {detail}")
        return 0
    print(f"✗ Phase-Lock knock failed via UDP :{udp_port} — {detail}")
    return 1


if __name__ == '__main__':
    if '--help' in sys.argv or '-h' in sys.argv:
        print(
            f"V Firewall v{__version__} ({__codename__})\n"
            "Usage: main.py [OPTIONS]\n\n"
            "Options:\n"
            "  -m, --minimized, --tray, --start-minimized  Start minimized to system tray\n"
            "  --unpanic, --disable-panic                  Disable panic mode and restore traffic\n"
            "  --photon-knock HOST PORT                    Send Photonic Phase-Lock UDP knock\n"
            "  -v, --version                               Show version information\n"
            "  -h, --help                                  Show this help message"
        )
        sys.exit(0)

    if '--version' in sys.argv or '-v' in sys.argv:
        print(f"V Firewall v{__version__} ({__codename__})")
        sys.exit(0)

    if '--photon-knock' in sys.argv:
        sys.exit(_run_photon_knock_cli(sys.argv[1:]))

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(name)s: %(message)s',
    datefmt='%H:%M:%S'
)
logger = logging.getLogger('vfirewall')

import gi
gi.require_version('Gtk', '4.0')
gi.require_version('Adw', '1')
from gi.repository import Adw, GLib, Gtk, Gdk

from backend.core import FirewallCore
from backend.monitor import NetworkMonitor
from backend.profiles import ProfileManager, FirewallLogger
from ui.app import VitoriusFirewallApp


def check_single_instance() -> bool:
    """If another instance is already running, wake it and exit cleanly."""
    from ui.app import get_socket_path
    import socket
    sock_path = get_socket_path()

    try:
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(0.8)
        client.connect(sock_path)
        cmd = "PRESENT\n"
        if any(f in sys.argv for f in ('--minimized', '-m', '--tray', '--start-minimized')):
            cmd = "PING\n"
        client.sendall(cmd.encode('utf-8'))
        try:
            client.recv(1024)
        except Exception:
            pass
        client.close()
        logger.info("Existing V Firewall instance found. Wakeup signal sent.")
        return True
    except (ConnectionRefusedError, FileNotFoundError, socket.timeout, OSError):
        try:
            if os.path.exists(sock_path):
                os.unlink(sock_path)
        except OSError:
            pass
        return False


def ensure_desktop_integration():
    """Ensure desktop entry and hicolor icons exist so taskbar always displays the icon."""
    try:
        user_apps = Path.home() / '.local' / 'share' / 'applications'
        user_icons = Path.home() / '.local' / 'share' / 'icons' / 'hicolor'
        desktop_dir = Path.home() / 'Desktop'
        desktop_file = user_apps / 'v-firewall.desktop'
        icon_file = user_icons / 'scalable' / 'apps' / 'v-firewall.svg'
        run_script = PROJECT_DIR / 'run.sh'

        needs_desktop_sync = (not desktop_file.exists()) or (not icon_file.exists())
        if not needs_desktop_sync and desktop_file.is_file():
            try:
                if f'Exec="{run_script}"' not in desktop_file.read_text(encoding='utf-8'):
                    needs_desktop_sync = True
            except Exception:
                pass

        if needs_desktop_sync:
            import shutil, subprocess
            user_apps.mkdir(parents=True, exist_ok=True)
            (user_icons / 'scalable' / 'apps').mkdir(parents=True, exist_ok=True)

            src_svg = PROJECT_DIR / 'data' / 'v-firewall.svg'
            src_panic = PROJECT_DIR / 'data' / 'v-firewall-panic.svg'
            if src_svg.exists():
                shutil.copy2(src_svg, user_icons / 'scalable' / 'apps' / 'v-firewall.svg')
                shutil.copy2(src_svg, user_icons / 'scalable' / 'apps' / 'com.v.firewall.svg')
            if src_panic.exists():
                shutil.copy2(src_panic, user_icons / 'scalable' / 'apps' / 'v-firewall-panic.svg')
                shutil.copy2(src_panic, user_icons / 'scalable' / 'apps' / 'com.v.firewall-panic.svg')

            for s in [16, 24, 32, 48, 64, 128, 256, 512]:
                png_src = PROJECT_DIR / 'data' / 'icons' / f'{s}x{s}' / 'v-firewall.png'
                if png_src.exists():
                    target_dir = user_icons / f'{s}x{s}' / 'apps'
                    target_dir.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(png_src, target_dir / 'v-firewall.png')
                    shutil.copy2(png_src, target_dir / 'com.v.firewall.png')

            desktop_content = f"""[Desktop Entry]
Version=1.5
Name=V Firewall
GenericName=Next-Gen Linux Firewall
Comment=V Firewall {VERSION} ({CODENAME}) — Next-generation Linux firewall with IDS 3D Cyber-City, Photonic MTP Security, Process Lineage Provenance, Micro-Freezing & Deception Honeypot
Exec="{run_script}"
Path={PROJECT_DIR}
Icon=v-firewall
Terminal=false
Type=Application
Categories=System;Security;Settings;Network;
StartupNotify=true
StartupWMClass=com.v.firewall
Keywords=firewall;security;network;fedora;bazzite;ids;cybercity;3d;photonic;mtp;rules;ports;monitor;honeypot;lineage;v-firewall;
X-KDE-SubstituteUID=false
"""
            desktop_file.write_text(desktop_content, encoding='utf-8')
            (user_apps / 'com.v.firewall.desktop').write_text(desktop_content, encoding='utf-8')
            desktop_launcher = desktop_dir / 'v-firewall.desktop' if desktop_dir.is_dir() else None
            if desktop_launcher is not None:
                desktop_launcher.write_text(desktop_content, encoding='utf-8')
                desktop_launcher.chmod(0o755)

            def _refresh_caches():
                cmds = [
                    ['gtk-update-icon-cache', '-f', '-t', str(user_icons)],
                    ['update-desktop-database', str(user_apps)],
                    ['kbuildsycoca6'],
                    ['kbuildsycoca5']
                ]
                if desktop_launcher is not None:
                    cmds.append(['gio', 'set', str(desktop_launcher), 'metadata::trusted', 'true'])
                for cmd in cmds:
                    try:
                        subprocess.run(cmd, capture_output=True, timeout=3.0)
                    except Exception:
                        pass

            import threading
            threading.Thread(target=_refresh_caches, daemon=True).start()

        # Check autostart sync if enabled in settings
        config_path = Path.home() / '.config' / 'v-firewall' / 'config.json'
        if not config_path.exists():
            config_path = Path.home() / '.config' / 'vitorius-firewall' / 'config.json'
        if config_path.exists():
            import json, subprocess
            try:
                with open(config_path, 'r', encoding='utf-8') as f:
                    cfg = json.load(f)
                settings_cfg = cfg.get('settings', {})
                if settings_cfg.get('autostart', settings_cfg.get('auto_start', False)):
                    autostart_dir = Path.home() / '.config' / 'autostart'
                    autostart_file = autostart_dir / 'v-firewall.desktop'
                    run_script = PROJECT_DIR / 'run.sh'
                    autostart_content = f"""[Desktop Entry]
Version=1.5
Name=V Firewall
GenericName=Next-Gen Linux Firewall
Comment=V Firewall {VERSION} ({CODENAME}) — Next-generation Linux firewall with IDS 3D Cyber-City, Photonic MTP Security, Process Lineage Provenance, Micro-Freezing & Deception Honeypot
Exec="{run_script}" --minimized
Path={PROJECT_DIR}
Icon=v-firewall
Terminal=false
Type=Application
Categories=System;Security;Settings;Network;
StartupNotify=false
StartupWMClass=com.v.firewall
X-GNOME-Autostart-enabled=true
X-KDE-autostart-after=panel
X-KDE-autostart-phase=2
"""
                    if not autostart_file.exists() or autostart_file.read_text(encoding='utf-8') != autostart_content:
                        autostart_dir.mkdir(parents=True, exist_ok=True)
                        autostart_file.write_text(autostart_content, encoding='utf-8')
                        autostart_file.chmod(0o755)
                        subprocess.run(['systemctl', '--user', 'daemon-reload'], capture_output=True, timeout=3.0)
            except Exception as e:
                logger.debug(f"Error syncing autostart entry: {e}")
    except Exception as e:
        logger.debug(f"Could not auto-register desktop integration: {e}")


def main():
    if '--unpanic' in sys.argv or '--disable-panic' in sys.argv:
        core = FirewallCore()
        print("Disabling panic mode (unpanic)...")
        if core.disable_panic_mode():
            print("✓ Panic mode disabled. Network traffic restored.")
            FirewallLogger().log_event('panic_off', 'info', 'Panic mode disabled via command line - traffic restored')
            return 0
        else:
            print("✗ Failed to disable panic mode or authorization cancelled.")
            return 1

    if check_single_instance():
        return 0

    ensure_desktop_integration()

    logger.info(f"Starting V Firewall v{__version__} ({__codename__})...")

    # Set process and application name before GTK/Adwaita initialization for Wayland/X11 window matching
    GLib.set_prgname("com.v.firewall")
    GLib.set_application_name("V Firewall")

    Adw.init()

    # Configure icon theme search paths so GTK and Wayland find our icon immediately
    try:
        display = Gdk.Display.get_default()
        if display:
            theme = Gtk.IconTheme.get_for_display(display)
            theme.add_search_path(str(PROJECT_DIR / 'share' / 'icons'))
            theme.add_search_path(str(PROJECT_DIR / 'data'))
            theme.add_search_path(str(PROJECT_DIR / 'data' / 'icons'))
            user_icons = Path.home() / '.local' / 'share' / 'icons'
            if user_icons.exists():
                theme.add_search_path(str(user_icons))
        Gtk.Window.set_default_icon_name("v-firewall")
    except Exception as e:
        logger.debug(f"Error configuring icon theme: {e}")


    # Initialize backend components
    default_config = PROJECT_DIR / 'data' / 'default_config.json'
    
    fw_core = FirewallCore()
    monitor = NetworkMonitor()
    profiles = ProfileManager(str(default_config))
    fw_logger = FirewallLogger()

    # Launch GTK4/Adwaita Application
    app = VitoriusFirewallApp(
        firewall_core=fw_core,
        monitor=monitor,
        profiles=profiles,
        fw_logger=fw_logger,
        app_dir=str(PROJECT_DIR),
    )

    # Pass only supported flags to app.run to ensure clean startup across all environments
    app_args = [sys.argv[0]]
    for arg in sys.argv[1:]:
        if arg in ('--minimized', '-m', '--tray', '--start-minimized'):
            app_args.append(arg)

    return app.run(app_args)


if __name__ == '__main__':
    sys.exit(main())
