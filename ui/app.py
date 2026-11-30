"""
Vitorius Firewall - GTK4/libadwaita Application & Main Window
Modern GNOME-native corporate firewall UI with sidebar navigation.
"""

import gi
gi.require_version('Gtk', '4.0')
gi.require_version('Adw', '1')

from gi.repository import Gtk, Adw, Gio, GLib, Gdk
import sys
import os
import re
import socket
import subprocess
import threading
import logging
from backend.scanner import ServiceAppScanner
from backend.version import VERSION, CODENAME

logger = logging.getLogger('vitorius.ui')


def get_socket_path() -> str:
    runtime_dir = os.environ.get("XDG_RUNTIME_DIR")
    if runtime_dir and os.path.isdir(runtime_dir):
        return os.path.join(runtime_dir, "vitorius-firewall.sock")
    return f"/tmp/vitorius-firewall-{os.getuid()}.sock"


class SingleInstanceServer:
    """Listens on a UNIX domain socket to wake up existing window upon repeated launch."""

    def __init__(self, app):
        self.app = app
        self.sock_path = get_socket_path()
        self._server = None
        self._running = False
        self._thread = None

    def start(self):
        try:
            if os.path.exists(self.sock_path):
                try:
                    os.unlink(self.sock_path)
                except OSError:
                    pass
            self._server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self._server.bind(self.sock_path)
            self._server.listen(5)
            self._running = True
            self._thread = threading.Thread(target=self._listen_loop, daemon=True, name="ipc-server")
            self._thread.start()
            logger.info(f"SingleInstanceServer listening on {self.sock_path}")
        except Exception as e:
            logger.warning(f"Could not start single instance socket server: {e}")

    def _listen_loop(self):
        while self._running:
            try:
                conn, _ = self._server.accept()
                conn.settimeout(1.0)
                data = conn.recv(128).decode("utf-8", errors="ignore").strip()
                if "PRESENT" in data:
                    GLib.idle_add(self._present_app)
                try:
                    conn.sendall(b"OK\n")
                    conn.close()
                except Exception:
                    pass
            except Exception:
                if not self._running:
                    break

    def _present_app(self):
        try:
            if self.app:
                self.app.release_app()
                if self.app.win:
                    self.app.win.set_visible(True)
                    self.app.win.present()
                    self.app.win._update_status()
                    logger.info("Window presented via IPC wake signal")
        except Exception as e:
            logger.debug(f"Error presenting window via IPC: {e}")

    def stop(self):
        self._running = False
        try:
            if self._server:
                self._server.close()
        except Exception:
            pass
        try:
            if os.path.exists(self.sock_path):
                os.unlink(self.sock_path)
        except OSError:
            pass


class VitoriusFirewallApp(Adw.Application):
    """Main application class."""

    def __init__(self, firewall_core, monitor, profiles, fw_logger, app_dir):
        super().__init__(
            application_id="com.v.firewall",
            flags=Gio.ApplicationFlags.NON_UNIQUE,
        )
        self.core = firewall_core
        self.monitor = monitor
        self.profiles = profiles
        self.fw_logger = fw_logger
        self.app_dir = app_dir
        self.scanner = ServiceAppScanner()
        self.win = None
        self.tray = None
        self._ipc_server = None
        self._initial_start = True
        self._is_holding = False

        # Initialize Honeypot Deception Engine
        from backend.honeypot.engine import DeceptionEngine
        def _notify_honeypot(msg, is_critical):
            if not is_critical and not self.profiles.get_setting("honeypot_notify_on_probe", True):
                return
            if self.win:
                def _toast():
                    if self.win:
                        self.win._show_toast(msg)
                    return False
                GLib.idle_add(_toast)
            if self.tray and is_critical:
                try:
                    self.tray.show_notification("Honeypot Alert", msg)
                except Exception:
                    pass

        self.honeypot = DeceptionEngine(
            firewall_core=self.core,
            fw_logger=self.fw_logger,
            scanner=self.scanner,
            monitor=self.monitor,
            notify_callback=_notify_honeypot,
            profile_mgr=self.profiles,
        )
        if self.profiles.get_setting("honeypot_enabled", False):
            self.honeypot.start(apply_kernel_redirection=False)

        # Initialize LineageGuard Subsystem
        from backend.lineage import (
            LineageResolver, ProcessFreezer, LineagePolicyEngine,
            EphemeralLeaseManager, LineageEnforcer,
        )
        self.lineage_resolver = LineageResolver()
        self.process_freezer = ProcessFreezer()
        self.lineage_policy = LineagePolicyEngine()
        def _toast_cb(msg):
            if self.win:
                def _do():
                    if self.win:
                        self.win._show_toast(msg)
                    return False
                GLib.idle_add(_do)

        self.ephemeral_leases = EphemeralLeaseManager(
            firewall_core=self.core,
            fw_logger=self.fw_logger,
            notify_callback=_toast_cb
        )
        self.lineage_enforcer = LineageEnforcer(
            resolver=self.lineage_resolver,
            policy=self.lineage_policy,
            freezer=self.process_freezer,
            fw_logger=self.fw_logger,
            alert_callback=self._on_lineage_alert,
            enabled=self.profiles.get_setting("lineage_guard_enabled", True),
            freeze_enabled=self.profiles.get_setting("lineage_freeze_enabled", True),
        )
        self.ephemeral_leases.on_reap = self.lineage_enforcer.clear_seen_for_target
        self.monitor.add_callback(self._inspect_monitor_lineage)

        # Initialize Photonic MTP Engine
        from backend.photonic import PhotonicMtpEngine
        self.photonic = PhotonicMtpEngine(
            firewall_core=self.core,
            fw_logger=self.fw_logger,
            monitor=self.monitor,
            lease_manager=self.ephemeral_leases,
            quarantine_engine=self.honeypot.quarantine,
            profile_mgr=self.profiles,
            notify_callback=_notify_honeypot,
        )
        self.monitor.add_callback(self._sample_photonic_coherence)

        # Initialize IDS Kernel Log Monitor & cross-engine forensic ledger
        from backend.ids import IdsLogMonitor
        self.ids_monitor = IdsLogMonitor(
            fw_logger=self.fw_logger,
            notify_callback=_toast_cb,
        )
        self.honeypot.quarantine.ids_ledger = self.ids_monitor.ledger
        self.photonic.ids_ledger = self.ids_monitor.ledger
        self.lineage_enforcer.ids_ledger = self.ids_monitor.ledger
        active_prof_name = self.profiles.get_active_profile()
        active_prof = self.profiles.get_profile(active_prof_name) if active_prof_name else None
        self.sync_ids_for_profile(active_prof)

        # Register CLI options so GApplication accepts them without erroring
        self.add_main_option(
            "minimized",
            ord("m"),
            GLib.OptionFlags.NONE,
            GLib.OptionArg.NONE,
            "Start minimized to system tray",
            None,
        )
        self.add_main_option(
            "tray",
            0,
            GLib.OptionFlags.NONE,
            GLib.OptionArg.NONE,
            "Start minimized to system tray",
            None,
        )
        self.add_main_option(
            "start-minimized",
            0,
            GLib.OptionFlags.NONE,
            GLib.OptionArg.NONE,
            "Start minimized to system tray",
            None,
        )

        self.connect('activate', self._on_activate)
        self.connect('startup', self._on_startup)
        self.connect('shutdown', self._on_shutdown)

    def _inspect_monitor_lineage(self):
        if getattr(self, 'lineage_enforcer', None) and self.lineage_enforcer.enabled:
            conns = self.monitor.get_cached_connections()
            self.lineage_enforcer.inspect_connections(conns)

    def _sample_photonic_coherence(self):
        if getattr(self, 'photonic', None) and self.photonic.coherence_enabled:
            self.photonic.sample_coherence()

    def _on_lineage_alert(self, alert):
        if self.win:
            GLib.idle_add(lambda: self.win.show_lineage_alert(alert) or False)

    def sync_ids_for_profile(self, profile_data: dict | None):
        ids_mgr = getattr(self, 'ids_monitor', None)
        if not ids_mgr:
            return
        always_on = bool(self.profiles.get_setting('ids_always_monitor', True))
        if always_on or (profile_data and profile_data.get('ids_enabled')):
            ids_mgr.start()
        else:
            ids_mgr.stop()

    def hold_app(self):
        """Keep application running when minimized to system tray with no visible windows."""
        if not self._is_holding:
            self.hold()
            self._is_holding = True
            logger.info("Application hold acquired for system tray persistence")

    def release_app(self):
        """Release the application hold when window is visible or exiting."""
        if self._is_holding:
            self._is_holding = False
            self.release()
            logger.info("Application hold released")

    def _on_startup(self, app):
        logger.info("Application startup signal received")
        try:
            self._ipc_server = SingleInstanceServer(self)
            self._ipc_server.start()
        except Exception as e:
            logger.warning(f"Could not start IPC server: {e}")

        try:
            from ui.tray import SystemTrayIndicator
            self.tray = SystemTrayIndicator(self)
            logger.info("System Tray Indicator initialized")
        except Exception as e:
            logger.warning(f"Could not initialize System Tray: {e}")

    def _on_shutdown(self, app):
        logger.info("Application shutdown signal received")
        if getattr(self, 'win', None) and getattr(self.win, '_refresh_tag', None):
            try:
                GLib.source_remove(self.win._refresh_tag)
                self.win._refresh_tag = None
            except Exception:
                pass
        if getattr(self, 'ids_monitor', None):
            try:
                self.ids_monitor.stop()
            except Exception:
                pass
        if getattr(self, 'monitor', None):
            try:
                self.monitor.stop()
            except Exception:
                pass
        if getattr(self, 'honeypot', None):
            try:
                self.honeypot.stop()
            except Exception:
                pass
        if getattr(self, 'photonic', None):
            try:
                self.photonic.shutdown()
            except Exception:
                pass
        if getattr(self, 'tray', None) and hasattr(self.tray, 'destroy'):
            try:
                self.tray.destroy()
            except Exception:
                pass
        if self._is_holding:
            self._is_holding = False
            self.release()
        if self._ipc_server:
            self._ipc_server.stop()
        try:
            if self.win:
                self.win._save_window_state()
        except Exception as e:
            logger.debug(f"Error saving state on shutdown: {e}")

    def _on_activate(self, app):
        logger.info("Application activate signal received")
        try:
            if not self.win:
                logger.info("Initializing MainWindow...")
                self.win = MainWindow(self)
                logger.info("MainWindow initialized successfully")

            # Minimize to tray if requested by CLI flag or start_minimized setting on initial launch
            should_minimize = (
                '--minimized' in sys.argv or
                '-m' in sys.argv or
                '--tray' in sys.argv or
                '--start-minimized' in sys.argv or
                (self._initial_start and self.profiles.get_setting("start_minimized", False) and self.tray is not None)
            )

            self._initial_start = False

            if should_minimize:
                self.hold_app()
                logger.info("Started minimized to system tray (panel icon next to network)")
                if self.tray:
                    self.tray.update_status(
                        profile_name=self.profiles.get_active_profile(),
                        is_panic=self.core.get_panic_mode()
                    )
            else:
                self.release_app()
                self.win.set_visible(True)
                self.win.present()
                logger.info("MainWindow presented to display")
        except Exception:
            logger.exception("CRITICAL ERROR during window activation:")
            raise


class MainWindow(Adw.ApplicationWindow):

    """Main application window with sidebar navigation."""

    def __init__(self, app: VitoriusFirewallApp):
        super().__init__(application=app, title='V Firewall')
        self.app = app
        self.set_icon_name("v-firewall")

        # Restore saved window size & maximized state
        saved_width = app.profiles.get_setting("window_width", 1100)
        saved_height = app.profiles.get_setting("window_height", 720)
        self.set_default_size(max(600, saved_width), max(400, saved_height))
        if app.profiles.get_setting("window_maximized", False):
            self.maximize()

        self._pages = {}
        self._enforced_units = set()
        self._enforce_lock = threading.Lock()
        self.scanner = app.scanner
        self._build_ui()

        # Log startup
        app.fw_logger.log_event('app_startup', 'info', 'V Firewall started')

        # Apply saved monitor refresh interval and start network monitor
        refresh_ms = int(app.profiles.get_setting("monitor_refresh_ms", 2000) or 2000)
        app.monitor.refresh_interval = max(1.0, refresh_ms / 1000.0)
        app.monitor.start()

        # Minimize to tray on close
        self.connect('close-request', self._on_close_request)

        # Schedule periodic UI refresh
        self._refresh_tag = GLib.timeout_add(max(1000, refresh_ms), self._on_refresh_tick)

        # Automatic service & application scan on firewall startup
        if app.profiles.get_setting("auto_scan_on_startup", True):
            threading.Thread(target=self._run_startup_scan, daemon=True, name="startup-scanner").start()

    def _run_startup_scan(self):
        try:
            logger.info("Running automatic background service scan on firewall startup...")
            items = self.scanner.scan(self.app.core, self.app.profiles, self.app.monitor)
            def done():
                self._on_scan_completed(items, is_startup=True)
            GLib.idle_add(done)
        except Exception as e:
            logger.error(f"Error in startup service scan: {e}")

    def trigger_service_scan(self, on_finish=None, silent: bool = False):
        """Manually trigger background service scan with callback."""
        def worker():
            try:
                items = self.scanner.scan(self.app.core, self.app.profiles, self.app.monitor)
                def done():
                    self._on_scan_completed(items, is_startup=False, silent=silent)
                    if on_finish:
                        on_finish(items)
                    return False
                GLib.idle_add(done)
            except Exception as e:
                logger.error(f"Error in triggered service scan: {e}")
                if on_finish:
                    GLib.idle_add(lambda: on_finish([]) or False)
        threading.Thread(target=worker, daemon=True, name="manual-scanner").start()

    def _on_scan_completed(self, items, is_startup=False, silent: bool = False):
        try:
            apps_page = self._pages.get('apps')
            if apps_page and hasattr(apps_page, 'set_scanned_items'):
                apps_page.set_scanned_items(items)

            dashboard_page = self._pages.get('dashboard')
            if dashboard_page and hasattr(dashboard_page, 'update_scanner_summary'):
                dashboard_page.update_scanner_summary(items)

            active_count = sum(1 for i in items if i.is_running)
            blocked_count = sum(1 for i in items if not i.is_enabled)

            if not silent:
                if is_startup:
                    self._show_toast(f"🛡️ Auto-scan: {len(items)} services & apps ({active_count} active)")
                else:
                    self._show_toast(f"Scan complete: {len(items)} services & apps ({active_count} active, {blocked_count} blocked)")
        except Exception as e:
            logger.debug(f"Error handling scan completion: {e}")


    def _build_ui(self):
        # Apply custom CSS
        css = Gtk.CssProvider()
        css.load_from_string(self._get_css())
        display = Gdk.Display.get_default()
        if display:
            Gtk.StyleContext.add_provider_for_display(
                display, css,
                Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION,
            )


        # Root layout: Navigation split view
        self._split = Adw.NavigationSplitView()
        self._split.set_min_sidebar_width(220)
        self._split.set_max_sidebar_width(280)

        # ── Sidebar ─────────────────────────────────────────────────
        sidebar_page = Adw.NavigationPage(title='V Firewall')
        sidebar_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)

        # Header with Logo & Title
        sidebar_header = Adw.HeaderBar()
        sidebar_header.set_show_title(False)
        header_title_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        header_title_box.set_halign(Gtk.Align.CENTER)
        logo_img = Gtk.Image.new_from_icon_name("v-firewall")
        logo_img.set_pixel_size(24)
        header_title_box.append(logo_img)
        title_lbl = Gtk.Label(label="V Firewall")
        title_lbl.set_css_classes(["heading"])
        header_title_box.append(title_lbl)
        sidebar_header.set_title_widget(header_title_box)
        sidebar_box.append(sidebar_header)

        # Navigation list
        scroll = Gtk.ScrolledWindow(vexpand=True)
        self._nav_list = Gtk.ListBox()
        self._nav_list.set_css_classes(['navigation-sidebar'])
        self._nav_list.set_selection_mode(Gtk.SelectionMode.SINGLE)
        self._nav_list.connect('row-selected', self._on_nav_selected)
        scroll.set_child(self._nav_list)
        sidebar_box.append(scroll)

        # Navigation items
        nav_items = [
            ('dashboard', 'view-grid-symbolic', 'Dashboard', 'Overview & status'),
            ('rules', 'view-list-symbolic', 'Firewall Rules', 'Manage rules & zones'),
            ('monitor', 'utilities-system-monitor-symbolic', 'Network Monitor', 'Live connections'),
            ('apps', 'application-x-executable-symbolic', 'Services & Apps', 'Scan & manage permissions'),
            ('lineage', 'system-run-symbolic', 'LineageGuard', 'Process Ancestry & Leases'),
            ('honeypot', 'security-low-symbolic', 'Honeypot & Decoys', 'Traps & Canary Files'),
            ('photonic', 'network-wired-symbolic', 'Photonic MTP', 'Optical Coupons & Phase-Lock'),
            ('ids_city', 'security-high-symbolic', 'IDS 3D City', '3D Matrix & Full Probe Log'),
            ('profiles', 'emblem-system-symbolic', 'Security Profiles', 'Home, Corporate, etc.'),
            ('logs', 'document-open-recent-symbolic', 'Event Log', 'Firewall events'),
            ('settings', 'preferences-system-symbolic', 'Settings', 'Configuration'),
        ]

        for item_id, icon_name, label, subtitle in nav_items:
            row = Gtk.ListBoxRow()
            row.item_id = item_id
            box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
            box.set_margin_top(8)
            box.set_margin_bottom(8)
            box.set_margin_start(12)
            box.set_margin_end(12)

            icon = Gtk.Image.new_from_icon_name(icon_name)
            icon.set_pixel_size(20)
            box.append(icon)

            text_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            lbl = Gtk.Label(label=label, xalign=0)
            lbl.set_css_classes(['nav-label'])
            text_box.append(lbl)
            sub = Gtk.Label(label=subtitle, xalign=0)
            sub.set_css_classes(['dim-label', 'caption'])
            text_box.append(sub)
            box.append(text_box)

            row.set_child(box)
            self._nav_list.append(row)

        # Status indicator at bottom of sidebar
        status_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        status_box.set_margin_start(16)
        status_box.set_margin_end(16)
        status_box.set_margin_top(8)
        status_box.set_margin_bottom(12)

        self._status_icon = Gtk.Image.new_from_icon_name('security-high-symbolic')
        self._status_icon.set_pixel_size(16)
        status_box.append(self._status_icon)

        self._status_label = Gtk.Label(label='Firewall Active')
        self._status_label.set_css_classes(['caption'])
        self._status_label.set_hexpand(True)
        self._status_label.set_xalign(0)
        status_box.append(self._status_label)

        sidebar_box.append(Gtk.Separator())
        sidebar_box.append(status_box)

        sidebar_page.set_child(sidebar_box)
        self._split.set_sidebar(sidebar_page)

        # ── Content Area ────────────────────────────────────────────
        content_page = Adw.NavigationPage(title='Dashboard')
        content_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)

        content_header = Adw.HeaderBar()
        self._content_title = Adw.WindowTitle(title='Dashboard', subtitle='Overview & status')
        content_header.set_title_widget(self._content_title)

        # Panic mode button in header
        self._panic_btn = Gtk.Button(label='⛔ Panic')
        self._panic_btn.set_css_classes(['destructive-action'])
        self._panic_btn.set_tooltip_text('Block ALL network traffic immediately')
        self._panic_btn.connect('clicked', self._on_panic_clicked)
        content_header.pack_end(self._panic_btn)

        # Reload button
        reload_btn = Gtk.Button(icon_name='view-refresh-symbolic')
        reload_btn.set_tooltip_text('Reload firewall rules')
        reload_btn.connect('clicked', self._on_reload_clicked)
        content_header.pack_end(reload_btn)

        # Settings button
        settings_btn = Gtk.Button(icon_name='preferences-system-symbolic')
        settings_btn.set_tooltip_text('Settings & Configuration')
        settings_btn.connect('clicked', lambda b: self.navigate_to('settings'))
        content_header.pack_end(settings_btn)

        # About button
        about_btn = Gtk.Button(icon_name='help-about-symbolic')
        about_btn.set_tooltip_text(f'About V Firewall v{VERSION} ({CODENAME})')
        about_btn.connect('clicked', lambda b: self._show_about_dialog())
        content_header.pack_end(about_btn)

        # Header Logo
        header_logo = Gtk.Image.new_from_icon_name("v-firewall")
        header_logo.set_pixel_size(22)
        content_header.pack_start(header_logo)

        content_box.append(content_header)

        # Content stack
        self._stack = Gtk.Stack()
        self._stack.set_transition_type(Gtk.StackTransitionType.CROSSFADE)
        self._stack.set_transition_duration(200)
        content_box.append(self._stack)

        self._toast_overlay = Adw.ToastOverlay()
        self._toast_overlay.set_child(content_box)
        content_page.set_child(self._toast_overlay)
        self._split.set_content(content_page)


        # Build all pages (lazy import to avoid circular)
        from ui.pages import (
            DashboardPage, RulesPage, MonitorPage, AppsPage,
            LineagePage, HoneypotPage, PhotonicPage, IdsCyberCityPage,
            ProfilesPage, LogsPage, SettingsPage,
        )

        page_classes = {
            'dashboard': (DashboardPage, 'Dashboard', 'Overview & status'),
            'rules': (RulesPage, 'Firewall Rules', 'Manage rules & zones'),
            'monitor': (MonitorPage, 'Network Monitor', 'Live connections'),
            'apps': (AppsPage, 'Services & Applications', 'Scan & manage permissions'),
            'lineage': (LineagePage, 'LineageGuard', 'Process Ancestry & Leases'),
            'honeypot': (HoneypotPage, 'Honeypot & Deception', 'Active Traps & Staged Canary Vault'),
            'photonic': (PhotonicPage, 'Photonic MTP Engine', 'Micro-Transfer Coupons, Coherence & Phase-Lock'),
            'ids_city': (IdsCyberCityPage, 'IDS 3D Cyber-City', 'Multidimensional Matrix & Full Forensic Probe Log'),
            'profiles': (ProfilesPage, 'Security Profiles', 'Home, Corporate, etc.'),
            'logs': (LogsPage, 'Event Log', 'Firewall events'),
            'settings': (SettingsPage, 'Settings', 'Configuration'),
        }

        for page_id, (cls, title, subtitle) in page_classes.items():
            try:
                page = cls(self)
                self._pages[page_id] = page
                self._stack.add_named(page, page_id)
            except Exception:
                logger.exception(f"Error loading page '{page_id}':")


        self.set_content(self._split)

        # Select last active page (or dashboard by default)
        last_page = self.app.profiles.get_setting("last_page", "dashboard")
        selected = False
        for i in range(len(nav_items)):
            row = self._nav_list.get_row_at_index(i)
            if row and getattr(row, 'item_id', '') == last_page:
                self._nav_list.select_row(row)
                selected = True
                break
        if not selected:
            first_row = self._nav_list.get_row_at_index(0)
            if first_row:
                self._nav_list.select_row(first_row)

        self._update_status()

    def _on_nav_selected(self, listbox, row):
        if not row:
            return
        page_id = getattr(row, 'item_id', None)
        if not page_id:
            return
        self._stack.set_visible_child_name(page_id)
        if hasattr(self, '_split') and self._split:
            self._split.set_show_content(True)
        self.app.profiles.update_settings({"last_page": page_id})

        titles = {
            'dashboard': ('Dashboard', 'Overview & status'),
            'rules': ('Firewall Rules', 'Manage rules & zones'),
            'monitor': ('Network Monitor', 'Live connections'),
            'apps': ('Services & Applications', 'Scan & manage permissions'),
            'lineage': ('LineageGuard', 'Process Ancestry & Leases'),
            'honeypot': ('Honeypot & Deception', 'Active Traps & Staged Canary Vault'),
            'photonic': ('Photonic MTP Engine', 'Micro-Transfer Coupons, Coherence & Phase-Lock'),
            'ids_city': ('IDS 3D Cyber-City', 'Multidimensional Matrix & Full Forensic Probe Log'),
            'profiles': ('Security Profiles', 'Home, Corporate, etc.'),
            'logs': ('Event Log', 'Firewall events'),
            'settings': ('Settings', 'Configuration & Diagnostics'),
        }
        title, subtitle = titles.get(page_id, ('', ''))
        self._content_title.set_title(title)
        self._content_title.set_subtitle(subtitle)

        # Refresh the page
        page = self._pages.get(page_id)
        if page and hasattr(page, 'refresh'):
            page.refresh()

    def _on_panic_clicked(self, btn):
        is_panic = self.app.core.get_panic_mode()
        if is_panic:
            self._prompt_unpanic()
        else:
            self._prompt_panic()

    def _prompt_panic(self):
        confirm = self.app.profiles.get_setting("panic_mode_confirm", True)
        if confirm:
            dialog = Adw.AlertDialog(
                heading='Enable Panic Mode?',
                body='This will immediately block ALL network traffic.\n'
                     'No connections in or out will be allowed.\n\n'
                     'Are you sure you want to engage Panic Lockdown?',
            )
            dialog.add_response('cancel', 'Cancel')
            dialog.add_response('panic', 'Enable Panic Mode')
            dialog.set_response_appearance('panic', Adw.ResponseAppearance.DESTRUCTIVE)
            dialog.set_default_response('cancel')
            dialog.connect('response', lambda d, resp: self._execute_panic(True) if resp == 'panic' else None)
            dialog.present(self)
        else:
            self._execute_panic(True)

    def _prompt_unpanic(self):
        dialog = Adw.AlertDialog(
            heading='Disable Panic Mode?',
            body='This will lift the panic lockdown and restore network connectivity '
                 'according to your active security profile.\n\n'
                 'Restore network traffic now?',
        )
        dialog.add_response('cancel', 'Cancel')
        dialog.add_response('unpanic', 'Restore Network Traffic')
        dialog.set_response_appearance('unpanic', Adw.ResponseAppearance.SUGGESTED)
        dialog.set_default_response('unpanic')
        dialog.connect('response', lambda d, resp: self._execute_panic(False) if resp == 'unpanic' else None)
        dialog.present(self)

    def _execute_panic(self, enable: bool):
        def worker():
            ok = self.app.core.set_panic_mode(enable)
            def done():
                if ok:
                    if enable:
                        self.app.fw_logger.log_event('panic_on', 'critical', 'Panic mode ENABLED - all traffic blocked')
                        self._show_toast('⛔ PANIC MODE ENABLED - All network traffic blocked')
                    else:
                        self.app.fw_logger.log_event('panic_off', 'info', 'Panic mode DISABLED - normal traffic restored')
                        self._show_toast('🟢 Network traffic restored - Panic mode disabled')
                    self._update_status()
                    page = self._pages.get(self._stack.get_visible_child_name())
                    if page and hasattr(page, 'refresh'):
                        page.refresh()
                    if getattr(self.app, 'tray', None):
                        self.app.tray.update_status(
                            profile_name=self.app.profiles.get_active_profile(),
                            is_panic=enable
                        )
                else:
                    action_name = "Panic mode" if enable else "Restore traffic"
                    self._show_toast(f'{action_name}: Authorization cancelled or failed')
            GLib.idle_add(done)
        threading.Thread(target=worker, daemon=True).start()

    def _on_reload_clicked(self, btn):
        def worker():
            ok = self.app.core.reload()
            def done():
                if ok:
                    self.app.fw_logger.log_event('firewall_reloaded', 'info', 'Firewall rules reloaded')
                    self._show_toast('Firewall rules reloaded')
                    self._update_status()
                    page = self._pages.get(self._stack.get_visible_child_name())
                    if page and hasattr(page, 'refresh'):
                        page.refresh()
                else:
                    self._show_toast('Reload: Authorization cancelled or failed')
                return False
            GLib.idle_add(done)
        threading.Thread(target=worker, daemon=True).start()

    def _update_status(self):
        running = self.app.core.is_running()
        panic = self.app.core.get_panic_mode()
        active_profile = self.app.profiles.get_active_profile()

        if panic:
            self._status_label.set_label('⛔ PANIC MODE')
            self._status_icon.set_from_icon_name('dialog-error-symbolic')
            if hasattr(self, '_panic_btn'):
                self._panic_btn.set_label('🟢 Restore Traffic')
                self._panic_btn.set_css_classes(['suggested-action'])
                self._panic_btn.set_tooltip_text('Disable panic mode and restore normal network traffic')
        elif running:
            if active_profile:
                self._status_label.set_label(f'🛡️ {active_profile}')
            else:
                self._status_label.set_label('🛡️ Firewall Active — No Profile')
            self._status_icon.set_from_icon_name('security-high-symbolic')
            if hasattr(self, '_panic_btn'):
                self._panic_btn.set_label('⛔ Panic')
                self._panic_btn.set_css_classes(['destructive-action'])
                self._panic_btn.set_tooltip_text('Block ALL network traffic immediately (Panic Lockdown)')
        else:
            self._status_label.set_label('⚠️ Firewall Inactive')
            self._status_icon.set_from_icon_name('dialog-warning-symbolic')
            if hasattr(self, '_panic_btn'):
                self._panic_btn.set_label('⛔ Panic')
                self._panic_btn.set_css_classes(['destructive-action'])
                self._panic_btn.set_tooltip_text('Block ALL network traffic immediately (Panic Lockdown)')

    def _save_window_state(self):
        try:
            is_max = self.is_maximized()
            width, height = self.get_width(), self.get_height()
            active_page = self._stack.get_visible_child_name() or "dashboard"
            state = {
                "window_maximized": is_max,
                "last_page": active_page
            }
            if not is_max and width > 200 and height > 200:
                state["window_width"] = width
                state["window_height"] = height
            self.app.profiles.update_settings(state)
            logger.debug(f"Saved window state: {state}")
        except Exception as e:
            logger.debug(f"Error saving window state: {e}")

    def _on_close_request(self, window):
        self._save_window_state()
        close_to_tray = self.app.profiles.get_setting("close_to_tray", True)
        if close_to_tray and getattr(self.app, 'tray', None):
            logger.info("Window close requested - hiding to system tray (panel icon)")
            self.app.hold_app()
            self.set_visible(False)
            return True  # Stop the window from being destroyed
        logger.info("Window close requested - exiting application")
        self.app.release_app()
        return False

    def _on_refresh_tick(self):
        """Periodic UI refresh and active network policy enforcement."""
        # Active watchdog: enforce policy on blocked applications in background only when blocks exist
        if getattr(self.app, 'profiles', None) and self.app.profiles.get_blocked_apps():
            threading.Thread(target=self._enforce_blocked_apps, daemon=True, name="block-enforce").start()
        elif self._enforced_units:
            self._enforced_units.clear()

        # Reap expired ephemeral network leases off the main thread (LineageGuard)
        lease_mgr = getattr(self.app, 'ephemeral_leases', None)
        if lease_mgr and getattr(lease_mgr, 'active_leases', None):
            def _reap_leases():
                try:
                    lease_mgr.check_and_reap_expired()
                except Exception as e:
                    logger.error(f"Error checking expired leases: {e}")
            threading.Thread(target=_reap_leases, daemon=True, name="lease-reaper").start()

        # Reap expired honeypot bans off the main thread
        hp = getattr(self.app, 'honeypot', None)
        if hp and getattr(hp.quarantine, 'ban_timestamps', None):
            threading.Thread(target=hp.quarantine.reap_expired_bans, daemon=True, name="quarantine-reaper").start()

        # When window is hidden (minimized to tray), pause UI widget updates to save CPU and I/O
        if not self.is_visible():
            return True

        self._update_status()

        # Update system tray indicator
        if getattr(self.app, 'tray', None):
            self.app.tray.update_status(
                profile_name=self.app.profiles.get_active_profile(),
                is_panic=self.app.core.get_panic_mode()
            )

        page_name = self._stack.get_visible_child_name()
        page = self._pages.get(page_name)
        if page and hasattr(page, 'refresh') and page_name in ('dashboard', 'monitor', 'honeypot', 'lineage', 'photonic', 'ids_city'):
            page.refresh()
        return True  # Keep timer running

    def _enforce_blocked_apps(self):
        """Active watchdog to continuously enforce network blocks on running blocked apps."""
        if not self._enforce_lock.acquire(blocking=False):
            return
        try:
            blocked = self.app.profiles.get_blocked_apps()
            if not blocked:
                if hasattr(self, '_enforced_units'):
                    self._enforced_units.clear()
                return

            import psutil
            from backend.core import FirewallCore, _match_app_definition
            blocked_lower = {b.lower().strip() for b in blocked if b.strip()}
            target_procs = set(blocked_lower)
            for b in blocked_lower:
                defn = _match_app_definition(b)
                if defn:
                    for pn in defn.get('process_names', []):
                        target_procs.add(pn.lower())

            own_pid = os.getpid()
            for p in psutil.process_iter(['pid', 'name', 'cmdline', 'exe']):
                try:
                    pid = p.info.get('pid')
                    if not pid or pid == own_pid:
                        continue
                    pname = (p.info.get('name') or '').lower()
                    pexe = (p.info.get('exe') or '').lower()
                    pcmd = ' '.join(p.info.get('cmdline') or []).lower()

                    if not FirewallCore._proc_matches_targets(pname, pexe, pcmd, target_procs):
                        continue

                    # Sever any open sockets
                    for conn in p.net_connections(kind='inet'):
                        if conn.raddr:
                            subprocess.run(['ss', '-K', 'dst', conn.raddr.ip, f'dport = :{conn.raddr.port}'],
                                           capture_output=True, timeout=0.5)
                        if conn.laddr:
                            subprocess.run(['ss', '-K', f'sport = :{conn.laddr.port}'],
                                           capture_output=True, timeout=0.5)

                    # Tag cgroup with IPAddressDeny=any once per unit (skip critical system units/slices)
                    cg_file = f'/proc/{pid}/cgroup'
                    if os.path.exists(cg_file):
                        with open(cg_file, 'r') as f:
                            for line in f:
                                parts = line.strip().split(':')
                                if len(parts) >= 3:
                                    unit = os.path.basename(parts[2].strip('/'))
                                    if (
                                        unit
                                        and (unit.endswith('.scope') or unit.endswith('.service'))
                                        and not FirewallCore._is_protected_unit_or_slice(unit)
                                        and unit not in self._enforced_units
                                    ):
                                        self._enforced_units.add(unit)
                                        subprocess.run(['systemctl', '--user', 'set-property', '--runtime', unit, 'IPAddressDeny=any'],
                                                       capture_output=True, timeout=0.5)
                except Exception:
                    pass
        except Exception as e:
            logger.debug(f"Error in watchdog: {e}")
        finally:
            self._enforce_lock.release()

    def _show_about_dialog(self):
        about = Adw.AboutWindow(
            transient_for=self,
            modal=True,
            application_name="V Firewall",
            application_icon="v-firewall",
            developer_name="Created by Vitorius",
            developers=["Vitorius"],
            version=f"{VERSION} ({CODENAME})",
            comments=(
                f"V Firewall {VERSION} '{CODENAME}' — Next-Generation Linux Firewall with IDS 3D Cyber-City, "
                "Photonic MTP Security, Process Lineage Provenance, Geo-Blocking, Micro-Freezing & Deception Honeypot\n\nCreated by Vitorius"
            ),
            copyright="© 2026 Vitorius",
            license_type=Gtk.License.MIT_X11,
        )
        about.present()

    def _show_license_dialog(self):
        """Display dedicated MIT License dialog."""
        win = Adw.Window(
            title="License - V Firewall",
            transient_for=self,
            modal=True,
            default_width=540,
            default_height=460,
        )
        toolbar_view = Adw.ToolbarView()
        header = Adw.HeaderBar()
        toolbar_view.add_top_bar(header)

        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        box.set_margin_top(20)
        box.set_margin_bottom(20)
        box.set_margin_start(24)
        box.set_margin_end(24)

        lbl_title = Gtk.Label(label="MIT License", halign=Gtk.Align.START)
        lbl_title.set_css_classes(["title-2"])
        box.append(lbl_title)

        lbl_sub = Gtk.Label(
            label="Created by Vitorius • Copyright © 2026 Vitorius",
            halign=Gtk.Align.START
        )
        lbl_sub.set_css_classes(["dim-label"])
        box.append(lbl_sub)

        scrolled = Gtk.ScrolledWindow()
        scrolled.set_vexpand(True)
        scrolled.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)

        txt_license = (
            "Permission is hereby granted, free of charge, to any person obtaining a copy\n"
            "of this software and associated documentation files (the \"Software\"), to deal\n"
            "in the Software without restriction, including without limitation the rights\n"
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell\n"
            "copies of the Software, and to permit persons to whom the Software is\n"
            "furnished to do so, subject to the following conditions:\n\n"
            "The above copyright notice and this permission notice shall be included in all\n"
            "copies or substantial portions of the Software.\n\n"
            "THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\n"
            "IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,\n"
            "FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE\n"
            "AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER\n"
            "LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,\n"
            "OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE\n"
            "SOFTWARE."
        )

        lbl_body = Gtk.Label(
            label=txt_license,
            wrap=True,
            selectable=True,
            halign=Gtk.Align.START,
            xalign=0
        )
        lbl_body.set_css_classes(["dim-label"])
        scrolled.set_child(lbl_body)
        box.append(scrolled)

        btn_close = Gtk.Button(label="Close")
        btn_close.set_halign(Gtk.Align.END)
        btn_close.connect("clicked", lambda b: win.close())
        box.append(btn_close)

        toolbar_view.set_content(box)
        win.set_content(toolbar_view)
        win.present()

    def _show_toast(self, text: str):
        safe_text = GLib.markup_escape_text(str(text))
        toast = Adw.Toast(title=safe_text, timeout=3)
        if hasattr(self, '_toast_overlay') and self._toast_overlay:
            self._toast_overlay.add_toast(toast)

    def show_lineage_alert(self, alert):
        """Display an operator triage dialog for a LineageGuard anomaly alert."""
        preset_idx = self.app.profiles.get_setting("lineage_lease_preset", 1)
        preset_minutes = [5, 15, 60, 0][preset_idx] if 0 <= preset_idx <= 3 else 15
        lease_label = "Grant Process Lease" if preset_minutes == 0 else f"Grant {preset_minutes}m Lease"
        frozen_note = "Process group has been micro-frozen (SIGSTOP)." if alert.frozen else "Process is active."

        dialog = Adw.AlertDialog(
            heading=f"LineageGuard Alert: {alert.anomaly_type}",
            body=(
                f"{alert.description}\n\n"
                f"Process: {alert.process_name} (PID {alert.pid}, PGID {alert.pgid})\n"
                f"Destination: {alert.remote_ip}:{alert.remote_port}\n"
                f"Ancestry: {alert.tree.summary}\n\n"
                f"{frozen_note}"
            ),
        )
        dialog.add_response("lease", lease_label)
        dialog.add_response("trust", "Trust Lineage")
        dialog.add_response("kill", "Terminate & Block")
        dialog.set_response_appearance("lease", Adw.ResponseAppearance.SUGGESTED)
        dialog.set_response_appearance("kill", Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.set_default_response("lease")

        def on_resp(d, resp):
            if resp not in ("lease", "trust", "kill"):
                if alert.frozen:
                    self._show_toast(f"Process {alert.process_name} remains frozen in LineageGuard")
                return
            def worker():
                if resp == "lease":
                    self.app.ephemeral_leases.grant_lease(
                        target_ip=alert.remote_ip,
                        target_port=alert.remote_port,
                        pid=alert.pid,
                        pgid=alert.pgid,
                        duration_minutes=preset_minutes,
                        summary=f"{alert.process_name} ({alert.anomaly_type})",
                    )
                    if alert.frozen:
                        self.app.process_freezer.resume_process_group(alert.pgid)
                elif resp == "trust":
                    self.app.lineage_policy.trust_lineage(
                        alert.tree.signature_hash, alert.tree.summary, alert.description
                    )
                    if alert.frozen:
                        self.app.process_freezer.resume_process_group(alert.pgid)
                elif resp == "kill":
                    self.app.process_freezer.terminate_process_group(alert.pgid)
                    self.app.core.block_ip(alert.remote_ip)

                def done():
                    page = self._pages.get('lineage')
                    if page and hasattr(page, 'refresh'):
                        page.refresh()
                    return False
                GLib.idle_add(done)
            threading.Thread(target=worker, daemon=True, name="lineage-triage").start()

        dialog.connect("response", on_resp)
        dialog.present(self)


    def navigate_to(self, page_id: str):
        """Navigate to a specific page programmatically."""
        i = 0
        while True:
            row = self._nav_list.get_row_at_index(i)
            if not row:
                break
            if getattr(row, 'item_id', '') == page_id:
                if self._nav_list.get_selected_row() is row:
                    self._on_nav_selected(self._nav_list, row)
                else:
                    self._nav_list.select_row(row)
                break
            i += 1

    def _get_css(self):
        return '''
            .nav-label {
                font-weight: 600;
                font-size: 14px;
            }
            .stat-card {
                background: alpha(@accent_bg_color, 0.08);
                border-radius: 12px;
                padding: 16px;
                min-width: 140px;
            }
            .stat-value {
                font-size: 28px;
                font-weight: 800;
            }
            .stat-label {
                font-size: 12px;
                opacity: 0.7;
            }
            .status-good {
                color: #2ec27e;
            }
            .status-info {
                color: #62a0ea;
            }
            .status-warn {
                color: #e5a50a;
            }
            .status-bad {
                color: #e01b24;
            }
            .premium-badge {
                background: linear-gradient(135deg, #8b5cf6, #6366f1);
                color: white;
                border-radius: 6px;
                padding: 2px 8px;
                font-size: 10px;
                font-weight: 700;
            }
            .section-title {
                font-size: 16px;
                font-weight: 700;
                margin-top: 8px;
            }
            .rule-row {
                padding: 8px 12px;
                border-radius: 8px;
            }
            .rule-row:hover {
                background: alpha(@accent_bg_color, 0.05);
            }
            .conn-established {
                color: #2ec27e;
            }
            .conn-listen {
                color: #62a0ea;
            }
            .conn-close {
                color: #e5a50a;
            }
            .monitor-card {
                background: alpha(@card_bg_color, 0.6);
                border-radius: 12px;
                padding: 12px 16px;
            }
            .profile-card {
                border-radius: 12px;
                padding: 16px;
            }
            .profile-card:checked {
                outline: 2px solid @accent_bg_color;
                outline-offset: -2px;
            }
            .severity-info { color: #62a0ea; }
            .severity-warning { color: #e5a50a; }
            .severity-critical { color: #e01b24; }
            .severity-alert { color: #ff7800; }
        '''
