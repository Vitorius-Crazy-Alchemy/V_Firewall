"""
Vitorius Firewall - Application Pages
Implements DashboardPage, RulesPage, MonitorPage, AppsPage,
ProfilesPage, LogsPage, SettingsPage for GTK4/libadwaita.
"""

import gi
gi.require_version('Gtk', '4.0')
gi.require_version('Adw', '1')

from gi.repository import Gtk, Adw, Gio, GLib, Gdk, Pango
import os
import ipaddress
import json
import logging
import threading
import shutil
import time
from pathlib import Path
from datetime import datetime

from backend.version import VERSION, CODENAME

logger = logging.getLogger('vitorius.pages')


def _clear_listbox(listbox: Gtk.ListBox):
    """Remove all rows from a Gtk.ListBox."""
    while (row := listbox.get_first_child()) is not None:
        listbox.remove(row)


def _build_stat_card(title: str, initial_val: str, icon_name: str, value_key: str = 'val') -> dict:
    """Create a uniform dashboard/metric card widget."""
    card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
    card.set_css_classes(["stat-card"])

    top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
    icon = Gtk.Image.new_from_icon_name(icon_name)
    icon.set_pixel_size(16)
    lbl_title = Gtk.Label(label=title, xalign=0)
    lbl_title.set_css_classes(["stat-label"])
    top.append(icon)
    top.append(lbl_title)
    card.append(top)

    lbl_val = Gtk.Label(label=initial_val, xalign=0)
    lbl_val.set_css_classes(["stat-value"])
    card.append(lbl_val)
    return {'box': card, value_key: lbl_val}



# =====================================================================
#  1. DASHBOARD PAGE
# =====================================================================

class DashboardPage(Gtk.ScrolledWindow):
    def __init__(self, main_win):
        super().__init__(vexpand=True, hexpand=True)
        self.win = main_win
        self.app = main_win.app

        clamp = Adw.Clamp(maximum_size=950, tightening_threshold=650)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=20)
        box.set_margin_top(20)
        box.set_margin_bottom(30)
        box.set_margin_start(20)
        box.set_margin_end(20)
        clamp.set_child(box)
        self.set_child(clamp)

        # ── Banner Card ─────────────────────────────────────────────
        self.banner_group = Adw.PreferencesGroup()
        self.banner_card = Adw.ActionRow()
        self.banner_card.set_title("V Firewall Protection Engine")
        self.banner_card.set_subtitle("Evaluating firewall and active network rules")
        self.status_icon = Gtk.Image.new_from_icon_name("v-firewall")
        self.status_icon.set_pixel_size(36)
        self.banner_card.add_prefix(self.status_icon)

        self.btn_toggle_fw = Gtk.Button(label="Reload")
        self.btn_toggle_fw.set_valign(Gtk.Align.CENTER)
        self.btn_toggle_fw.connect("clicked", lambda b: self._reload_fw())
        self.banner_card.add_suffix(self.btn_toggle_fw)
        self.banner_group.add(self.banner_card)
        box.append(self.banner_group)

        # ── Statistics Grid ─────────────────────────────────────────
        stats_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        stats_box.set_homogeneous(True)

        self.card_active_zone = self._create_stat_card("Active Zone", "--", "network-workgroup-symbolic")
        self.card_profile = self._create_stat_card("Security Profile", "Standard", "emblem-system-symbolic")
        self.card_connections = self._create_stat_card("Live Conns", "0", "network-transmit-receive-symbolic")
        self.card_blocked = self._create_stat_card("Blocked IPs", "0", "action-unavailable-symbolic")

        stats_box.append(self.card_active_zone['box'])
        stats_box.append(self.card_profile['box'])
        stats_box.append(self.card_connections['box'])
        stats_box.append(self.card_blocked['box'])
        box.append(stats_box)

        # ── Quick Actions ───────────────────────────────────────────
        actions_group = Adw.PreferencesGroup(title="Quick Security Actions")
        actions_row = Adw.ActionRow(title="Firewall Controls", subtitle="Switch security posture or block an address")

        btn_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        btn_box.set_valign(Gtk.Align.CENTER)

        btn_block_ip = Gtk.Button(label="Quick Block IP")
        btn_block_ip.set_css_classes(["destructive-action"])
        btn_block_ip.connect("clicked", lambda b: self._dialog_block_ip())

        btn_rules = Gtk.Button(label="View Rules")
        btn_rules.connect("clicked", lambda b: self.win.navigate_to("rules"))

        btn_profile = Gtk.Button(label="Change Profile")
        btn_profile.set_css_classes(["suggested-action"])
        btn_profile.connect("clicked", lambda b: self.win.navigate_to("profiles"))

        btn_settings = Gtk.Button(label="Settings")
        btn_settings.connect("clicked", lambda b: self.win.navigate_to("settings"))

        btn_box.append(btn_block_ip)
        btn_box.append(btn_rules)
        btn_box.append(btn_profile)
        btn_box.append(btn_settings)
        actions_row.add_suffix(btn_box)
        actions_group.add(actions_row)

        # ── Scanned Services & Applications Row ─────────────────────
        self.services_row = Adw.ActionRow(
            title="Auto-Scanned Services &amp; Applications",
            subtitle="Evaluating background network daemons, system services, and desktop apps..."
        )
        self.services_icon = Gtk.Image.new_from_icon_name("application-x-executable-symbolic")
        self.services_icon.set_pixel_size(24)
        self.services_row.add_prefix(self.services_icon)

        btn_manage_apps = Gtk.Button(label="Manage Permissions")
        btn_manage_apps.set_valign(Gtk.Align.CENTER)
        btn_manage_apps.set_css_classes(["suggested-action"])
        btn_manage_apps.connect("clicked", lambda b: self.win.navigate_to("apps"))
        self.services_row.add_suffix(btn_manage_apps)
        actions_group.add(self.services_row)

        # ── Active Deception & Honeypot Row ─────────────────────────
        self.honeypot_row = Adw.ActionRow(
            title="Active Honeypot &amp; Deception Traps",
            subtitle="Emulates decoys &amp; staged encrypted files to trap network reconnaissance"
        )
        self.honeypot_icon = Gtk.Image.new_from_icon_name("security-low-symbolic")
        self.honeypot_icon.set_pixel_size(24)
        self.honeypot_row.add_prefix(self.honeypot_icon)

        btn_honeypot = Gtk.Button(label="Deception Center")
        btn_honeypot.set_valign(Gtk.Align.CENTER)
        btn_honeypot.set_css_classes(["suggested-action"])
        btn_honeypot.connect("clicked", lambda b: self.win.navigate_to("honeypot"))
        self.honeypot_row.add_suffix(btn_honeypot)
        actions_group.add(self.honeypot_row)

        # ── Photonic MTP Engine Row ─────────────────────────────────
        self.photonic_row = Adw.ActionRow(
            title="Photonic MTP &amp; Optical Coherence",
            subtitle="Evaluating interface coherence, MTP security coupons &amp; Phase-Lock"
        )
        self.photonic_icon = Gtk.Image.new_from_icon_name("network-wired-symbolic")
        self.photonic_icon.set_pixel_size(24)
        self.photonic_row.add_prefix(self.photonic_icon)

        btn_photonic = Gtk.Button(label="Photonic MTP")
        btn_photonic.set_valign(Gtk.Align.CENTER)
        btn_photonic.set_css_classes(["suggested-action"])
        btn_photonic.connect("clicked", lambda b: self.win.navigate_to("photonic"))
        self.photonic_row.add_suffix(btn_photonic)
        actions_group.add(self.photonic_row)

        # ── IDS 3D Cyber-City Row ──────────────────────────────────
        self.ids_city_row = Adw.ActionRow(
            title="IDS 3D Cyber-City &amp; Forensic Log",
            subtitle="Interactive 3D probe topology &amp; full kernel intrusion telemetry"
        )
        self.ids_city_icon = Gtk.Image.new_from_icon_name("security-high-symbolic")
        self.ids_city_icon.set_pixel_size(24)
        self.ids_city_row.add_prefix(self.ids_city_icon)

        btn_ids_city = Gtk.Button(label="Enter 3D Matrix")
        btn_ids_city.set_valign(Gtk.Align.CENTER)
        btn_ids_city.set_css_classes(["suggested-action"])
        btn_ids_city.connect("clicked", lambda b: self.win.navigate_to("ids_city"))
        self.ids_city_row.add_suffix(btn_ids_city)
        actions_group.add(self.ids_city_row)

        box.append(actions_group)

        # ── Bandwidth & Interfaces ──────────────────────────────────
        bw_group = Adw.PreferencesGroup(title="Network Interfaces & Throughput")

        self.iface_listbox = Gtk.ListBox()
        self.iface_listbox.set_css_classes(["boxed-list"])
        bw_group.add(self.iface_listbox)
        box.append(bw_group)

        # ── Recent Security Events ──────────────────────────────────
        events_group = Adw.PreferencesGroup(title="Recent Audit Events")
        self.events_listbox = Gtk.ListBox()
        self.events_listbox.set_css_classes(["boxed-list"])
        events_group.add(self.events_listbox)
        box.append(events_group)

        self._iface_row_map = {}
        self._last_event_count = -1

        self.refresh()

    def _create_stat_card(self, title, initial_val, icon_name):
        return _build_stat_card(title, initial_val, icon_name, value_key='val')

    def _reload_fw(self):
        if self.app.core.get_panic_mode():
            self.win._prompt_unpanic()
        else:
            self.win._on_reload_clicked(None)

    def _dialog_block_ip(self):
        entry = Gtk.Entry(placeholder_text="e.g. 192.168.1.100 or 10.0.0.0/24")
        dialog = Adw.AlertDialog(
            heading="Quick Block IP Address",
            body="Enter an IP address or CIDR range to drop immediately:"
        )
        dialog.set_extra_child(entry)
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("block", "Block IP")
        dialog.set_response_appearance("block", Adw.ResponseAppearance.DESTRUCTIVE)

        def on_resp(d, resp):
            if resp == "block":
                target = entry.get_text().strip()
                if target:
                    from backend.core import FirewallCore
                    if not FirewallCore._parse_ip_family(target):
                        self.win._show_toast(f"Invalid IP or CIDR: {target}")
                        return
                    self.win._show_toast(f"Blocking {target}...")
                    def worker():
                        ok = self.app.core.block_ip(target)
                        def done():
                            if ok:
                                self.app.fw_logger.log_event("ip_blocked", "warning", f"Blocked IP: {target}")
                                self.win._show_toast(f"IP {target} blocked")
                                self.refresh()
                            else:
                                self.win._show_toast(f"Failed to block {target} (cancelled or failed)")
                            return False
                        GLib.idle_add(done)
                    threading.Thread(target=worker, daemon=True, name="dash-block-ip").start()
        dialog.connect("response", on_resp)
        dialog.present(self.win)

    def refresh(self):
        # Update summary
        summary = self.app.core.get_summary()
        active_prof = self.app.profiles.get_active_profile()
        profile_display = active_prof if active_prof else "⚠ None Selected"

        self.card_active_zone['val'].set_label(summary.get('default_zone', 'public'))
        self.card_profile['val'].set_label(profile_display)
        self.card_blocked['val'].set_label(str(summary.get('blocked_ips', 0)))

        # Update banner
        if summary.get('panic_mode'):
            self.banner_card.set_title("⚠️ PANIC LOCKDOWN ACTIVE")
            self.banner_card.set_subtitle("All network traffic is currently severed")
            self.status_icon.set_from_icon_name("action-unavailable-symbolic")
            self.btn_toggle_fw.set_label("Restore Traffic")
            self.btn_toggle_fw.set_css_classes(["suggested-action"])
            self.btn_toggle_fw.set_tooltip_text("Lift panic lockdown and restore network traffic")
        elif summary.get('running'):
            if active_prof and active_prof != "⚠ None Selected":
                self.banner_card.set_title(f"Corporate Protection Active — {GLib.markup_escape_text(active_prof)} Mode")
            else:
                self.banner_card.set_title("Firewall Active — No Security Profile Selected")
            dz_safe = GLib.markup_escape_text(str(summary.get('default_zone', 'public')))
            self.banner_card.set_subtitle(f"Zone: {dz_safe} • {summary.get('total_services')} services, {summary.get('total_ports')} ports open")
            self.status_icon.set_from_icon_name("security-high-symbolic")
            self.btn_toggle_fw.set_label("Reload")
            self.btn_toggle_fw.set_css_classes([])
            self.btn_toggle_fw.set_tooltip_text("Reload firewall configuration")
        else:
            self.banner_card.set_title("Firewall Inactive or Restricted")
            self.banner_card.set_subtitle("firewalld daemon is currently not running")
            self.status_icon.set_from_icon_name("dialog-warning-symbolic")
            self.btn_toggle_fw.set_label("Reload")
            self.btn_toggle_fw.set_css_classes([])
            self.btn_toggle_fw.set_tooltip_text("Reload firewall configuration")

        # Update stats
        stats = self.app.monitor.get_connection_stats()
        self.card_connections['val'].set_label(str(stats.get('total', 0)))

        # Update Honeypot & Photonic quick summary rows
        hp = getattr(self.app, 'honeypot', None)
        if hp and hasattr(self, 'honeypot_row'):
            hp_st = hp.get_status()
            if hp_st.get('running'):
                redir = "Kernel Redirect Active" if hp_st.get('redirection_active') else "Local Listeners Only"
                self.honeypot_row.set_subtitle(
                    f"Armed ({len(hp_st.get('active_decoys', []))} decoys • {redir}) • "
                    f"{hp_st.get('banned_hosts_count', 0)} quarantined"
                )
            else:
                self.honeypot_row.set_subtitle("Standby • Emulates decoys &amp; canary vault to trap network reconnaissance")

        ph = getattr(self.app, 'photonic', None)
        if ph and hasattr(self, 'photonic_row'):
            _, coh_score, _ = ph.coherence.get_latest()
            coupons_on = len(ph.coupons.stamped)
            pl = ph.phaselock.get_status()
            pl_str = f"Phase-Lock UDP :{pl['active_port']}" if pl.get('running') else "Phase-Lock Standby"
            self.photonic_row.set_subtitle(
                f"Coherence: {coh_score:.1f}% • Bonded MTP Coupons: {coupons_on}/4 • {pl_str}"
            )

        ids_mon = getattr(self.app, 'ids_monitor', None)
        if ids_mon and hasattr(self, 'ids_city_row'):
            st_lbl = "Live Stream" if ids_mon.is_running() else "Standby"
            evs = ids_mon.ledger.get_events(limit=4000, include_multicast=True)
            unicast_cnt = sum(1 for e in evs if not e.is_multicast)
            self.ids_city_row.set_subtitle(
                f"{st_lbl} • {unicast_cnt} external probes • {len(evs)} total forensic events"
            )

        # Update interfaces (in-place, no widget destruction)
        bw = self.app.monitor.get_bandwidth()
        ifaces = self.app.monitor.get_interfaces()
        
        current_iface_names = set(i.get('name') for i in ifaces)
        # Remove dead interfaces
        for name in list(self._iface_row_map.keys()):
            if name not in current_iface_names:
                row_info = self._iface_row_map.pop(name)
                self.iface_listbox.remove(row_info['row'])

        if not ifaces and not self._iface_row_map:
            if not getattr(self, '_empty_iface_row', None):
                self._empty_iface_row = Adw.ActionRow(title="No active physical network interfaces detected")
                self.iface_listbox.append(self._empty_iface_row)
        else:
            if getattr(self, '_empty_iface_row', None):
                self.iface_listbox.remove(self._empty_iface_row)
                self._empty_iface_row = None

            for iface in ifaces:
                name = iface.get('name')
                addrs = [a['address'] for a in iface.get('addresses', []) if a['type'] == 'IPv4']
                ip_str = ", ".join(addrs) if addrs else "No IPv4"
                
                rate_info = bw.get(name, {})
                rx = self.app.monitor.format_bytes(rate_info.get('rx_bytes_sec', 0))
                tx = self.app.monitor.format_bytes(rate_info.get('tx_bytes_sec', 0))
                sub_text = f"Speed: {iface.get('speed', 0)} Mb/s • State: {'UP' if iface.get('is_up') else 'DOWN'}"
                bw_text = f"↓ {rx}/s  ↑ {tx}/s"

                if name in self._iface_row_map:
                    # In-place update
                    row_info = self._iface_row_map[name]
                    row_info['row'].set_subtitle(sub_text)
                    row_info['bw_lbl'].set_label(bw_text)
                else:
                    # Create once
                    row = Adw.ActionRow()
                    row.set_title(GLib.markup_escape_text(f"{name} ({ip_str})"))
                    row.set_subtitle(GLib.markup_escape_text(sub_text))

                    lbl_bw = Gtk.Label(label=bw_text)
                    lbl_bw.set_css_classes(["dim-label", "caption"])
                    row.add_suffix(lbl_bw)

                    self.iface_listbox.append(row)
                    self._iface_row_map[name] = {'row': row, 'bw_lbl': lbl_bw}

        # Update events only if new events arrived
        total_evs = self.app.fw_logger.get_stats().get('total_events', 0)
        if total_evs != self._last_event_count:
            self._last_event_count = total_evs
            while (row := self.events_listbox.get_first_child()) is not None:
                self.events_listbox.remove(row)

            events = self.app.fw_logger.get_events(count=5)
            if not events:
                row = Adw.ActionRow(title="No recent security alerts recorded")
                self.events_listbox.append(row)
            else:
                for e in reversed(events):
                    row = Adw.ActionRow()
                    sev = e.get('severity', 'info')
                    ev_type = GLib.markup_escape_text(str(e.get('type', '')))
                    ev_details = GLib.markup_escape_text(str(e.get('details', '')))
                    ev_ts = GLib.markup_escape_text(str(e.get('timestamp', ''))[:19].replace('T', ' '))
                    row.set_title(f"[{GLib.markup_escape_text(sev.upper())}] {ev_type}")
                    row.set_subtitle(f"{ev_ts} — {ev_details}")
                    icon_map = {
                        'info': 'dialog-information-symbolic',
                        'warning': 'dialog-warning-symbolic',
                        'critical': 'dialog-error-symbolic',
                        'alert': 'security-low-symbolic',
                    }
                    img = Gtk.Image.new_from_icon_name(icon_map.get(sev, 'dialog-information-symbolic'))
                    row.add_prefix(img)
                    self.events_listbox.append(row)

    def update_scanner_summary(self, items):
        if items is None or not hasattr(self, 'services_row'):
            return
        total = len(items)
        active = sum(1 for i in items if i.is_running)
        blocked = sum(1 for i in items if not i.is_enabled)
        svcs = sum(1 for i in items if i.category == 'service')
        self.services_row.set_subtitle(f"{total} cataloged ({svcs} services) • {active} active/listening • {blocked} blocked")



# =====================================================================
#  2. RULES PAGE
# =====================================================================

class RulesPage(Gtk.ScrolledWindow):
    def __init__(self, main_win):
        super().__init__(vexpand=True, hexpand=True)
        self.win = main_win
        self.app = main_win.app

        clamp = Adw.Clamp(maximum_size=950, tightening_threshold=650)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=20)
        box.set_margin_top(20)
        box.set_margin_bottom(30)
        box.set_margin_start(20)
        box.set_margin_end(20)
        clamp.set_child(box)
        self.set_child(clamp)

        # Zone selector
        zone_group = Adw.PreferencesGroup(title="Active Zone Configuration")
        zone_row = Adw.ActionRow(title="Firewalld Zone", subtitle="Select network zone to inspect or modify rules")
        
        self.zone_combo = Gtk.DropDown()
        self.zone_combo.connect("notify::selected-item", lambda d, p: self._on_zone_changed())
        zone_row.add_suffix(self.zone_combo)
        zone_group.add(zone_row)
        box.append(zone_group)

        # Actions toolbar
        toolbar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        btn_add_port = Gtk.Button(label="+ Allow Port")
        btn_add_port.connect("clicked", lambda b: self._dialog_add_port())
        btn_add_svc = Gtk.Button(label="+ Allow Service")
        btn_add_svc.connect("clicked", lambda b: self._dialog_add_service())
        btn_block_ip = Gtk.Button(label="+ Block IP")
        btn_block_ip.set_css_classes(["destructive-action"])
        btn_block_ip.connect("clicked", lambda b: self._dialog_block_ip())
        btn_rich_rule = Gtk.Button(label="+ Custom Rich Rule")
        btn_rich_rule.connect("clicked", lambda b: self._dialog_add_rich_rule())

        toolbar.append(btn_add_port)
        toolbar.append(btn_add_svc)
        toolbar.append(btn_block_ip)
        toolbar.append(btn_rich_rule)
        box.append(toolbar)

        # Allowed Services List
        self.grp_services = Adw.PreferencesGroup(title="Allowed Services")
        self.list_services = Gtk.ListBox()
        self.list_services.set_css_classes(["boxed-list"])
        self.grp_services.add(self.list_services)
        box.append(self.grp_services)

        # Allowed Ports List
        self.grp_ports = Adw.PreferencesGroup(title="Allowed Ports")
        self.list_ports = Gtk.ListBox()
        self.list_ports.set_css_classes(["boxed-list"])
        self.grp_ports.add(self.list_ports)
        box.append(self.grp_ports)

        # Blocked IPs List
        self.grp_blocked = Adw.PreferencesGroup(title="Explicitly Blocked IPs & Subnets")
        self.list_blocked = Gtk.ListBox()

        self.list_blocked.set_css_classes(["boxed-list"])
        self.grp_blocked.add(self.list_blocked)
        box.append(self.grp_blocked)

        # Rich Rules List
        self.grp_rich = Adw.PreferencesGroup(title="Advanced Rich Rules")
        self.list_rich = Gtk.ListBox()
        self.list_rich.set_css_classes(["boxed-list"])
        self.grp_rich.add(self.list_rich)
        box.append(self.grp_rich)

        self._populating_zones = False
        self.refresh()

    def _get_current_zone(self) -> str:
        selected_item = self.zone_combo.get_selected_item()
        if selected_item:
            return selected_item.get_string()
        return self.app.core.get_default_zone()

    def _on_zone_changed(self):
        if not self._populating_zones:
            current_zone = self._get_current_zone()
            self.app.profiles.update_settings({"last_rules_zone": current_zone})
            self._load_zone_rules(current_zone)

    def refresh(self):
        zones = self.app.core.get_zones()
        default_zone = self.app.core.get_default_zone()
        if not zones:
            zones = ["public", "home", "work", "drop", "trusted"]

        target_zone = self.app.profiles.get_setting("last_rules_zone", default_zone)
        if target_zone not in zones:
            target_zone = default_zone

        self._populating_zones = True
        str_list = Gtk.StringList.new(zones)
        self.zone_combo.set_model(str_list)

        try:
            idx = zones.index(target_zone)
            self.zone_combo.set_selected(idx)
        except ValueError:
            self.zone_combo.set_selected(0)
        self._populating_zones = False

        self._load_zone_rules(self._get_current_zone())

    def _load_zone_rules(self, zone: str):
        self._loading_zone = zone
        def worker():
            settings = self.app.core.get_zone_settings(zone)
            blocked_ips = self.app.core.get_blocked_ips(zone)
            def done():
                if getattr(self, '_loading_zone', zone) == zone:
                    self._render_zone_rules(zone, settings, blocked_ips)
                return False
            GLib.idle_add(done)
        threading.Thread(target=worker, daemon=True, name=f"load-zone-{zone}").start()

    def _render_zone_rules(self, zone: str, settings: dict, blocked_ips: list[str]):
        # 1. Services
        while (row := self.list_services.get_first_child()) is not None:
            self.list_services.remove(row)
        services = settings.get('services', [])
        if not services:
            self.list_services.append(Adw.ActionRow(title="No services permitted in this zone"))
        else:
            for svc in sorted(services):
                row = Adw.ActionRow(title=GLib.markup_escape_text(svc))
                del_btn = Gtk.Button(icon_name="user-trash-symbolic")
                del_btn.set_valign(Gtk.Align.CENTER)
                del_btn.connect("clicked", lambda b, s=svc: self._remove_service(zone, s))
                row.add_suffix(del_btn)
                self.list_services.append(row)

        # 2. Ports
        while (row := self.list_ports.get_first_child()) is not None:
            self.list_ports.remove(row)
        ports = settings.get('ports', [])
        if not ports:
            self.list_ports.append(Adw.ActionRow(title="No custom ports open"))
        else:
            for p in ports:
                port_str = f"{p['port']}/{p['protocol']}"
                row = Adw.ActionRow(title=GLib.markup_escape_text(port_str))
                del_btn = Gtk.Button(icon_name="user-trash-symbolic")
                del_btn.set_valign(Gtk.Align.CENTER)
                del_btn.connect("clicked", lambda b, pt=p['port'], pr=p['protocol']: self._remove_port(zone, pt, pr))
                row.add_suffix(del_btn)
                self.list_ports.append(row)

        # 3. Blocked IPs
        while (row := self.list_blocked.get_first_child()) is not None:
            self.list_blocked.remove(row)
        if not blocked_ips:
            self.list_blocked.append(Adw.ActionRow(title="No addresses blocked in this zone"))
        else:
            for ip in blocked_ips:
                row = Adw.ActionRow(title=GLib.markup_escape_text(ip), subtitle="Traffic dropped/rejected")
                del_btn = Gtk.Button(icon_name="user-trash-symbolic")
                del_btn.set_valign(Gtk.Align.CENTER)
                del_btn.connect("clicked", lambda b, target_ip=ip: self._unblock_ip(zone, target_ip))
                row.add_suffix(del_btn)
                self.list_blocked.append(row)

        # 4. Rich Rules
        while (row := self.list_rich.get_first_child()) is not None:
            self.list_rich.remove(row)
        rich_rules = settings.get('rich_rules', [])
        if not rich_rules:
            self.list_rich.append(Adw.ActionRow(title="No advanced rich rules defined"))
        else:
            for rule in rich_rules:
                row = Adw.ActionRow(title=GLib.markup_escape_text(rule))
                del_btn = Gtk.Button(icon_name="user-trash-symbolic")
                del_btn.set_valign(Gtk.Align.CENTER)
                del_btn.connect("clicked", lambda b, r=rule: self._remove_rich_rule(zone, r))
                row.add_suffix(del_btn)
                self.list_rich.append(row)

    def _remove_service(self, zone, svc):
        def worker():
            ok = self.app.core.remove_service(zone, svc)
            def done():
                if ok:
                    self.app.fw_logger.log_event("rule_removed", "info", f"Removed service {svc} from {zone}")
                    self.win._show_toast(f"Removed service {svc}")
                    self._load_zone_rules(zone)
                else:
                    self.win._show_toast(f"Could not remove {svc} (cancelled or not allowed)")
            GLib.idle_add(done)
        threading.Thread(target=worker, daemon=True).start()

    def _remove_port(self, zone, port, proto):
        def worker():
            ok = self.app.core.remove_port(zone, port, proto)
            def done():
                if ok:
                    self.app.fw_logger.log_event("rule_removed", "info", f"Closed port {port}/{proto} on {zone}")
                    self.win._show_toast(f"Closed port {port}/{proto}")
                    self._load_zone_rules(zone)
                else:
                    self.win._show_toast(f"Could not close port {port}/{proto} (cancelled or not allowed)")
            GLib.idle_add(done)
        threading.Thread(target=worker, daemon=True).start()

    def _unblock_ip(self, zone, ip):
        def worker():
            ok = self.app.core.unblock_ip(ip, zone)
            def done():
                if ok:
                    self.app.fw_logger.log_event("ip_unblocked", "info", f"Unblocked IP {ip} in {zone}")
                    self.win._show_toast(f"Unblocked {ip}")
                    self._load_zone_rules(zone)
                else:
                    self.win._show_toast(f"Could not unblock {ip} (cancelled or not allowed)")
            GLib.idle_add(done)
        threading.Thread(target=worker, daemon=True).start()

    def _remove_rich_rule(self, zone, rule):
        def worker():
            ok = self.app.core.remove_rich_rule(zone, rule)
            def done():
                if ok:
                    self.app.fw_logger.log_event("rule_removed", "info", f"Removed rich rule from {zone}")
                    self.win._show_toast("Rule removed")
                    self._load_zone_rules(zone)
                else:
                    self.win._show_toast("Could not remove rule (cancelled or not allowed)")
            GLib.idle_add(done)
        threading.Thread(target=worker, daemon=True).start()

    def _dialog_add_port(self):
        zone = self._get_current_zone()
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        entry_port = Gtk.Entry(placeholder_text="Port (e.g. 8080 or 8000-8050)")
        proto_combo = Gtk.DropDown.new_from_strings(["tcp", "udp"])
        box.append(entry_port)
        box.append(proto_combo)

        dialog = Adw.AlertDialog(heading=f"Open Port on Zone '{zone}'")
        dialog.set_extra_child(box)
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("add", "Open Port")
        dialog.set_response_appearance("add", Adw.ResponseAppearance.SUGGESTED)

        def on_resp(d, resp):
            if resp == "add":
                port = entry_port.get_text().strip()
                sel = proto_combo.get_selected_item()
                proto = sel.get_string() if sel else "tcp"
                if port:
                    from backend.core import FirewallCore
                    if not FirewallCore._is_valid_port(port):
                        self.win._show_toast(f"Invalid port or range: {port} (expected 1-65535)")
                        return
                    def worker():
                        ok = self.app.core.add_port(zone, port, proto)
                        def done():
                            if ok:
                                self.app.fw_logger.log_event("rule_added", "info", f"Opened port {port}/{proto} on {zone}")
                                self.win._show_toast(f"Port {port}/{proto} opened")
                                self._load_zone_rules(zone)
                            else:
                                self.win._show_toast("Failed to open port (cancelled or not allowed)")
                            return False
                        GLib.idle_add(done)
                    threading.Thread(target=worker, daemon=True).start()
        dialog.connect("response", on_resp)
        dialog.present(self.win)

    def _dialog_add_service(self):
        zone = self._get_current_zone()
        avail = self.app.core.get_available_services()
        if not avail:
            avail = ["http", "https", "ssh", "samba", "dns", "nfs", "openvpn"]

        combo = Gtk.DropDown.new_from_strings(avail)
        dialog = Adw.AlertDialog(heading=f"Allow Service in Zone '{zone}'")
        dialog.set_extra_child(combo)
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("add", "Allow Service")
        dialog.set_response_appearance("add", Adw.ResponseAppearance.SUGGESTED)

        def on_resp(d, resp):
            if resp == "add":
                sel = combo.get_selected_item()
                if not sel:
                    return
                svc = sel.get_string()
                def worker():
                    ok = self.app.core.add_service(zone, svc)
                    def done():
                        if ok:
                            self.app.fw_logger.log_event("rule_added", "info", f"Allowed service {svc} in {zone}")
                            self.win._show_toast(f"Service {svc} allowed")
                            self._load_zone_rules(zone)
                        else:
                            self.win._show_toast("Failed to allow service (cancelled or not allowed)")
                    GLib.idle_add(done)
                threading.Thread(target=worker, daemon=True).start()
        dialog.connect("response", on_resp)
        dialog.present(self.win)

    def _dialog_block_ip(self):
        zone = self._get_current_zone()
        entry = Gtk.Entry(placeholder_text="e.g. 203.0.113.5 or 198.51.100.0/24")
        dialog = Adw.AlertDialog(heading=f"Block IP in Zone '{zone}'")
        dialog.set_extra_child(entry)
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("block", "Block IP")
        dialog.set_response_appearance("block", Adw.ResponseAppearance.DESTRUCTIVE)

        def on_resp(d, resp):
            if resp == "block":
                ip = entry.get_text().strip()
                if ip:
                    from backend.core import FirewallCore
                    if not FirewallCore._parse_ip_family(ip):
                        self.win._show_toast(f"Invalid IP or CIDR: {ip}")
                        return
                    def worker():
                        ok = self.app.core.block_ip(ip, zone)
                        def done():
                            if ok:
                                self.app.fw_logger.log_event("ip_blocked", "warning", f"Blocked IP {ip} in {zone}")
                                self.win._show_toast(f"Blocked {ip}")
                                self._load_zone_rules(zone)
                            else:
                                self.win._show_toast("Failed to block IP (cancelled or not allowed)")
                            return False
                        GLib.idle_add(done)
                    threading.Thread(target=worker, daemon=True).start()
        dialog.connect("response", on_resp)
        dialog.present(self.win)

    def _dialog_add_rich_rule(self):
        zone = self._get_current_zone()
        entry = Gtk.Entry(placeholder_text='e.g. rule family="ipv4" source address="192.168.1.50" accept')
        dialog = Adw.AlertDialog(heading=f"Add Rich Rule to '{zone}'")
        dialog.set_extra_child(entry)
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("add", "Add Rule")
        dialog.set_response_appearance("add", Adw.ResponseAppearance.SUGGESTED)

        def on_resp(d, resp):
            if resp == "add":
                rule = entry.get_text().strip()
                if rule:
                    if not rule.startswith('rule ') or any(c in rule for c in ('\n', '\r', '\x00')):
                        self.win._show_toast("Rich rule must start with 'rule '")
                        return
                    def worker():
                        ok = self.app.core.add_rich_rule(zone, rule)
                        def done():
                            if ok:
                                self.app.fw_logger.log_event("rule_added", "info", f"Added rich rule to {zone}")
                                self.win._show_toast("Rich rule applied")
                                self._load_zone_rules(zone)
                            else:
                                self.win._show_toast("Failed to apply rich rule (cancelled or not allowed)")
                            return False
                        GLib.idle_add(done)
                    threading.Thread(target=worker, daemon=True).start()
        dialog.connect("response", on_resp)
        dialog.present(self.win)


# =====================================================================
#  3. MONITOR PAGE
# =====================================================================

class MonitorPage(Gtk.Box):
    def __init__(self, main_win):
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        self.win = main_win
        self.app = main_win.app
        self.set_margin_top(12)
        self.set_margin_bottom(12)
        self.set_margin_start(16)
        self.set_margin_end(16)

        # Header bar with filters & search
        top_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        self.search_entry = Gtk.SearchEntry(placeholder_text="Filter by process, IP, port or protocol...")
        self.search_entry.set_hexpand(True)
        self._search_timeout = None
        self.search_entry.connect("search-changed", self._on_search_changed)
        top_bar.append(self.search_entry)

        self.proto_filter = Gtk.DropDown.new_from_strings(["All Protocols", "TCP", "UDP"])
        saved_proto = self.app.profiles.get_setting("monitor_proto_filter_idx", 0)
        self.proto_filter.set_selected(saved_proto if 0 <= saved_proto <= 2 else 0)
        self.proto_filter.connect("notify::selected-item", lambda d, p: self._on_filter_changed())
        top_bar.append(self.proto_filter)

        self.state_filter = Gtk.DropDown.new_from_strings(["All States", "ESTABLISHED", "LISTEN", "TIME_WAIT"])
        saved_state = self.app.profiles.get_setting("monitor_state_filter_idx", 0)
        self.state_filter.set_selected(saved_state if 0 <= saved_state <= 3 else 0)
        self.state_filter.connect("notify::selected-item", lambda d, p: self._on_filter_changed())
        top_bar.append(self.state_filter)

        btn_refresh = Gtk.Button(icon_name="view-refresh-symbolic")
        btn_refresh.connect("clicked", lambda b: self.refresh())
        top_bar.append(btn_refresh)
        self.append(top_bar)

        # Column titles
        headers = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        headers.set_margin_start(16)
        headers.set_margin_end(16)
        headers.set_margin_top(6)
        headers.set_margin_bottom(6)
        headers.set_css_classes(["dim-label", "caption"])

        lbl_proto = Gtk.Label(label="Proto", width_chars=6, xalign=0)
        lbl_prog = Gtk.Label(label="Program / PID", width_chars=22, xalign=0)
        lbl_local = Gtk.Label(label="Local Address:Port", width_chars=26, xalign=0)
        lbl_remote = Gtk.Label(label="Remote Address:Port", width_chars=26, xalign=0)
        lbl_state = Gtk.Label(label="State", width_chars=14, xalign=0)
        lbl_act = Gtk.Label(label="Action", width_chars=8, xalign=1)

        headers.append(lbl_proto)
        headers.append(lbl_prog)
        headers.append(lbl_local)
        headers.append(lbl_remote)
        headers.append(lbl_state)
        headers.append(lbl_act)
        self.append(headers)

        # Connection List
        scroll = Gtk.ScrolledWindow(vexpand=True)
        self.conn_list = Gtk.ListBox()
        self.conn_list.set_css_classes(["boxed-list"])
        scroll.set_child(self.conn_list)
        self.append(scroll)

        # Status summary bar
        self.lbl_stats = Gtk.Label(label="Loading network statistics...")
        self.lbl_stats.set_css_classes(["dim-label", "caption"])
        self.lbl_stats.set_xalign(0)
        self.append(self.lbl_stats)

        self.refresh()

    def _on_search_changed(self, entry):
        if self._search_timeout:
            GLib.source_remove(self._search_timeout)
        self._search_timeout = GLib.timeout_add(250, self._do_search_refresh)

    def _do_search_refresh(self):
        self._search_timeout = None
        self.refresh()
        return False

    def _on_filter_changed(self):
        try:
            self.app.profiles.update_settings({
                "monitor_proto_filter_idx": self.proto_filter.get_selected(),
                "monitor_state_filter_idx": self.state_filter.get_selected(),
            })
        except Exception:
            pass
        self.refresh()

    def refresh(self):
        query = self.search_entry.get_text().strip().lower()
        proto_item = self.proto_filter.get_selected_item()
        state_item = self.state_filter.get_selected_item()
        proto_sel = proto_item.get_string() if proto_item else "All Protocols"
        state_sel = state_item.get_string() if state_item else "All States"

        # Read pre-computed background snapshot (0ms latency, zero syscalls)
        conns = self.app.monitor.get_cached_connections()
        if not conns and not getattr(self, '_bg_fetching', False):
            self._bg_fetching = True
            def _fetch():
                try:
                    self.app.monitor.get_connections_psutil()
                finally:
                    self._bg_fetching = False
                    GLib.idle_add(lambda: self.refresh() or False)
            threading.Thread(target=_fetch, daemon=True, name="mon-init").start()

        # Clear list
        while (row := self.conn_list.get_first_child()) is not None:
            self.conn_list.remove(row)

        matched_count = 0
        for c in conns:
            if proto_sel != "All Protocols" and not c.protocol.startswith(proto_sel):
                continue
            if state_sel != "All States" and c.state != state_sel:
                continue

            prog_str = f"{c.program or 'Unknown'} ({c.pid or '?'})"
            local_str = f"{c.local_ip}:{c.local_port}"
            remote_str = f"{c.remote_ip}:{c.remote_port}" if c.remote_ip not in ("0.0.0.0", "::", "") else "—"

            # Search text match
            haystack = f"{c.protocol} {prog_str} {local_str} {remote_str} {c.state} {c.service}".lower()
            if query and query not in haystack:
                continue

            matched_count += 1
            if matched_count > 50:  # Cap rendered rows to 50 for silky 60fps scrolling
                continue

            row = Gtk.ListBoxRow()
            h_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            h_box.set_margin_top(4)
            h_box.set_margin_bottom(4)
            h_box.set_margin_start(16)
            h_box.set_margin_end(16)

            p_lbl = Gtk.Label(label=c.protocol, width_chars=6, xalign=0)
            prg_lbl = Gtk.Label(label=prog_str, width_chars=22, xalign=0, ellipsize=Pango.EllipsizeMode.END)
            loc_lbl = Gtk.Label(label=local_str, width_chars=26, xalign=0, ellipsize=Pango.EllipsizeMode.MIDDLE)
            rem_lbl = Gtk.Label(label=remote_str, width_chars=26, xalign=0, ellipsize=Pango.EllipsizeMode.MIDDLE)

            st_lbl = Gtk.Label(label=c.state, width_chars=14, xalign=0)
            if c.state == 'ESTABLISHED':
                st_lbl.set_css_classes(["conn-established"])
            elif c.state == 'LISTEN':
                st_lbl.set_css_classes(["conn-listen"])

            h_box.append(p_lbl)
            h_box.append(prg_lbl)
            h_box.append(loc_lbl)
            h_box.append(rem_lbl)
            h_box.append(st_lbl)

            can_block = False
            if c.remote_ip and c.remote_ip not in ("0.0.0.0", "::", "127.0.0.1", "::1", "::ffff:127.0.0.1"):
                try:
                    addr = ipaddress.ip_address(c.remote_ip)
                    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
                        addr = addr.ipv4_mapped
                    can_block = not (addr.is_loopback or addr.is_unspecified)
                except ValueError:
                    can_block = False

            if can_block:
                btn_block = Gtk.Button(label="Block")
                btn_block.set_css_classes(["destructive-action"])
                btn_block.connect("clicked", lambda b, rip=c.remote_ip: self._quick_block(rip))
                h_box.append(btn_block)
            else:
                spacer = Gtk.Box(width_request=50)
                h_box.append(spacer)

            row.set_child(h_box)
            self.conn_list.append(row)

        stats = self.app.monitor.get_connection_stats()
        self.lbl_stats.set_label(
            f"Active: {stats.get('total', 0)} total | Established: {stats.get('established', 0)} | "
            f"Listening: {stats.get('listening', 0)} | Unique Remote Hosts: {stats.get('unique_remote_ips', 0)} "
            f"(Showing {min(matched_count, 50)} of {matched_count} matches)"
        )

    def _quick_block(self, ip: str):
        self.win._show_toast(f"Blocking {ip}...")
        def worker():
            ok = self.app.core.block_ip(ip)
            def done():
                if ok:
                    self.app.fw_logger.log_event("ip_blocked", "alert", f"Blocked remote connection IP: {ip}")
                    self.win._show_toast(f"Blocked IP {ip}")
                    self.refresh()
                else:
                    self.win._show_toast(f"Failed to block {ip}")
                return False
            GLib.idle_add(done)
        threading.Thread(target=worker, daemon=True, name="monitor-block-ip").start()


# =====================================================================
#  4. SERVICES & APPLICATIONS CONTROL PAGE (Windows-Style Management)
# =====================================================================

class AppsPage(Gtk.ScrolledWindow):
    def __init__(self, main_win):
        super().__init__(vexpand=True, hexpand=True)
        self.win = main_win
        self.app = main_win.app
        self._scanned_items = []
        self._refreshing = False
        self._toggling_ids = set()

        clamp = Adw.Clamp(maximum_size=950, tightening_threshold=650)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=20)
        box.set_margin_top(20)
        box.set_margin_bottom(30)
        box.set_margin_start(20)
        box.set_margin_end(20)
        clamp.set_child(box)
        self.set_child(clamp)

        # ── Banner Card ─────────────────────────────────────────────
        self.banner_group = Adw.PreferencesGroup()
        self.banner_card = Adw.ActionRow(
            title="Auto-Scanned Services &amp; Applications",
            subtitle="Evaluating background network daemons, system services, and desktop apps..."
        )
        self.status_icon = Gtk.Image.new_from_icon_name("security-high-symbolic")
        self.status_icon.set_pixel_size(32)
        self.banner_card.add_prefix(self.status_icon)

        banner_actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        banner_actions.set_valign(Gtk.Align.CENTER)

        self.scan_spinner = Gtk.Spinner()
        banner_actions.append(self.scan_spinner)

        self.btn_rescan = Gtk.Button(label="Rescan", icon_name="view-refresh-symbolic")
        self.btn_rescan.set_tooltip_text("Rescan all services and applications now")
        self.btn_rescan.connect("clicked", lambda b: self._on_rescan_clicked())
        banner_actions.append(self.btn_rescan)

        self.banner_card.add_suffix(banner_actions)
        self.banner_group.add(self.banner_card)
        box.append(self.banner_group)

        # ── Toolbar: Search & Category Filter ───────────────────────
        tool_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)

        self.search_app = Gtk.SearchEntry(placeholder_text="Search services, applications, ports (e.g. ssh, 22, brave)...")
        self.search_app.set_hexpand(True)
        self._apps_search_timeout = None
        self.search_app.connect("search-changed", self._on_app_search_changed)
        tool_box.append(self.search_app)

        self.cat_filter = Gtk.DropDown.new_from_strings([
            "All Items",
            "Services & Daemons",
            "Desktop Applications",
            "Listening / Active",
            "Blocked Only"
        ])
        self.cat_filter.connect("notify::selected-item", lambda d, p: self.refresh())
        tool_box.append(self.cat_filter)

        btn_add = Gtk.Button(label="+ Add Custom Rule")
        btn_add.connect("clicked", lambda b: self._dialog_add_app())
        tool_box.append(btn_add)
        box.append(tool_box)

        # ── Catalog List ────────────────────────────────────────────
        self.grp_apps = Adw.PreferencesGroup(title="Services & Applications Catalog")
        self.list_apps = Gtk.ListBox()
        self.list_apps.set_css_classes(["boxed-list"])
        self.grp_apps.add(self.list_apps)
        box.append(self.grp_apps)

        # Initial populate from cached scanner items if already scanned
        if hasattr(self.win, 'scanner'):
            cached = self.win.scanner.get_cached_items()
            if cached:
                self.set_scanned_items(cached)
            else:
                self.refresh()
        else:
            self.refresh()

    def set_scanned_items(self, items):
        """Update scanned items from background scanner."""
        self._scanned_items = list(items)
        total = len(items)
        active = sum(1 for i in items if i.is_running)
        blocked = sum(1 for i in items if not i.is_enabled)
        svcs = sum(1 for i in items if i.category == 'service')
        apps = total - svcs

        self.banner_card.set_title(f"Auto-Scan Status: {total} Items Discovered")
        self.banner_card.set_subtitle(
            f"{svcs} Services &amp; Daemons • {apps} Desktop Apps • {active} Active/Listening • {blocked} Blocked"
        )
        self.scan_spinner.stop()
        self.refresh()

    def _on_app_search_changed(self, entry):
        if getattr(self, '_apps_search_timeout', None):
            GLib.source_remove(self._apps_search_timeout)
        self._apps_search_timeout = GLib.timeout_add(180, self._do_app_search_refresh)

    def _do_app_search_refresh(self):
        self._apps_search_timeout = None
        self.refresh()
        return False

    def _on_rescan_clicked(self):
        self.scan_spinner.start()
        self.banner_card.set_subtitle("Scanning system services, listening ports, Flatpaks, and applications...")
        self.win.trigger_service_scan(on_finish=lambda items: self.scan_spinner.stop())

    def refresh(self):
        """Filter and render items in the list box."""
        self._refreshing = True
        try:
            while (row := self.list_apps.get_first_child()) is not None:
                self.list_apps.remove(row)

            # If no items scanned yet, attempt to pull from scanner cache
            items = self._scanned_items
            if not items and hasattr(self.win, 'scanner'):
                items = self.win.scanner.get_cached_items()
                if items:
                    self._scanned_items = list(items)

            query = self.search_app.get_text().strip().lower()
            cat_idx = self.cat_filter.get_selected()

            matched_items = []
            for item in items:
                # Category Filter
                # 0: All, 1: Services, 2: Apps, 3: Active, 4: Blocked
                if cat_idx == 1 and item.category != 'service':
                    continue
                elif cat_idx == 2 and item.category != 'app':
                    continue
                elif cat_idx == 3 and not item.is_running:
                    continue
                elif cat_idx == 4 and item.is_enabled:
                    continue

                # Search Filter
                if query:
                    ports_str = " ".join([f"{p[0]}/{p[1]}" for p in item.ports]) if item.ports else ""
                    haystack = f"{item.name} {item.description} {item.exec_name} {item.service_name} {item.flatpak_id} {ports_str} {item.category}".lower()
                    if query not in haystack:
                        continue

                matched_items.append(item)

            if not matched_items:
                empty_title = "No services or applications match current filter"
                if not items:
                    empty_title = "Scanning services &amp; applications... (click Rescan if needed)"
                row = Adw.ActionRow(title=empty_title)
                self.list_apps.append(row)
                return

            for item in matched_items:
                row = Adw.ActionRow()

                # Prefix icon
                img = Gtk.Image.new_from_icon_name(item.icon)
                img.set_pixel_size(26)
                row.add_prefix(img)

                # Title with tags
                tags = []
                if item.category == 'service':
                    tags.append("<span size='smaller' alpha='70%'>[SERVICE]</span>")
                elif item.item_type == 'flatpak':
                    tags.append("<span size='smaller' alpha='70%'>[FLATPAK]</span>")
                else:
                    tags.append("<span size='smaller' alpha='70%'>[APP]</span>")

                if item.is_running:
                    if item.category == 'service' and item.ports:
                        p_str = ", ".join([f"{p[0]}/{p[1]}" for p in item.ports[:2]])
                        tags.append(f"<span foreground='#2ec27e' size='smaller'>● LISTENING ({p_str})</span>")
                    else:
                        tags.append("<span foreground='#2ec27e' size='smaller'>● ACTIVE</span>")

                title_markup = f"<b>{GLib.markup_escape_text(item.name)}</b> {' '.join(tags)}"
                row.set_title(title_markup)

                # Subtitle
                escaped_desc = GLib.markup_escape_text(item.description or '')
                sub_text = escaped_desc
                if not item.is_enabled:
                    sub_text = f"{escaped_desc}\n<span foreground='#e01b24'><b>[BLOCKED]</b> Network Traffic Dropped/Severed</span>"
                row.set_subtitle(sub_text)

                # Custom app trash button
                if item.details.get('custom'):
                    btn_del = Gtk.Button(icon_name="user-trash-symbolic")
                    btn_del.set_valign(Gtk.Align.CENTER)
                    btn_del.set_has_frame(False)
                    btn_del.set_tooltip_text("Remove custom rule")
                    btn_del.connect("clicked", lambda b, it=item: self._remove_custom_app(it))
                    row.add_suffix(btn_del)

                # Switch
                sw = Gtk.Switch()
                sw.set_valign(Gtk.Align.CENTER)
                sw.set_active(item.is_enabled)
                sw.set_tooltip_text("Allow (ON) or Block (OFF) network access")
                sw.connect("state-set", lambda s, st, it=item: self._toggle_item(it, s, st))
                row.add_suffix(sw)

                self.list_apps.append(row)

        finally:
            self._refreshing = False

    def _toggle_item(self, item, switch, allow: bool):
        if getattr(self, '_refreshing', False):
            return False

        if item.id in self._toggling_ids:
            return True
        self._toggling_ids.add(item.id)

        action_name = "Allow" if allow else "Block"
        self.win._show_toast(f"{action_name}ing '{item.name}'...")

        def worker():
            ok, msg = self.win.scanner.toggle_item(
                item=item,
                allow=allow,
                firewall_core=self.app.core,
                profile_mgr=self.app.profiles
            )
            def done():
                self._toggling_ids.discard(item.id)
                if ok:
                    item.is_enabled = allow
                    self.app.fw_logger.log_event(
                        "config_changed",
                        "info" if allow else "warning",
                        f"Firewall policy: {item.name} -> {'Allowed' if allow else 'Blocked'}"
                    )
                    self.win._show_toast(f"'{item.name}': Network access {'restored' if allow else 'blocked'}")
                    # Update banner subtitle counts
                    total = len(self._scanned_items)
                    active = sum(1 for i in self._scanned_items if i.is_running)
                    blocked = sum(1 for i in self._scanned_items if not i.is_enabled)
                    svcs = sum(1 for i in self._scanned_items if i.category == 'service')
                    apps = total - svcs
                    self.banner_card.set_subtitle(
                        f"{svcs} Services &amp; Daemons • {apps} Desktop Apps • {active} Active/Listening • {blocked} Blocked"
                    )
                    self.refresh()
                else:
                    # Roll back switch state without re-triggering
                    if switch is not None and switch.get_parent() is not None:
                        self._refreshing = True
                        try:
                            switch.set_active(item.is_enabled)
                        finally:
                            self._refreshing = False
                    self.win._show_toast(f"'{item.name}': Authorization cancelled or failed")
                return False
            GLib.idle_add(done)

        threading.Thread(target=worker, daemon=True, name=f"toggle-{item.id}").start()
        return False

    def _remove_custom_app(self, item):
        self.app.profiles.remove_custom_app(item.name)
        self._scanned_items = [i for i in self._scanned_items if i.id != item.id]
        if hasattr(self.win, 'scanner') and hasattr(self.win.scanner, 'remove_cached_item'):
            self.win.scanner.remove_cached_item(item.id)
        if not item.is_enabled:
            self._toggle_item(item, None, True)
        self.refresh()

    def _dialog_add_app(self):
        entry_name = Gtk.Entry(placeholder_text="Application / Service name (e.g. Custom Web Server)")
        entry_path = Gtk.Entry(placeholder_text="Binary name, command, or Flatpak ID (e.g. my-server or com.app)")
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        box.append(entry_name)
        box.append(entry_path)

        dialog = Adw.AlertDialog(heading="Add Custom Application / Service Rule")
        dialog.set_extra_child(box)
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("add", "Add Rule")
        dialog.set_response_appearance("add", Adw.ResponseAppearance.SUGGESTED)

        def on_resp(d, resp):
            if resp == "add":
                name = entry_name.get_text().strip()
                path = entry_path.get_text().strip()
                if name:
                    self.app.profiles.add_custom_app(name, path)
                    self.app.fw_logger.log_event("rule_added", "info", f"Custom application added: {name}")
                    self.win._show_toast(f"Added custom rule: {name}")
                    self.win.trigger_service_scan()
        dialog.connect("response", on_resp)
        dialog.present(self.win)


# =====================================================================
#  4B. HONEYPOT & DECEPTION PAGE
# =====================================================================

class HoneypotPage(Gtk.ScrolledWindow):
    def __init__(self, main_win):
        super().__init__(vexpand=True, hexpand=True)
        self.win = main_win
        self.app = main_win.app
        self.engine = getattr(self.app, 'honeypot', None)

        clamp = Adw.Clamp(maximum_size=950, tightening_threshold=650)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=20)
        box.set_margin_top(20)
        box.set_margin_bottom(30)
        box.set_margin_start(20)
        box.set_margin_end(20)
        clamp.set_child(box)
        self.set_child(clamp)

        # ── 1. Banner Card & Master Switch ──────────────────────────
        self.banner_group = Adw.PreferencesGroup()
        self.banner_card = Adw.ActionRow()
        self.banner_card.set_title("Active Deception &amp; Honeypot Engine")
        self.banner_card.set_subtitle("Traps network reconnaissance, exposes staged canary files &amp; auto-isolates threats")
        self.status_icon = Gtk.Image.new_from_icon_name("security-low-symbolic")
        self.status_icon.set_pixel_size(32)
        self.banner_card.add_prefix(self.status_icon)

        self.btn_arm_redir = Gtk.Button(label="Arm Kernel Redirect")
        self.btn_arm_redir.set_valign(Gtk.Align.CENTER)
        self.btn_arm_redir.set_tooltip_text("Forward external ports (22, 80, etc.) to unprivileged local decoys")
        self.btn_arm_redir.connect("clicked", self._on_arm_redirection)
        self.btn_arm_redir.set_visible(False)
        self.banner_card.add_suffix(self.btn_arm_redir)

        self.sw_master = Gtk.Switch()
        self.sw_master.set_valign(Gtk.Align.CENTER)
        is_active = self.engine.is_running() if self.engine else False
        self.sw_master.set_active(is_active)
        self.sw_master.connect("state-set", self._on_master_toggle)
        self.banner_card.add_suffix(self.sw_master)
        self.banner_group.add(self.banner_card)
        box.append(self.banner_group)
        self._last_vault_sig = None
        self._last_inc_sig = None
        self._last_ban_sig = None

        # ── 2. Statistics Grid ──────────────────────────────────────
        stats_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        stats_box.set_homogeneous(True)

        self.card_hits = self._create_stat_card("Probes (24h)", "0", "network-transmit-receive-symbolic")
        self.card_attackers = self._create_stat_card("Trapped IPs", "0", "dialog-warning-symbolic")
        self.card_canary = self._create_stat_card("Files Probed", "0", "folder-remote-symbolic")
        self.card_banned = self._create_stat_card("Auto-Banned", "0", "action-unavailable-symbolic")

        stats_box.append(self.card_hits['box'])
        stats_box.append(self.card_attackers['box'])
        stats_box.append(self.card_canary['box'])
        stats_box.append(self.card_banned['box'])
        box.append(stats_box)

        # ── 3. Novel Active Defense: Deflator & OS Morphing ──────────
        novel_group = Adw.PreferencesGroup(
            title="Unprecedented Active Defense & Anti-Reconnaissance",
            description="Novel counter-measures: automated fuzzer memory deflation and polymorphic OS personality scrambling"
        )

        row_deflator = Adw.ActionRow(
            title="Scanner Deflator Bomb (Recursive Gzip Memory Tarpit)",
            subtitle="Detects automated crawlers (Nikto, DirBuster, Sqlmap) and returns recursive gzip streams that expand 1000x in client RAM"
        )
        row_deflator.add_prefix(Gtk.Image.new_from_icon_name("software-update-urgent-symbolic"))
        self.sw_deflator = Gtk.Switch()
        self.sw_deflator.set_valign(Gtk.Align.CENTER)
        self.sw_deflator.set_active(getattr(self.engine, 'deflator_enabled', True) if self.engine else True)
        self.sw_deflator.connect("state-set", self._on_deflator_toggle)
        row_deflator.add_suffix(self.sw_deflator)
        novel_group.add(row_deflator)

        row_morph = Adw.ActionRow(
            title="Polymorphic Host Personality Morphing",
            subtitle="Presents mutually contradictory OS identities across ports to paralyze automated scanner heuristics (Nmap/Shodan)"
        )
        row_morph.add_prefix(Gtk.Image.new_from_icon_name("emblem-system-symbolic"))
        self.combo_morph = Gtk.DropDown.new_from_strings([
            "Polymorphic (Contradictory across ports)",
            "Fedora Linux",
            "Windows Server 2022",
            "FreeBSD 14.0",
            "Cisco IOS-XE"
        ])
        self.combo_morph.set_valign(Gtk.Align.CENTER)
        modes = ['polymorphic', 'fedora', 'windows_server', 'freebsd', 'cisco']
        saved_mode = self.app.profiles.get_setting("honeypot_morph_mode", "polymorphic")
        self.combo_morph.set_selected(modes.index(saved_mode) if saved_mode in modes else 0)
        self.combo_morph.connect("notify::selected-item", self._on_morph_changed)
        row_morph.add_suffix(self.combo_morph)
        novel_group.add(row_morph)

        box.append(novel_group)

        # ── 4. Active Decoys & Liquid Dynamic Fabric ────────────────
        decoys_group = Adw.PreferencesGroup(
            title="Synthetic Decoys & Liquid Protocol Fabric",
            description="Simulates an entire enterprise infrastructure on unprivileged listeners with firewalld redirection"
        )

        decoy_meta = [
            ('ssh', 'OpenSSH Server Decoy', 'Port 22/tcp (Internal 12022)', 'utilities-terminal-symbolic'),
            ('http', 'Web Admin &amp; Canary File Server', 'Port 80/tcp (Internal 12080)', 'web-browser-symbolic'),
            ('smb', 'Samba File Share Decoy', 'Port 445/tcp (Internal 12445)', 'folder-remote-symbolic'),
            ('telnet', 'Telnet Terminal Decoy', 'Port 23/tcp (Internal 12023)', 'network-wireless-symbolic'),
            ('ftp', 'Liquid Decoy: vsFTPd Server', 'Port 21/tcp (Internal 12021)', 'folder-remote-symbolic'),
            ('smtp', 'Liquid Decoy: Postfix Mail Gateway', 'Port 25/tcp (Internal 12025)', 'mail-send-symbolic'),
            ('vnc', 'Liquid Decoy: VNC Desktop Server', 'Port 5900/tcp (Internal 12590)', 'display-symbolic'),
            ('rdp', 'Liquid Decoy: Windows RDP Console', 'Port 3389/tcp (Internal 12389)', 'computer-symbolic'),
            ('mysql', 'MySQL Database Decoy', 'Port 3306/tcp (Internal 12306)', 'network-server-symbolic'),
            ('redis', 'Redis Cache Decoy', 'Port 6379/tcp (Internal 12379)', 'network-server-symbolic'),
            ('tarpit', 'Sticky TCP Tarpit Sinkhole', 'Port 8888/tcp (Throttles scanners)', 'security-low-symbolic'),
        ]

        self._decoy_switches = {}
        for key, name, sub, icon_name in decoy_meta:
            row = Adw.ActionRow(title=name, subtitle=sub)
            img = Gtk.Image.new_from_icon_name(icon_name)
            img.set_pixel_size(20)
            row.add_prefix(img)

            sw = Gtk.Switch()
            sw.set_valign(Gtk.Align.CENTER)
            sw_active = self.engine.is_decoy_enabled(key) if self.engine else False
            sw.set_active(sw_active)
            sw.connect("state-set", lambda s, state, k=key: self._on_decoy_toggle(k, state))
            row.add_suffix(sw)
            self._decoy_switches[key] = sw
            decoys_group.add(row)

        box.append(decoys_group)

        # ── 4. Staged Canary Vault Group ────────────────────────────
        vault_group = Adw.PreferencesGroup(
            title="Staged Encrypted Canary Files",
            description="Realistic encrypted assets staged on disk. Exfiltration is throttled to ~40 KB/s."
        )

        self.vault_listbox = Gtk.ListBox()
        self.vault_listbox.set_css_classes(["boxed-list"])
        self.vault_listbox.set_selection_mode(Gtk.SelectionMode.NONE)
        vault_group.add(self.vault_listbox)
        box.append(vault_group)

        # ── 5. Live Intrusion Stream & Captured Credentials ─────────
        events_group = Adw.PreferencesGroup(
            title="Live Intrusion & Canary Access Feed",
            description="Real-time incident stream from honeypot traps and decoy interactions"
        )
        self.incidents_listbox = Gtk.ListBox()
        self.incidents_listbox.set_css_classes(["boxed-list"])
        self.incidents_listbox.set_selection_mode(Gtk.SelectionMode.NONE)
        events_group.add(self.incidents_listbox)
        box.append(events_group)

        # ── 6. Active Quarantine Group ──────────────────────────────
        quarantine_group = Adw.PreferencesGroup(
            title="Quarantined / Auto-Banned Hostile IPs",
            description="Aggressive hosts isolated automatically across all firewall zones"
        )
        self.banned_listbox = Gtk.ListBox()
        self.banned_listbox.set_css_classes(["boxed-list"])
        self.banned_listbox.set_selection_mode(Gtk.SelectionMode.NONE)
        quarantine_group.add(self.banned_listbox)
        box.append(quarantine_group)

        self.refresh()

    def _create_stat_card(self, title, initial_val, icon_name):
        return _build_stat_card(title, initial_val, icon_name, value_key='label')

    def _on_master_toggle(self, switch, state):
        if getattr(self, '_refreshing', False) or not self.engine:
            return False
        if state:
            self.engine.start(apply_kernel_redirection=True)
            self.app.profiles.update_settings({"honeypot_enabled": True})
            self.win._show_toast("🛡️ Honeypot & Deception Engine armed")
            self.status_icon.set_from_icon_name("security-high-symbolic")
        else:
            self.engine.stop(teardown_kernel_redirection=True)
            self.app.profiles.update_settings({"honeypot_enabled": False})
            self.win._show_toast("Honeypot & Deception Engine deactivated")
            self.status_icon.set_from_icon_name("security-low-symbolic")
        self.refresh()
        return False

    def _on_decoy_toggle(self, key, state):
        if getattr(self, '_refreshing', False):
            return False
        if self.engine:
            self.engine.set_decoy_enabled(key, state)
            self.win._show_toast(f"Decoy [{key.upper()}] {'enabled' if state else 'disabled'}")
        return False

    def _on_deflator_toggle(self, switch, state):
        if getattr(self, '_refreshing', False):
            return False
        if self.engine:
            self.engine.deflator_enabled = state
            http_decoy = self.engine.decoys.get('http')
            if http_decoy:
                http_decoy.deflator_enabled = state
            self.app.profiles.update_settings({"honeypot_deflator_enabled": state})
            self.win._show_toast(f"Scanner Deflator Bomb {'armed' if state else 'disarmed'}")
        return False

    def _on_morph_changed(self, dropdown, param):
        if getattr(self, '_refreshing', False) or not self.engine:
            return
        idx = dropdown.get_selected()
        modes = ['polymorphic', 'fedora', 'windows_server', 'freebsd', 'cisco']
        mode = modes[idx] if idx < len(modes) else 'polymorphic'
        self.engine.morpher.mode = mode
        self.app.profiles.update_settings({"honeypot_morph_mode": mode})
        self.win._show_toast(f"OS Persona morphed to: {mode.replace('_', ' ').title()}")

    def refresh(self):
        if not self.engine:
            return

        status = self.engine.get_status()
        metrics = status.get('metrics', {})

        self.card_hits['label'].set_text(str(metrics.get('hits_24h', 0)))
        self.card_attackers['label'].set_text(str(metrics.get('unique_attackers', 0)))
        self.card_canary['label'].set_text(str(metrics.get('canary_downloads', 0)))
        self.card_banned['label'].set_text(str(status.get('banned_hosts_count', 0)))

        is_running = status.get('running', False)
        redir_active = bool(status.get('redirection_active', False))
        modes = ['polymorphic', 'fedora', 'windows_server', 'freebsd', 'cisco']
        cur_mode = status.get('morph_mode', 'polymorphic')
        self._refreshing = True
        try:
            if self.sw_master.get_active() != is_running:
                self.sw_master.set_active(is_running)
            defl_en = bool(status.get('deflator_enabled', True))
            if self.sw_deflator.get_active() != defl_en:
                self.sw_deflator.set_active(defl_en)
            if cur_mode in modes:
                m_idx = modes.index(cur_mode)
                if self.combo_morph.get_selected() != m_idx:
                    self.combo_morph.set_selected(m_idx)
            for k, sw in self._decoy_switches.items():
                want = self.engine.is_decoy_enabled(k)
                if sw.get_active() != want:
                    sw.set_active(want)
        finally:
            self._refreshing = False
        self.status_icon.set_from_icon_name("security-high-symbolic" if is_running else "security-low-symbolic")
        if hasattr(self, 'btn_arm_redir'):
            self.btn_arm_redir.set_visible(is_running and not redir_active)
        if is_running:
            redir_lbl = "Kernel Port Redirection Active" if redir_active else "Local Decoy Ports Only (12000–12590)"
            self.banner_card.set_subtitle(f"{len(status.get('active_decoys', []))} decoys listening • {redir_lbl}")
        else:
            self.banner_card.set_subtitle("Traps network reconnaissance, exposes staged canary files &amp; auto-isolates threats")

        # Refresh Staged Canary Files only when changed
        staged_files = status.get('staged_files', [])
        vault_sig = tuple((f['filename'], f['size_formatted']) for f in staged_files)
        if vault_sig != getattr(self, '_last_vault_sig', None):
            self._last_vault_sig = vault_sig
            _clear_listbox(self.vault_listbox)
            for f in staged_files:
                safe_fn = GLib.markup_escape_text(str(f['filename']))
                safe_desc = GLib.markup_escape_text(str(f['description']))
                safe_sz = GLib.markup_escape_text(str(f['size_formatted']))
                row = Adw.ActionRow(title=safe_fn, subtitle=f"{safe_desc} • {safe_sz}")
                icon = Gtk.Image.new_from_icon_name("folder-remote-symbolic")
                row.add_prefix(icon)

                badge = Gtk.Label(label="Throttled @ 40KB/s")
                badge.set_css_classes(["status-good"])
                row.add_suffix(badge)
                self.vault_listbox.append(row)

        # Refresh Live Incidents only when changed
        incidents = self.engine.telemetry.get_recent_incidents(12)
        inc_sig = tuple((i.get('timestamp'), i.get('source_ip'), i.get('threat_score')) for i in incidents)
        if inc_sig != getattr(self, '_last_inc_sig', None):
            self._last_inc_sig = inc_sig
            _clear_listbox(self.incidents_listbox)
            if not incidents:
                empty_row = Adw.ActionRow(title="No intrusive probes detected yet", subtitle="System is quiet and deceptive traps are armed")
                self.incidents_listbox.append(empty_row)
            else:
                for inc in incidents:
                    ip = str(inc.get('source_ip', 'unknown'))
                    decoy = str(inc.get('decoy_name', 'decoy'))
                    details = str(inc.get('details', ''))
                    score = inc.get('threat_score', 0)
                    t_str = str(inc.get('timestamp', ''))[11:19]

                    row = Adw.ActionRow(
                        title=f"[{GLib.markup_escape_text(t_str)}] {GLib.markup_escape_text(ip)} → {GLib.markup_escape_text(decoy)}",
                        subtitle=f"{GLib.markup_escape_text(details)} (Score: {score})"
                    )
                    threshold = getattr(self.engine.quarantine, 'ban_threshold', 75)
                    img = Gtk.Image.new_from_icon_name("security-low-symbolic" if score < threshold else "dialog-error-symbolic")
                    row.add_prefix(img)

                    btn_ban = Gtk.Button(label="Ban Host")
                    btn_ban.set_valign(Gtk.Align.CENTER)
                    btn_ban.set_css_classes(["destructive-action"])
                    btn_ban.connect("clicked", lambda b, target_ip=ip: self._ban_host_manually(target_ip))
                    row.add_suffix(btn_ban)

                    self.incidents_listbox.append(row)

        # Refresh Banned Hosts only when changed
        banned_hosts = status.get('banned_hosts', [])
        ban_sig = tuple(banned_hosts)
        if ban_sig != getattr(self, '_last_ban_sig', None):
            self._last_ban_sig = ban_sig
            _clear_listbox(self.banned_listbox)
            if not banned_hosts:
                empty_row = Adw.ActionRow(title="No quarantined hosts", subtitle="Automated perimeter isolation is standing by")
                self.banned_listbox.append(empty_row)
            else:
                for ip in banned_hosts:
                    row = Adw.ActionRow(
                        title=f"Quarantined Attacker: {GLib.markup_escape_text(str(ip))}",
                        subtitle="All ingress and egress traffic blocked via kernel drop table"
                    )
                    img = Gtk.Image.new_from_icon_name("action-unavailable-symbolic")
                    row.add_prefix(img)

                    btn_unban = Gtk.Button(label="Release")
                    btn_unban.set_valign(Gtk.Align.CENTER)
                    btn_unban.connect("clicked", lambda b, target_ip=ip: self._unban_host_manually(target_ip))
                    row.add_suffix(btn_unban)
                    self.banned_listbox.append(row)

    def _on_arm_redirection(self, btn):
        if not self.engine:
            return
        self.win._show_toast("Arming kernel port redirection for active decoys...")
        def worker():
            target_zone = self.app.core.get_default_zone()
            configs = [
                {'external_port': d.external_port, 'internal_port': d.internal_port, 'proto': 'tcp'}
                for k, d in self.engine.decoys.items() if self.engine.is_decoy_enabled(k)
            ]
            ok, msg = self.engine.arbiter.activate_redirections(configs, target_zone)
            if ok:
                self.engine._redirection_active = True
                self.engine._redirection_zone = target_zone
            def done():
                self.win._show_toast("Kernel decoy port redirection armed" if ok else f"Port redirection failed: {msg}")
                self.refresh()
                return False
            GLib.idle_add(done)
        threading.Thread(target=worker, daemon=True, name="hp-arm-redir").start()

    def _ban_host_manually(self, ip):
        if not self.engine:
            return
        self.win._show_toast(f"Isolating {ip}...")
        def worker():
            ok = self.engine.quarantine.isolate_host(ip, reason="Manual operator quarantine from Deception Center")
            def done():
                if ok:
                    self.win._show_toast(f"Host {ip} isolated across all zones")
                else:
                    self.win._show_toast(f"Failed to isolate {ip}")
                self.refresh()
                return False
            GLib.idle_add(done)
        threading.Thread(target=worker, daemon=True, name="hp-ban").start()

    def _unban_host_manually(self, ip):
        if not self.engine:
            return
        self.win._show_toast(f"Releasing {ip}...")
        def worker():
            ok = self.engine.quarantine.release_host(ip)
            def done():
                if ok:
                    self.win._show_toast(f"Host {ip} released from quarantine")
                else:
                    self.win._show_toast(f"Failed to release {ip}")
                self.refresh()
                return False
            GLib.idle_add(done)
        threading.Thread(target=worker, daemon=True, name="hp-unban").start()


# =====================================================================
#  4C. LINEAGEGUARD & EPHEMERAL LEASES PAGE
# =====================================================================

class LineagePage(Gtk.ScrolledWindow):
    def __init__(self, main_win):
        super().__init__(vexpand=True, hexpand=True)
        self.win = main_win
        self.app = main_win.app

        clamp = Adw.Clamp(maximum_size=950, tightening_threshold=650)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=20)
        box.set_margin_top(20)
        box.set_margin_bottom(30)
        box.set_margin_start(20)
        box.set_margin_end(20)
        clamp.set_child(box)
        self.set_child(clamp)

        # ── 1. Banner Card ──────────────────────────────────────────
        self.banner_group = Adw.PreferencesGroup()
        self.banner_card = Adw.ActionRow()
        self.banner_card.set_title("LineageGuard &amp; Process Provenance")
        self.banner_card.set_subtitle("Authenticates process execution trees, micro-freezes process groups &amp; reaps self-destructing leases")
        self.status_icon = Gtk.Image.new_from_icon_name("system-run-symbolic")
        self.status_icon.set_pixel_size(32)
        self.banner_card.add_prefix(self.status_icon)

        self.sw_lineage = Gtk.Switch()
        self.sw_lineage.set_valign(Gtk.Align.CENTER)
        self.sw_lineage.set_active(self.app.profiles.get_setting("lineage_guard_enabled", True))
        self.sw_lineage.connect("state-set", lambda s, state: self._toggle_lineage_guard(state))
        self.banner_card.add_suffix(self.sw_lineage)
        self.banner_group.add(self.banner_card)
        box.append(self.banner_group)

        # ── 2. Active Ephemeral Leases Group ────────────────────────
        leases_group = Adw.PreferencesGroup(
            title="Active Ephemeral Network Leases",
            description="Time-bounded authorizations. Rules self-destruct and sockets are severed upon expiration."
        )

        self.leases_listbox = Gtk.ListBox()
        self.leases_listbox.set_css_classes(["boxed-list"])
        self.leases_listbox.set_selection_mode(Gtk.SelectionMode.NONE)
        leases_group.add(self.leases_listbox)
        box.append(leases_group)

        # ── 3. DevGuard Supply-Chain Policy ─────────────────────────
        dev_group = Adw.PreferencesGroup(
            title="Supply-Chain & Micro-Freezing Policy",
            description="Prevents package managers (npm, pip, cargo) and extensions from executing unsanctioned network tools"
        )

        row_freeze = Adw.ActionRow(
            title="Process Group Kernel Micro-Freezing",
            subtitle="Atomically freezes the entire process group (SIGSTOP) when an unsanctioned lineage attempts network access"
        )
        row_freeze.add_prefix(Gtk.Image.new_from_icon_name("action-unavailable-symbolic"))
        self.sw_freeze = Gtk.Switch()
        self.sw_freeze.set_valign(Gtk.Align.CENTER)
        self.sw_freeze.set_active(self.app.profiles.get_setting("lineage_freeze_enabled", True))
        self.sw_freeze.connect("state-set", lambda s, state: self._toggle_freeze_guard(state))
        row_freeze.add_suffix(self.sw_freeze)
        dev_group.add(row_freeze)

        row_lease_preset = Adw.ActionRow(
            title="Default Ephemeral Lease Duration",
            subtitle="Option 2: 15-Minute primary preset for build scripts and developer workflows"
        )
        row_lease_preset.add_prefix(Gtk.Image.new_from_icon_name("alarm-symbolic"))
        self.combo_lease = Gtk.DropDown.new_from_strings([
            "Option 1: 5 Minutes (Fast Probe)",
            "Option 2: 15 Minutes (Build & Test - Primary)",
            "Option 3: 1 Hour (Extended Task)",
            "Option 4: Process Lifetime (Until PID Exits)"
        ])
        self.combo_lease.set_valign(Gtk.Align.CENTER)
        saved_preset = self.app.profiles.get_setting("lineage_lease_preset", 1)
        self.combo_lease.set_selected(saved_preset if 0 <= saved_preset <= 3 else 1)
        self.combo_lease.connect("notify::selected-item", lambda d, p: self._on_lease_preset_changed(d))
        row_lease_preset.add_suffix(self.combo_lease)
        dev_group.add(row_lease_preset)

        box.append(dev_group)

        # ── 4. Live Process Ancestry Inspector ──────────────────────
        inspect_group = Adw.PreferencesGroup(
            title="Live Process Lineage Inspector",
            description="Reconstructs the full parent-to-child cryptographic execution hierarchy"
        )
        self.lineage_tree_listbox = Gtk.ListBox()
        self.lineage_tree_listbox.set_css_classes(["boxed-list"])
        self.lineage_tree_listbox.set_selection_mode(Gtk.SelectionMode.NONE)

        btn_inspect = Gtk.Button(label="Inspect Active Shell Tree")
        btn_inspect.set_valign(Gtk.Align.CENTER)
        btn_inspect.set_css_classes(["suggested-action"])
        btn_inspect.connect("clicked", lambda b: self._inspect_current_shell())

        row_inspect = Adw.ActionRow(
            title="Audit Interactive Shell Ancestry",
            subtitle="Analyze current process tree and signature hash"
        )
        row_inspect.add_prefix(Gtk.Image.new_from_icon_name("utilities-terminal-symbolic"))
        row_inspect.add_suffix(btn_inspect)
        inspect_group.add(row_inspect)
        inspect_group.add(self.lineage_tree_listbox)
        box.append(inspect_group)

        # ── 5. Frozen Process Groups (Micro-Freezer) ─────────────────
        frozen_group = Adw.PreferencesGroup(
            title="Suspended Process Groups (Kernel Micro-Freezer)",
            description="Process groups suspended via SIGSTOP pending operator triage"
        )
        self.frozen_listbox = Gtk.ListBox()
        self.frozen_listbox.set_css_classes(["boxed-list"])
        self.frozen_listbox.set_selection_mode(Gtk.SelectionMode.NONE)
        frozen_group.add(self.frozen_listbox)
        box.append(frozen_group)

        # ── 6. Approved Lineage Signatures ──────────────────────────
        trusted_group = Adw.PreferencesGroup(
            title="Approved Lineage Signatures",
            description="Cryptographically whitelisted process execution trees"
        )
        self.trusted_listbox = Gtk.ListBox()
        self.trusted_listbox.set_css_classes(["boxed-list"])
        self.trusted_listbox.set_selection_mode(Gtk.SelectionMode.NONE)
        trusted_group.add(self.trusted_listbox)
        box.append(trusted_group)

        self.refresh()

    def _toggle_lineage_guard(self, state):
        if getattr(self, '_refreshing', False):
            return False
        self.app.profiles.update_settings({"lineage_guard_enabled": state})
        if getattr(self.app, 'lineage_enforcer', None):
            self.app.lineage_enforcer.enabled = state
        self.win._show_toast(f"LineageGuard {'enabled' if state else 'disabled'}")
        return False

    def _toggle_freeze_guard(self, state):
        if getattr(self, '_refreshing', False):
            return False
        self.app.profiles.update_settings({"lineage_freeze_enabled": state})
        if getattr(self.app, 'lineage_enforcer', None):
            self.app.lineage_enforcer.freeze_enabled = state
        return False

    def _on_lease_preset_changed(self, dropdown):
        if getattr(self, '_refreshing', False):
            return
        self.app.profiles.update_settings({"lineage_lease_preset": int(dropdown.get_selected())})

    def _inspect_current_shell(self):
        while True:
            row = self.lineage_tree_listbox.get_row_at_index(0)
            if not row:
                break
            self.lineage_tree_listbox.remove(row)

        resolver = getattr(self.app, 'lineage_resolver', None)
        if not resolver:
            return

        tree = resolver.resolve_tree(os.getpid())
        if not tree:
            empty = Adw.ActionRow(title="Could not resolve current process tree")
            self.lineage_tree_listbox.append(empty)
            return

        header = Adw.ActionRow(
            title=f"Lineage Fingerprint: {GLib.markup_escape_text(tree.signature_hash[:16])}...",
            subtitle=f"Full Ancestry Chain: {GLib.markup_escape_text(tree.summary)}"
        )
        header.add_prefix(Gtk.Image.new_from_icon_name("security-high-symbolic"))
        self.lineage_tree_listbox.append(header)

        for idx, node in enumerate(reversed(tree.nodes)):
            safe_name = GLib.markup_escape_text(node.name)
            safe_exe = GLib.markup_escape_text(node.exe_path)
            safe_cmd = GLib.markup_escape_text(' '.join(node.cmdline[:3]))
            row = Adw.ActionRow(
                title=f"{'└─ ' if idx > 0 else ''}{safe_name} (PID: {node.pid}, PGID: {node.pgid})",
                subtitle=f"{safe_exe} • {safe_cmd}"
            )
            icon = Gtk.Image.new_from_icon_name("system-run-symbolic")
            row.add_prefix(icon)
            self.lineage_tree_listbox.append(row)

    def refresh(self):
        self._refreshing = True
        try:
            lg_en = self.app.profiles.get_setting("lineage_guard_enabled", True)
            lf_en = self.app.profiles.get_setting("lineage_freeze_enabled", True)
            lp_idx = self.app.profiles.get_setting("lineage_lease_preset", 1)
            if self.sw_lineage.get_active() != lg_en:
                self.sw_lineage.set_active(lg_en)
            if self.sw_freeze.get_active() != lf_en:
                self.sw_freeze.set_active(lf_en)
            if 0 <= lp_idx <= 3 and self.combo_lease.get_selected() != lp_idx:
                self.combo_lease.set_selected(lp_idx)
        finally:
            self._refreshing = False

        # Refresh Active Leases only when changed
        lease_mgr = getattr(self.app, 'ephemeral_leases', None)
        leases = lease_mgr.get_active_leases() if lease_mgr else []
        lease_sig = tuple((l['lease_id'], l['remaining_formatted']) for l in leases)
        if lease_sig != getattr(self, '_last_lease_sig', None):
            self._last_lease_sig = lease_sig
            _clear_listbox(self.leases_listbox)
            if not leases:
                empty = Adw.ActionRow(
                    title="No active ephemeral leases",
                    subtitle="Time-bounded network authorizations will appear here with live countdown meters"
                )
                self.leases_listbox.append(empty)
            else:
                for lease in leases:
                    safe_sum = GLib.markup_escape_text(str(lease['summary']))
                    safe_ip = GLib.markup_escape_text(str(lease['target_ip']))
                    safe_rem = GLib.markup_escape_text(str(lease['remaining_formatted']))
                    safe_zone = GLib.markup_escape_text(str(lease['zone']))
                    row = Adw.ActionRow(
                        title=f"Lease {GLib.markup_escape_text(lease['lease_id'])}: {safe_ip}:{lease['target_port']} ({safe_sum})",
                        subtitle=f"Remaining: {safe_rem} • Zone: {safe_zone}"
                    )
                    icon = Gtk.Image.new_from_icon_name("alarm-symbolic")
                    row.add_prefix(icon)

                    btn_revoke = Gtk.Button(label="Revoke Lease")
                    btn_revoke.set_valign(Gtk.Align.CENTER)
                    btn_revoke.set_css_classes(["destructive-action"])
                    btn_revoke.connect("clicked", lambda b, lid=lease['lease_id']: self._revoke_lease(lid))
                    row.add_suffix(btn_revoke)

                    self.leases_listbox.append(row)

        # Refresh Frozen Process Groups only when changed
        freezer = getattr(self.app, 'process_freezer', None)
        frozen_groups = freezer.get_frozen_groups() if freezer else []
        frozen_sig = tuple(fg['pgid'] for fg in frozen_groups)
        if frozen_sig != getattr(self, '_last_frozen_sig', None):
            self._last_frozen_sig = frozen_sig
            _clear_listbox(self.frozen_listbox)
            if not frozen_groups:
                self.frozen_listbox.append(Adw.ActionRow(
                    title="No frozen process groups",
                    subtitle="Suspended anomalous process trees will appear here for resume or termination"
                ))
            else:
                for fg in frozen_groups:
                    pgid = fg['pgid']
                    meta = fg.get('metadata', {})
                    pname = GLib.markup_escape_text(str(meta.get('process_name', f'PID {fg["root_pid"]}')))
                    anom = GLib.markup_escape_text(str(meta.get('anomaly_type', 'FROZEN')))
                    dest = GLib.markup_escape_text(f"{meta.get('remote_ip', '?')}:{meta.get('remote_port', '?')}")
                    row = Adw.ActionRow(
                        title=f"PGID {pgid}: {pname} [{anom}]",
                        subtitle=f"Destination: {dest}"
                    )
                    btn_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
                    btn_box.set_valign(Gtk.Align.CENTER)
                    btn_res = Gtk.Button(label="Resume")
                    btn_res.connect("clicked", lambda b, p=pgid: self._resume_frozen(p))
                    btn_kill = Gtk.Button(label="Kill")
                    btn_kill.set_css_classes(["destructive-action"])
                    btn_kill.connect("clicked", lambda b, p=pgid: self._kill_frozen(p))
                    btn_box.append(btn_res)
                    btn_box.append(btn_kill)
                    row.add_suffix(btn_box)
                    self.frozen_listbox.append(row)

        # Refresh Trusted Lineages only when changed
        policy = getattr(self.app, 'lineage_policy', None)
        trusted = policy.get_trusted_lineages() if policy else []
        trust_sig = tuple(item['signature_hash'] for item in trusted)
        if trust_sig != getattr(self, '_last_trust_sig', None):
            self._last_trust_sig = trust_sig
            _clear_listbox(self.trusted_listbox)
            if not trusted:
                empty = Adw.ActionRow(
                    title="No whitelisted lineage signatures",
                    subtitle="Approved ancestry trees will be listed here"
                )
                self.trusted_listbox.append(empty)
            else:
                for item in trusted:
                    row = Adw.ActionRow(
                        title=f"Sig: {GLib.markup_escape_text(item['signature_hash'][:16])}...",
                        subtitle=GLib.markup_escape_text(str(item.get('summary', 'Approved Process Lineage')))
                    )
                    icon = Gtk.Image.new_from_icon_name("emblem-ok-symbolic")
                    row.add_prefix(icon)

                    btn_del = Gtk.Button(label="Revoke")
                    btn_del.set_valign(Gtk.Align.CENTER)
                    btn_del.connect("clicked", lambda b, sh=item['signature_hash']: self._revoke_trusted_lineage(sh))
                    row.add_suffix(btn_del)

                    self.trusted_listbox.append(row)

    def _resume_frozen(self, pgid: int):
        freezer = getattr(self.app, 'process_freezer', None)
        if freezer and freezer.resume_process_group(pgid):
            self.app.fw_logger.log_event("config_changed", "info", f"Resumed frozen process group PGID {pgid}")
            self.win._show_toast(f"Resumed process group {pgid}")
            self.refresh()

    def _kill_frozen(self, pgid: int):
        freezer = getattr(self.app, 'process_freezer', None)
        if freezer and freezer.terminate_process_group(pgid):
            self.app.fw_logger.log_event("connection_alert", "warning", f"Terminated frozen process group PGID {pgid}")
            self.win._show_toast(f"Terminated process group {pgid}")
            self.refresh()

    def _revoke_lease(self, lease_id):
        lease_mgr = getattr(self.app, 'ephemeral_leases', None)
        if not lease_mgr:
            return
        def worker():
            lease_mgr.revoke_lease(lease_id)
            def done():
                self.win._show_toast(f"Lease {lease_id} revoked and sockets severed")
                self.refresh()
                return False
            GLib.idle_add(done)
        threading.Thread(target=worker, daemon=True, name="revoke-lease").start()

    def _revoke_trusted_lineage(self, sig_hash):
        policy = getattr(self.app, 'lineage_policy', None)
        if policy:
            policy.revoke_lineage(sig_hash)
            self.win._show_toast("Lineage trust signature revoked")
            self.refresh()


# =====================================================================
#  4D. PHOTONIC MTP ENGINE PAGE
# =====================================================================

class PhotonicPage(Gtk.ScrolledWindow):
    """Micro-Transfer Photonic (MTP) Coupons, Coherence Guard, Phase-Lock & WDM Lanes."""

    def __init__(self, main_win):
        super().__init__(vexpand=True, hexpand=True)
        self.win = main_win
        self.app = main_win.app
        self.engine = getattr(self.app, 'photonic', None)
        self._refreshing = False
        self._toggling_coupons = set()
        self._toggling_wdm = False
        self._toggling_phaselock = False
        self._toggling_coherence = False
        self._coupon_widgets = {}
        self._last_sub_sig = None
        self._last_coupon_sig = None
        self._last_lane_sig = None
        self._last_alert_sig = None

        clamp = Adw.Clamp(maximum_size=950, tightening_threshold=650)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=20)
        box.set_margin_top(20)
        box.set_margin_bottom(30)
        box.set_margin_start(20)
        box.set_margin_end(20)
        clamp.set_child(box)
        self.set_child(clamp)

        # ── 1. Banner Card ──────────────────────────────────────────
        banner_group = Adw.PreferencesGroup()
        self.banner_card = Adw.ActionRow(
            title="Photonic MTP Security Fabric",
            subtitle="Atomic micro-transfer policy coupons, link-layer optical tap sensing &amp; HMAC Phase-Lock"
        )
        self.status_icon = Gtk.Image.new_from_icon_name("network-wired-symbolic")
        self.status_icon.set_pixel_size(32)
        self.banner_card.add_prefix(self.status_icon)

        self.sw_coherence = Gtk.Switch()
        self.sw_coherence.set_valign(Gtk.Align.CENTER)
        self.sw_coherence.set_tooltip_text("Enable continuous Optical Coherence & Tap Guard sensing")
        self.sw_coherence.set_active(self.engine.coherence_enabled if self.engine else True)
        self.sw_coherence.connect("state-set", self._on_coherence_toggle)
        self.banner_card.add_suffix(self.sw_coherence)
        banner_group.add(self.banner_card)
        box.append(banner_group)

        # ── 2. Statistics Grid ──────────────────────────────────────
        stats_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        stats_box.set_homogeneous(True)

        self.card_coherence = _build_stat_card("Optical Coherence", "100.0%", "security-high-symbolic", value_key='label')
        self.card_coupons = _build_stat_card("Bonded Coupons", "0 / 4", "emblem-synchronizing-symbolic", value_key='label')
        self.card_phaselock = _build_stat_card("Phase-Lock Gate", "Standby", "channel-secure-symbolic", value_key='label')
        self.card_wdm = _build_stat_card("WDM Spectral", "Passive", "network-transmit-receive-symbolic", value_key='label')

        stats_box.append(self.card_coherence['box'])
        stats_box.append(self.card_coupons['box'])
        stats_box.append(self.card_phaselock['box'])
        stats_box.append(self.card_wdm['box'])
        box.append(stats_box)

        # ── 3. MTP Micro-Transfer Policy Coupons ────────────────────
        coupon_group = Adw.PreferencesGroup(
            title="MTP Micro-Transfer Policy Coupons",
            description="Alignment-checked, SHA-256 stamped security coupons bonded directly to Linux interface substrates"
        )

        row_sub = Adw.ActionRow(
            title="Target Interface Substrate",
            subtitle="Choose the Linux interface to align and bond transferred coupons (Auto picks VPN tunnel for Path Lock)"
        )
        row_sub.add_prefix(Gtk.Image.new_from_icon_name("network-workgroup-symbolic"))
        self.substrate_choices = ["Auto / All Interfaces"]
        if self.engine:
            self.substrate_choices.extend(self.engine.coupons.list_available_interfaces())
        self.combo_substrate = Gtk.DropDown.new_from_strings(self.substrate_choices)
        self.combo_substrate.set_valign(Gtk.Align.CENTER)
        row_sub.add_suffix(self.combo_substrate)
        coupon_group.add(row_sub)

        self.coupons_listbox = Gtk.ListBox()
        self.coupons_listbox.set_css_classes(["boxed-list"])
        self.coupons_listbox.set_selection_mode(Gtk.SelectionMode.NONE)
        coupon_group.add(self.coupons_listbox)
        box.append(coupon_group)

        # ── 4. Photonic Phase-Lock (Moving-Target Port Hopping) ─────
        pl_group = Adw.PreferencesGroup(
            title="Photonic Phase-Lock (Moving-Target Port-Hopping)",
            description="Time-synchronized HMAC-SHA256 single-packet UDP knock gate that rotates listening ports every epoch"
        )

        self.row_pl_status = Adw.ActionRow(
            title="Phase-Lock Dynamic Wavelength Gate",
            subtitle="Standby — toggle to start unprivileged rotating UDP listener"
        )
        self.row_pl_status.add_prefix(Gtk.Image.new_from_icon_name("channel-secure-symbolic"))

        btn_test_knock = Gtk.Button(label="Test Self-Knock")
        btn_test_knock.set_valign(Gtk.Align.CENTER)
        btn_test_knock.connect("clicked", lambda b: self._on_test_knock())
        self.row_pl_status.add_suffix(btn_test_knock)

        btn_rotate_seed = Gtk.Button(label="Rotate Seed")
        btn_rotate_seed.set_valign(Gtk.Align.CENTER)
        btn_rotate_seed.connect("clicked", lambda b: self._on_rotate_seed())
        self.row_pl_status.add_suffix(btn_rotate_seed)

        self.sw_phaselock = Gtk.Switch()
        self.sw_phaselock.set_valign(Gtk.Align.CENTER)
        self.sw_phaselock.set_active(self.engine.phaselock.is_running() if self.engine else False)
        self.sw_phaselock.connect("state-set", self._on_phaselock_toggle)
        self.row_pl_status.add_suffix(self.sw_phaselock)
        pl_group.add(self.row_pl_status)

        row_pl_cfg = Adw.ActionRow(
            title="Protected Service Ports &amp; Epoch Rotation",
            subtitle="Comma-separated TCP/UDP service ports eligible for Phase-Lock ephemeral leases"
        )
        cfg_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        cfg_box.set_valign(Gtk.Align.CENTER)

        cur_ports = self.app.profiles.get_setting("photonic_phaselock_ports", [22, 9090])
        self.entry_pl_ports = Gtk.Entry(text=",".join(str(p) for p in cur_ports))
        self.entry_pl_ports.set_width_chars(12)
        cfg_box.append(self.entry_pl_ports)

        self._epoch_values = [15, 30, 60, 120]
        self.combo_epoch = Gtk.DropDown.new_from_strings(["15s Epoch", "30s Epoch", "60s Epoch", "120s Epoch"])
        cur_ep = int(self.app.profiles.get_setting("photonic_phaselock_epoch_sec", 30) or 30)
        self.combo_epoch.set_selected(self._epoch_values.index(cur_ep) if cur_ep in self._epoch_values else 1)
        cfg_box.append(self.combo_epoch)

        btn_apply_pl = Gtk.Button(label="Apply")
        btn_apply_pl.set_css_classes(["suggested-action"])
        btn_apply_pl.connect("clicked", lambda b: self._on_apply_phaselock_cfg())
        cfg_box.append(btn_apply_pl)

        btn_cli_pl = Gtk.Button(label="Knock CLI")
        btn_cli_pl.connect("clicked", lambda b: self._show_knock_cli_dialog())
        cfg_box.append(btn_cli_pl)

        row_pl_cfg.add_suffix(cfg_box)
        pl_group.add(row_pl_cfg)
        box.append(pl_group)

        # ── 5. WDM Spectral Lanes & Dark Refraction ─────────────────
        wdm_group = Adw.PreferencesGroup(
            title="WDM Spectral Lanes & Dark Refraction",
            description="Classifies traffic across λ0–λ3 optical lanes in kernel nftables (inet vfw_photon_mtp)"
        )

        row_wdm_ctrl = Adw.ActionRow(
            title="Enforce Kernel WDM Spectral Table",
            subtitle="Marks λ0–λ3 flows in nftables and drops λ3 Dark-Sinkhole peers"
        )
        row_wdm_ctrl.add_prefix(Gtk.Image.new_from_icon_name("view-grid-symbolic"))

        btn_refract = Gtk.Button(label="+ Refract IP to λ3")
        btn_refract.set_valign(Gtk.Align.CENTER)
        btn_refract.set_css_classes(["destructive-action"])
        btn_refract.connect("clicked", lambda b: self._dialog_refract_ip())
        row_wdm_ctrl.add_suffix(btn_refract)

        self.sw_wdm = Gtk.Switch()
        self.sw_wdm.set_valign(Gtk.Align.CENTER)
        self.sw_wdm.set_active(self.engine.wdm.enabled if self.engine else False)
        self.sw_wdm.connect("state-set", self._on_wdm_toggle)
        row_wdm_ctrl.add_suffix(self.sw_wdm)
        wdm_group.add(row_wdm_ctrl)

        self.lanes_listbox = Gtk.ListBox()
        self.lanes_listbox.set_css_classes(["boxed-list"])
        self.lanes_listbox.set_selection_mode(Gtk.SelectionMode.NONE)
        wdm_group.add(self.lanes_listbox)
        box.append(wdm_group)

        # ── 6. Interface Optical Coherence & Tap Guard ──────────────
        coh_group = Adw.PreferencesGroup(
            title="Interface Substrates & Optical Tap Guard",
            description="Real-time kernel link telemetry: detects IFF_PROMISC packet taps, gateway MAC shifts, speed downgrades, and VPN tunnel eclipses"
        )
        self.substrates_listbox = Gtk.ListBox()
        self.substrates_listbox.set_css_classes(["boxed-list"])
        self.substrates_listbox.set_selection_mode(Gtk.SelectionMode.NONE)
        coh_group.add(self.substrates_listbox)
        box.append(coh_group)

        # ── 7. Photonic Anomaly & Tap Alert Feed ────────────────────
        alerts_group = Adw.PreferencesGroup(
            title="Photonic Tap & Tunnel Eclipse Alerts",
            description="Recent physical/link-layer coherence anomalies"
        )
        self.alerts_listbox = Gtk.ListBox()
        self.alerts_listbox.set_css_classes(["boxed-list"])
        self.alerts_listbox.set_selection_mode(Gtk.SelectionMode.NONE)
        alerts_group.add(self.alerts_listbox)
        box.append(alerts_group)

        self.refresh()

    def _selected_substrate(self) -> str:
        item = self.combo_substrate.get_selected_item()
        val = item.get_string() if item else ''
        if not val or val.startswith('Auto'):
            return ''
        return val

    def _set_switch_state(self, switch: Gtk.Switch, val: bool):
        self._refreshing = True
        try:
            switch.set_active(bool(val))
            switch.set_state(bool(val))
        finally:
            self._refreshing = False

    def _on_coherence_toggle(self, switch, state):
        if self._refreshing or not self.engine or self._toggling_coherence:
            return False
        target = bool(state)
        self._toggling_coherence = True
        self.engine.coherence_enabled = target
        self.app.profiles.update_settings({"photonic_coherence_enabled": target})
        self._set_switch_state(switch, target)
        self.win._show_toast(f"Optical Coherence Guard {'enabled' if target else 'paused'}")

        if target:
            def worker():
                try:
                    self.engine.sample_coherence()
                finally:
                    def done():
                        self._toggling_coherence = False
                        self.refresh()
                        return False
                    GLib.idle_add(done)

            threading.Thread(target=worker, daemon=True, name="photon-coherence-sample").start()
        else:
            self._toggling_coherence = False
            GLib.idle_add(lambda: (self.refresh(), False)[1])
        return True

    def _on_coupon_toggle(self, coupon_id: str, switch, state: bool):
        if self._refreshing or not self.engine or coupon_id in self._toggling_coupons:
            return False
        target = bool(state)
        self._toggling_coupons.add(coupon_id)
        switch.set_sensitive(False)
        substrate = self._selected_substrate()

        def worker():
            ok = False
            msg = "Unknown error"
            try:
                if target:
                    ok, msg = self.engine.stamp_coupon(coupon_id, substrate)
                else:
                    ok, msg = self.engine.peel_coupon(coupon_id)
            except Exception as e:
                ok, msg = False, str(e)

            def done():
                self._toggling_coupons.discard(coupon_id)
                actual = bool(coupon_id in self.engine.coupons.stamped)
                entry = self._coupon_widgets.get(coupon_id)
                target_sw = entry['switch'] if entry else switch
                target_sw.set_sensitive(True)
                self._set_switch_state(target_sw, actual)
                self.win._show_toast(msg if ok else f"MTP Coupon failed: {msg}")
                self._last_coupon_sig = None
                self.refresh()
                return False

            GLib.idle_add(done)

        threading.Thread(target=worker, daemon=True, name=f"mtp-{coupon_id}").start()
        return True

    def _on_phaselock_toggle(self, switch, state: bool):
        if self._refreshing or not self.engine or self._toggling_phaselock:
            return False
        target = bool(state)
        self._toggling_phaselock = True
        switch.set_sensitive(False)

        def worker():
            err = ""
            try:
                self.engine.set_phaselock_enabled(target)
                if target:
                    deadline = time.monotonic() + 1.0
                    while not self.engine.phaselock.get_status().get('bound_ports') and time.monotonic() < deadline:
                        time.sleep(0.05)
            except Exception as e:
                err = str(e)

            def done():
                self._toggling_phaselock = False
                switch.set_sensitive(True)
                actual = bool(self.engine.phaselock.is_running())
                self._set_switch_state(switch, actual)
                if err:
                    self.win._show_toast(f"Phase-Lock failed: {err}")
                elif target and not self.engine.phaselock.get_status().get('bound_ports'):
                    self.win._show_toast("Phase-Lock started (waiting to bind UDP wavelength port)")
                else:
                    self.win._show_toast(f"Photonic Phase-Lock {'armed' if actual else 'stopped'}")
                self.refresh()
                return False

            GLib.idle_add(done)

        threading.Thread(target=worker, daemon=True, name="phaselock-toggle").start()
        return True

    def _on_apply_phaselock_cfg(self):
        if not self.engine:
            return
        raw_ports = self.entry_pl_ports.get_text().strip()
        ports = []
        for tok in raw_ports.split(','):
            t = tok.strip()
            if t.isdigit() and 1 <= int(t) <= 65535:
                ports.append(int(t))
        if not ports:
            self.win._show_toast("Enter at least one valid port (1-65535)")
            return
        ep_idx = self.combo_epoch.get_selected()
        epoch_sec = self._epoch_values[ep_idx] if ep_idx < len(self._epoch_values) else 30
        self.engine.update_phaselock_config(epoch_sec=epoch_sec, protected_ports=ports)
        self.win._show_toast(f"Phase-Lock updated ({epoch_sec}s epoch, ports: {','.join(str(p) for p in ports)})")
        self.refresh()

    def _on_test_knock(self):
        if not self.engine:
            return
        def worker():
            ok, port_used, detail = self.engine.phaselock.test_self_knock()
            def done():
                if ok:
                    self.win._show_toast(f"✓ Phase-Lock ACK on UDP :{port_used} ({detail})")
                else:
                    self.win._show_toast(f"Phase-Lock test: {detail}")
                self.refresh()
                return False
            GLib.idle_add(done)
        threading.Thread(target=worker, daemon=True, name="pl-selftest").start()

    def _on_rotate_seed(self):
        if not self.engine:
            return
        self.engine.phaselock.rotate_seed()
        self.win._show_toast("Master Photonic Seed rotated (256-bit key refreshed)")
        self.refresh()

    def _show_knock_cli_dialog(self):
        if not self.engine:
            return
        st = self.engine.phaselock.get_status()
        seed_hex = self.engine.phaselock.get_seed_hex()
        first_port = st['protected_ports'][0] if st['protected_ports'] else 22
        cmd = (
            f"python3 main.py --photon-knock <HOST_IP> {first_port} "
            f"--epoch-sec {st['epoch_sec']} --seed-hex {seed_hex}"
        )
        lbl = Gtk.Entry(text=cmd, editable=False)
        lbl.set_width_chars(56)
        dialog = Adw.AlertDialog(
            heading="Photonic Phase-Lock Client Command",
            body=f"Seed SHA-256 Fingerprint: {st['seed_fingerprint']}\nRun this command on a peer Linux host to open a temporary lease:"
        )
        dialog.set_extra_child(lbl)
        dialog.add_response("close", "Close")
        dialog.present(self.win)

    def _on_wdm_toggle(self, switch, state: bool):
        if self._refreshing or not self.engine or self._toggling_wdm:
            return False
        target = bool(state)
        self._toggling_wdm = True
        switch.set_sensitive(False)

        def worker():
            ok = False
            msg = "Unknown error"
            try:
                ok, msg = self.engine.set_wdm_enabled(target)
            except Exception as e:
                ok, msg = False, str(e)

            def done():
                self._toggling_wdm = False
                switch.set_sensitive(True)
                actual = bool(self.engine.wdm.enabled)
                self._set_switch_state(switch, actual)
                if ok:
                    self.win._show_toast(f"WDM Spectral table {'activated' if actual else 'removed'}")
                else:
                    self.win._show_toast(f"WDM Spectral update failed: {msg}")
                self._last_lane_sig = None
                self.refresh()
                return False

            GLib.idle_add(done)

        threading.Thread(target=worker, daemon=True, name="wdm-toggle").start()
        return True

    def _dialog_refract_ip(self):
        entry = Gtk.Entry(placeholder_text="e.g. 203.0.113.42 or 198.51.100.0/24")
        dialog = Adw.AlertDialog(
            heading="Refract Host to λ3 Dark Sinkhole",
            body="Drop all traffic to/from this IP in the Photonic λ3 Dark lane:"
        )
        dialog.set_extra_child(entry)
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("refract", "Refract to λ3")
        dialog.set_response_appearance("refract", Adw.ResponseAppearance.DESTRUCTIVE)

        def on_resp(d, resp):
            if resp == "refract":
                target = entry.get_text().strip()
                if not target or not self.engine:
                    return
                from backend.photonic.wavelength import WdmSpectralPolicer
                if not WdmSpectralPolicer._normalize_ip(target):
                    self.win._show_toast(f"Invalid or protected IP/CIDR: {target}")
                    return
                def worker():
                    ok, msg = self.engine.refract_ip(target)
                    GLib.idle_add(lambda: (self.win._show_toast(msg), self.refresh()) and False)
                threading.Thread(target=worker, daemon=True, name="wdm-refract").start()

        dialog.connect("response", on_resp)
        dialog.present(self.win)

    def refresh(self):
        if not self.engine:
            return
        status = self.engine.get_status()
        new_choices = ["Auto / All Interfaces"] + [i['iface'] for i in status.get('interfaces', [])]
        if new_choices != self.substrate_choices:
            prev_sel = self._selected_substrate()
            self.substrate_choices = new_choices
            self.combo_substrate.set_model(Gtk.StringList.new(new_choices))
            if prev_sel and prev_sel in new_choices:
                self.combo_substrate.set_selected(new_choices.index(prev_sel))
            else:
                self.combo_substrate.set_selected(0)
        pl = status['phaselock']
        score = status['coherence_score']

        self.card_coherence['label'].set_text(f"{score:.1f}%")
        self.card_coupons['label'].set_text(f"{status['active_coupons_count']} / {len(status['coupons'])}")
        self.card_phaselock['label'].set_text(f"UDP :{pl['active_port']}" if pl['running'] else "Standby")
        self.card_wdm['label'].set_text("Kernel Active" if status['wdm_enabled'] else "Flow View")

        if not self._toggling_coherence and (
            self.sw_coherence.get_active() != status['coherence_enabled']
            or self.sw_coherence.get_state() != status['coherence_enabled']
        ):
            self._set_switch_state(self.sw_coherence, status['coherence_enabled'])
        if not self._toggling_phaselock and (
            self.sw_phaselock.get_active() != pl['running']
            or self.sw_phaselock.get_state() != pl['running']
        ):
            self._set_switch_state(self.sw_phaselock, pl['running'])
        if not self._toggling_wdm and (
            self.sw_wdm.get_active() != status['wdm_enabled']
            or self.sw_wdm.get_state() != status['wdm_enabled']
        ):
            self._set_switch_state(self.sw_wdm, status['wdm_enabled'])

        if pl['running']:
            self.row_pl_status.set_subtitle(
                f"Epoch #{pl['epoch']} • Listening UDP :{pl['active_port']} "
                f"(rotates in {pl['seconds_remaining']}s) • {pl['unlock_count']} unlocked / {pl['rejected_count']} rejected"
            )
        else:
            self.row_pl_status.set_subtitle(
                f"Standby • Next epoch port preview: UDP :{pl['active_port']} ({pl['epoch_sec']}s window)"
            )

        # Refresh MTP Coupons list in place cleanly without destroying active switches
        coupons = status['coupons']
        coupon_sig = tuple((c['coupon_id'], c['active'], c['substrate_iface'], c['stamp_hash']) for c in coupons)
        if coupon_sig != self._last_coupon_sig:
            self._last_coupon_sig = coupon_sig
            for c in coupons:
                cid = c['coupon_id']
                safe_name = GLib.markup_escape_text(f"{c['name']} ({c['wavelength_nm']} nm)")
                if c['active']:
                    sub = f"Bonded to '{c['substrate_iface']}' • SHA-256: {c['stamp_hash'][:16]}..."
                else:
                    sub = c['description']
                icon_name = "security-high-symbolic" if c['active'] else "emblem-synchronizing-symbolic"

                entry = self._coupon_widgets.get(cid)
                if entry is None:
                    row = Adw.ActionRow(title=safe_name, subtitle=GLib.markup_escape_text(sub))
                    icon = Gtk.Image.new_from_icon_name(icon_name)
                    row.add_prefix(icon)
                    sw = Gtk.Switch()
                    sw.set_valign(Gtk.Align.CENTER)
                    self._set_switch_state(sw, bool(c['active']))
                    sw.connect("state-set", lambda s, st, cid=cid: self._on_coupon_toggle(cid, s, st))
                    row.add_suffix(sw)
                    self.coupons_listbox.append(row)
                    self._coupon_widgets[cid] = {'row': row, 'icon': icon, 'switch': sw}
                else:
                    entry['row'].set_title(safe_name)
                    entry['row'].set_subtitle(GLib.markup_escape_text(sub))
                    entry['icon'].set_from_icon_name(icon_name)
                    if cid not in self._toggling_coupons:
                        self._set_switch_state(entry['switch'], bool(c['active']))

        # Refresh WDM Spectral Lanes
        lanes = status['wdm_lanes']
        lane_sig = tuple((l['id'], l['packets'], l['bytes'], l['active_flows'], l['kernel_telemetry']) for l in lanes)
        if lane_sig != self._last_lane_sig:
            self._last_lane_sig = lane_sig
            _clear_listbox(self.lanes_listbox)
            for lane in lanes:
                metrics_txt = f"{lane['active_flows']} flows"
                if lane['kernel_telemetry']:
                    metrics_txt = f"{lane['packets']} pkts • {self.app.monitor.format_bytes(lane['bytes'])} • {metrics_txt}"
                row = Adw.ActionRow(
                    title=GLib.markup_escape_text(f"{lane['label']} [{lane['mark']}]"),
                    subtitle=GLib.markup_escape_text(lane['description']),
                )
                lbl_m = Gtk.Label(label=metrics_txt)
                lbl_m.set_css_classes(["dim-label", "caption"])
                row.add_suffix(lbl_m)
                self.lanes_listbox.append(row)

        # Refresh Interface Coherence Substrates
        ifaces = status['interfaces']
        sub_sig = tuple(
            (i['iface'], i['is_up'], i['speed_mbps'], i['promiscuous'], i['coherence_score'],
             i['gateway_mac'], tuple(i['anomalies']), i['rx_errors'] + i['rx_dropped'])
            for i in ifaces
        )
        if sub_sig != self._last_sub_sig:
            self._last_sub_sig = sub_sig
            _clear_listbox(self.substrates_listbox)
            if not ifaces:
                self.substrates_listbox.append(Adw.ActionRow(title="No network substrates detected"))
            else:
                for i in ifaces:
                    tap_txt = "TAP ACTIVE (IFF_PROMISC)" if i['promiscuous'] else "No Tap"
                    gw_txt = f"GW {i['gateway_ip']} ({i['gateway_mac']})" if i['gateway_mac'] else "No GW MAC"
                    spd_txt = f"{i['speed_mbps']} Mb/s" if i['speed_mbps'] > 0 else i['kind'].upper()
                    dom_txt = ""
                    if i.get('optical_dom'):
                        dom_txt = " • SFP Optical DOM Active"
                    title = f"{i['iface']} ({i['kind']}) — {'UP' if i['is_up'] else 'DOWN'} • {spd_txt}"
                    sub = f"{tap_txt} • {gw_txt} • Err/Drop: {i['rx_errors']}/{i['rx_dropped']}{dom_txt}"
                    row = Adw.ActionRow(
                        title=GLib.markup_escape_text(title),
                        subtitle=GLib.markup_escape_text(sub),
                    )
                    lbl_sc = Gtk.Label(label=f"{i['coherence_score']:.1f}%")
                    lbl_sc.set_css_classes(["status-good" if i['coherence_score'] >= 90 else "status-bad"])
                    row.add_suffix(lbl_sc)
                    self.substrates_listbox.append(row)

        # Refresh Photonic Tap & Tunnel Alerts
        alerts = status['recent_alerts']
        alert_sig = tuple((a['timestamp'], a['alert_type'], a['iface']) for a in alerts)
        if alert_sig != self._last_alert_sig:
            self._last_alert_sig = alert_sig
            _clear_listbox(self.alerts_listbox)
            if not alerts:
                self.alerts_listbox.append(Adw.ActionRow(
                    title="Optical substrate coherence nominal",
                    subtitle="Zero promiscuous taps, gateway MAC shifts, or tunnel eclipses detected"
                ))
            else:
                for a in alerts:
                    ts = datetime.fromtimestamp(a['timestamp']).strftime('%H:%M:%S')
                    row = Adw.ActionRow(
                        title=GLib.markup_escape_text(f"[{ts}] {a['alert_type']} ({a['iface']})"),
                        subtitle=GLib.markup_escape_text(a['description']),
                    )
                    row.add_prefix(Gtk.Image.new_from_icon_name("dialog-warning-symbolic"))
                    self.alerts_listbox.append(row)


# =====================================================================
#  4E. IDS 3D CYBER-CITY & FULL FORENSIC PROBE LOG PAGE
# =====================================================================

class IdsCyberCityPage(Gtk.ScrolledWindow):
    """Multidimensional 3D 'Hackers' Cyber-City visualization & complete forensic IDS ledger."""

    _WINDOW_OPTIONS = [
        ("All History", None),
        ("Last 1 Hour", 3600.0),
        ("Last 15 Min", 900.0),
        ("Last 5 Min", 300.0),
        ("Last 60 Sec", 60.0),
    ]
    _LAYER_OPTIONS = ["All Layers", "KERNEL", "HONEYPOT", "PHOTONIC", "LINEAGE"]

    def __init__(self, main_win):
        super().__init__(vexpand=True, hexpand=True)
        self.win = main_win
        self.app = main_win.app
        self.ids_monitor = getattr(self.app, 'ids_monitor', None)
        self.ledger = self.ids_monitor.ledger if self.ids_monitor else None

        self._refreshing = False
        self._syncing_scale = False
        self._selected_ip: str | None = None
        self._selected_port: int | None = None
        self._selected_node: dict | None = None
        self._selected_layer: str = "ALL"
        self._window_sec: float | None = None
        self._scrub_ratio: float = 1.0
        self._scrub_playing: bool = False
        self._play_tag: int | None = None
        self._include_multicast: bool = bool(self.app.profiles.get_setting("ids_include_multicast", False))
        self._blocked_ips_cache: set[str] = set()
        self._log_denied_val: str = "unknown"
        self._last_fw_poll: float = 0.0
        self._polling_fw: bool = False
        self._hydrating: bool = False
        self._last_log_sig = None
        self._last_city_sig = None

        clamp = Adw.Clamp(maximum_size=1160, tightening_threshold=760)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=18)
        box.set_margin_top(20)
        box.set_margin_bottom(30)
        box.set_margin_start(20)
        box.set_margin_end(20)
        clamp.set_child(box)
        self.set_child(clamp)

        # ── 1. Header Banner & Kernel Logging Actions ──────────────
        banner_group = Adw.PreferencesGroup()
        self.banner_card = Adw.ActionRow(
            title="IDS 3D Cyber-City &amp; Full Forensic Ledger",
            subtitle="Live kernel packet drops, Honeypot traps, Photonic MTP &amp; LineageGuard telemetry"
        )
        self.banner_icon = Gtk.Image.new_from_icon_name("security-high-symbolic")
        self.banner_icon.set_pixel_size(32)
        self.banner_card.add_prefix(self.banner_icon)

        btn_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        btn_box.set_valign(Gtk.Align.CENTER)

        self.btn_log_denied = Gtk.Button(label="Enable Kernel Log-Denied")
        self.btn_log_denied.set_tooltip_text("Configure firewalld --set-log-denied=all so every dropped probe is captured")
        self.btn_log_denied.set_css_classes(["suggested-action"])
        self.btn_log_denied.connect("clicked", lambda b: self._on_enable_log_denied())
        btn_box.append(self.btn_log_denied)

        self.btn_simulate = Gtk.Button(label="Simulate Probe Wave")
        self.btn_simulate.set_tooltip_text("Inject a 9-vector RFC-5737 test probe wave into the 3D matrix and log")
        self.btn_simulate.connect("clicked", lambda b: self._on_simulate_wave())
        btn_box.append(self.btn_simulate)

        self.btn_hydrate = Gtk.Button(icon_name="view-refresh-symbolic")
        self.btn_hydrate.set_tooltip_text("Pull recent denied kernel packets from journald")
        self.btn_hydrate.connect("clicked", lambda b: self._on_hydrate_clicked())
        btn_box.append(self.btn_hydrate)

        self.banner_card.add_suffix(btn_box)
        banner_group.add(self.banner_card)
        box.append(banner_group)

        # ── 2. Telemetry KPI Grid ──────────────────────────────────
        stats_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        stats_box.set_homogeneous(True)

        self.card_total = _build_stat_card("Forensic Events", "0", "document-open-recent-symbolic", value_key='label')
        self.card_unicast = _build_stat_card("External Probes", "0", "security-low-symbolic", value_key='label')
        self.card_attackers = _build_stat_card("Attacker Towers", "0", "network-workgroup-symbolic", value_key='label')
        self.card_ports = _build_stat_card("Targeted Services", "0", "network-server-symbolic", value_key='label')

        stats_box.append(self.card_total['box'])
        stats_box.append(self.card_unicast['box'])
        stats_box.append(self.card_attackers['box'])
        stats_box.append(self.card_ports['box'])
        box.append(stats_box)

        # ── 3. Multidimensional 3D Cyber-City Viewport ─────────────
        city_group = Adw.PreferencesGroup(
            title="Multidimensional Cyber-City Topology (Gibson Matrix)",
            description="X/Z sectors map layer & IP hash, Y tower elevation tracks hits & threat severity, color marks telemetry layer. Drag to orbit, right-drag to fly, scroll to zoom, or click a tower."
        )

        viewport_frame = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        try:
            css_prov = Gtk.CssProvider()
            css_prov.load_from_data(
                b".cyber-viewport { background: #02060f; border: 1px solid rgba(56, 189, 248, 0.35); border-radius: 12px; }"
            )
            viewport_frame.get_style_context().add_provider(css_prov, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        except Exception:
            pass
        viewport_frame.set_css_classes(["cyber-viewport"])
        viewport_frame.set_overflow(Gtk.Overflow.HIDDEN)

        from ui.cyber_city import CyberCityWidget
        self.city_widget = CyberCityWidget(on_node_selected=self._on_node_selected)
        viewport_frame.append(self.city_widget)
        city_group.add(viewport_frame)

        # 4D Time-Travel & Navigation Control Bar
        ctrl_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        ctrl_box.set_margin_top(10)

        self.btn_play_scrub = Gtk.Button(icon_name="media-playback-start-symbolic")
        self.btn_play_scrub.set_tooltip_text("Play / Pause 4D timeline scrub across captured probes")
        self.btn_play_scrub.connect("clicked", lambda b: self._on_play_scrub_clicked())
        ctrl_box.append(self.btn_play_scrub)

        self.scrub_scale = Gtk.Scale.new_with_range(Gtk.Orientation.HORIZONTAL, 0.0, 1.0, 0.02)
        self.scrub_scale.set_draw_value(False)
        self.scrub_scale.set_hexpand(True)
        self.scrub_scale.set_tooltip_text("Dimension 4: Scrub back through threat history or drag right for LIVE HEAD")
        self.scrub_scale.set_value(1.0)
        self.scrub_scale.connect("value-changed", self._on_scrub_changed)
        ctrl_box.append(self.scrub_scale)

        self.lbl_scrub_time = Gtk.Label(label="LIVE HEAD")
        self.lbl_scrub_time.set_css_classes(["monospace", "dim-label"])
        self.lbl_scrub_time.set_width_chars(10)
        ctrl_box.append(self.lbl_scrub_time)

        self.combo_window = Gtk.DropDown.new_from_strings([lbl for lbl, _ in self._WINDOW_OPTIONS])
        self.combo_window.set_selected(0)
        self.combo_window.connect("notify::selected-item", self._on_window_changed)
        ctrl_box.append(self.combo_window)

        self.btn_autopilot = Gtk.ToggleButton(label="Autopilot")
        self.btn_autopilot.set_active(True)
        self.btn_autopilot.set_tooltip_text("Orbit camera automatically across the Cyber-City skyline")
        self.btn_autopilot.connect("toggled", lambda b: self.city_widget.set_autopilot(b.get_active()))
        ctrl_box.append(self.btn_autopilot)

        self.btn_multicast = Gtk.ToggleButton(label="mDNS/Multicast")
        self.btn_multicast.set_active(self._include_multicast)
        self.btn_multicast.set_tooltip_text("Show/hide benign LAN mDNS (5353) and SSDP (1900) discovery noise")
        self.btn_multicast.connect("toggled", self._on_multicast_toggled)
        ctrl_box.append(self.btn_multicast)

        btn_reset_cam = Gtk.Button(label="Reset Cam")
        btn_reset_cam.connect("clicked", lambda b: self._on_reset_camera())
        ctrl_box.append(btn_reset_cam)

        city_group.add(ctrl_box)
        box.append(city_group)

        # ── 4. Selected Tower Inspector Banner ─────────────────────
        self.inspector_group = Adw.PreferencesGroup(title="Tower Inspector & Active Containment")
        self.inspector_row = Adw.ActionRow(
            title="Click any 3D tower in the Cyber-City to inspect",
            subtitle="Selecting an attacker or service tower filters the full packet log below"
        )
        self.inspector_row.add_prefix(Gtk.Image.new_from_icon_name("find-location-symbolic"))

        insp_btns = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        insp_btns.set_valign(Gtk.Align.CENTER)

        self.btn_inspect_block = Gtk.Button(label="Block IP")
        self.btn_inspect_block.set_css_classes(["destructive-action"])
        self.btn_inspect_block.set_sensitive(False)
        self.btn_inspect_block.connect("clicked", lambda b: self._on_block_selected_ip())
        insp_btns.append(self.btn_inspect_block)

        self.btn_inspect_refract = Gtk.Button(label="Refract λ3")
        self.btn_inspect_refract.set_css_classes(["suggested-action"])
        self.btn_inspect_refract.set_sensitive(False)
        self.btn_inspect_refract.set_tooltip_text("Divert selected attacker IP into Photonic WDM λ3 Dark Sinkhole")
        self.btn_inspect_refract.connect("clicked", lambda b: self._on_refract_selected_ip())
        insp_btns.append(self.btn_inspect_refract)

        self.btn_inspect_clear = Gtk.Button(label="Clear Filter")
        self.btn_inspect_clear.set_sensitive(False)
        self.btn_inspect_clear.connect("clicked", lambda b: self._on_clear_tower_filter())
        insp_btns.append(self.btn_inspect_clear)

        self.inspector_row.add_suffix(insp_btns)
        self.inspector_group.add(self.inspector_row)
        box.append(self.inspector_group)

        # ── 5. Full Multidimensional Forensic Event Log ────────────
        log_group = Adw.PreferencesGroup(
            title="Complete IDS Forensic Probe Log",
            description="Every captured kernel probe, decoy interaction, Photonic anomaly, and process lineage alert with expandable raw packet inspection"
        )

        filter_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        filter_box.set_margin_bottom(8)

        self.combo_layer = Gtk.DropDown.new_from_strings(self._LAYER_OPTIONS)
        self.combo_layer.set_selected(0)
        self.combo_layer.connect("notify::selected-item", lambda d, p: self._on_log_filter_changed())
        filter_box.append(self.combo_layer)

        self.search_entry = Gtk.SearchEntry(placeholder_text="Filter IP, port, protocol, TCP flags, or details...")
        self.search_entry.set_hexpand(True)
        self.search_entry.connect("search-changed", lambda e: self._on_log_filter_changed())
        filter_box.append(self.search_entry)

        btn_export = Gtk.Button(label="Export...")
        btn_export.set_tooltip_text("Export full forensic IDS ledger to JSONL, CSV, or JSON")
        btn_export.connect("clicked", lambda b: self._dialog_export())
        filter_box.append(btn_export)

        btn_clear = Gtk.Button(label="Clear")
        btn_clear.set_css_classes(["destructive-action"])
        btn_clear.connect("clicked", lambda b: self._on_clear_ledger())
        filter_box.append(btn_clear)

        log_group.add(filter_box)

        self.events_listbox = Gtk.ListBox()
        self.events_listbox.set_css_classes(["boxed-list"])
        self.events_listbox.set_selection_mode(Gtk.SelectionMode.NONE)
        log_group.add(self.events_listbox)
        box.append(log_group)

        self.connect("unmap", lambda w: self._stop_scrub_playback())
        self.refresh()

    @staticmethod
    def _is_routable_ip(value: str | None) -> bool:
        if not value:
            return False
        try:
            ipaddress.ip_address(value.strip())
            return True
        except ValueError:
            return False

    def _poll_firewall_state_async(self):
        now = time.monotonic()
        if self._polling_fw or (now - self._last_fw_poll) < 10.0:
            return
        self._polling_fw = True
        self._last_fw_poll = now

        def worker():
            log_denied = self._log_denied_val
            blocked = set(self._blocked_ips_cache)
            try:
                log_denied = self.app.core.get_log_denied()
                blocked = set(self.app.core.get_blocked_ips())
            except Exception as e:
                logger.debug(f"IDS page firewall poll error: {e}")

            def done():
                self._polling_fw = False
                self._log_denied_val = log_denied
                self._blocked_ips_cache = blocked
                self._update_log_denied_ui()
                self._refresh_scene_and_log(force_scene=True)
                return False

            GLib.idle_add(done)

        threading.Thread(target=worker, daemon=True, name="ids-city-fw-poll").start()

    def _update_log_denied_ui(self):
        val = (self._log_denied_val or 'unknown').lower()
        if val == 'all':
            self.btn_log_denied.set_label("Log-Denied: ALL ✓")
            self.btn_log_denied.set_css_classes([])
            self.btn_log_denied.set_tooltip_text("Kernel firewalld is logging all denied packets")
        elif val in ('unicast', 'broadcast', 'multicast'):
            self.btn_log_denied.set_label(f"Log-Denied: {val.upper()}")
            self.btn_log_denied.set_css_classes(["suggested-action"])
        elif val == 'off':
            self.btn_log_denied.set_label("Enable Kernel Log-Denied")
            self.btn_log_denied.set_css_classes(["suggested-action"])
        else:
            self.btn_log_denied.set_label("Enable Kernel Log-Denied")
            self.btn_log_denied.set_css_classes(["suggested-action"])

        mon = self.ids_monitor
        if mon:
            stream_st = "Live Stream Active" if mon.is_running() else "Monitor Standby"
            journal_st = "journald: OK" if mon.journal_accessible is not False else "journald: Restricted"
            self.banner_card.set_subtitle(
                f"{stream_st} • {journal_st} • Kernel Log-Denied: {GLib.markup_escape_text(val.upper())}"
            )

    def _on_enable_log_denied(self):
        if (self._log_denied_val or '').lower() == 'all':
            self.win._show_toast("Kernel firewalld log-denied is already set to 'all'")
            self._on_hydrate_clicked()
            return
        self.btn_log_denied.set_sensitive(False)
        self.win._show_toast("Applying firewalld --set-log-denied=all...")

        def worker():
            ok = False
            try:
                ok = self.app.core.set_log_denied('all')
            except Exception as e:
                logger.error(f"Failed setting log-denied=all: {e}")

            def done():
                self.btn_log_denied.set_sensitive(True)
                if ok:
                    self._log_denied_val = 'all'
                    self.app.fw_logger.log_event('ids_alert', 'info', "Enabled kernel firewalld --set-log-denied=all")
                    self.win._show_toast("Kernel Log-Denied enabled (all dropped probes logged)")
                    self._on_hydrate_clicked()
                else:
                    self.win._show_toast("Could not enable Log-Denied (cancelled or firewalld inactive)")
                self._update_log_denied_ui()
                return False

            GLib.idle_add(done)

        threading.Thread(target=worker, daemon=True, name="ids-enable-log-denied").start()

    def _on_hydrate_clicked(self):
        if not self.ids_monitor or self._hydrating:
            return
        self._hydrating = True
        self.btn_hydrate.set_sensitive(False)

        def worker():
            added = 0
            try:
                added = self.ids_monitor.hydrate_recent_kernel_logs(count=250)
            except Exception as e:
                logger.debug(f"Hydrate failed: {e}")

            def done():
                self._hydrating = False
                self.btn_hydrate.set_sensitive(True)
                self._update_log_denied_ui()
                self._refresh_scene_and_log(force_scene=True, force_logs=True)
                if added > 0:
                    self.win._show_toast(f"Loaded {added} recent kernel probe event(s)")
                else:
                    self.win._show_toast("Kernel log synced — no new denied packets")
                return False

            GLib.idle_add(done)

        threading.Thread(target=worker, daemon=True, name="ids-hydrate-logs").start()

    def _on_simulate_wave(self):
        if not self.ledger:
            return
        cnt = self.ledger.simulate_probe_wave()
        self._scrub_ratio = 1.0
        self._syncing_scale = True
        try:
            self.scrub_scale.set_value(1.0)
        finally:
            self._syncing_scale = False
        self._refresh_scene_and_log(force_scene=True, force_logs=True)
        self.win._show_toast(f"Injected {cnt} simulated multi-layer probes into the 3D Matrix")

    def _on_window_changed(self, dropdown, _):
        idx = dropdown.get_selected()
        if 0 <= idx < len(self._WINDOW_OPTIONS):
            self._window_sec = self._WINDOW_OPTIONS[idx][1]
        self._refresh_scene_and_log(force_scene=True)

    def _on_multicast_toggled(self, btn):
        self._include_multicast = bool(btn.get_active())
        self.app.profiles.update_settings({"ids_include_multicast": self._include_multicast})
        self._refresh_scene_and_log(force_scene=True, force_logs=True)

    def _on_reset_camera(self):
        self.city_widget.renderer.reset_camera()
        self.city_widget.queue_draw()

    def _on_scrub_changed(self, scale):
        if self._syncing_scale:
            return
        self._scrub_ratio = float(scale.get_value())
        self._refresh_scene_and_log(force_scene=True)

    def _on_play_scrub_clicked(self):
        if self._scrub_playing:
            self._stop_scrub_playback()
            return
        if self._scrub_ratio >= 0.99:
            self._scrub_ratio = 0.0
            self._syncing_scale = True
            try:
                self.scrub_scale.set_value(0.0)
            finally:
                self._syncing_scale = False
        self._scrub_playing = True
        self.btn_play_scrub.set_icon_name("media-playback-pause-symbolic")
        if self._play_tag is None:
            self._play_tag = GLib.timeout_add(120, self._on_scrub_play_tick)

    def _stop_scrub_playback(self):
        self._scrub_playing = False
        if hasattr(self, 'btn_play_scrub'):
            self.btn_play_scrub.set_icon_name("media-playback-start-symbolic")
        if self._play_tag is not None:
            try:
                GLib.source_remove(self._play_tag)
            except Exception:
                pass
            self._play_tag = None

    def _on_scrub_play_tick(self) -> bool:
        if not self._scrub_playing or not self.get_mapped():
            self._stop_scrub_playback()
            return False
        nxt = min(1.0, self._scrub_ratio + 0.025)
        self._scrub_ratio = nxt
        self._syncing_scale = True
        try:
            self.scrub_scale.set_value(nxt)
        finally:
            self._syncing_scale = False
        self._refresh_scene_and_log(force_scene=True)
        if nxt >= 1.0:
            self._stop_scrub_playback()
            return False
        return True

    def _on_node_selected(self, node: dict | None):
        self._selected_node = node
        if not node:
            self._selected_ip = None
            self._selected_port = None
            self.inspector_row.set_title("Click any 3D tower in the Cyber-City to inspect")
            self.inspector_row.set_subtitle("Selecting an attacker or service tower filters the full packet log below")
            self.btn_inspect_block.set_sensitive(False)
            self.btn_inspect_refract.set_sensitive(False)
            self.btn_inspect_clear.set_sensitive(False)
        elif node.get('node_type') == 'attacker_tower':
            ip = node.get('ip', '')
            self._selected_ip = ip
            self._selected_port = None
            routable = self._is_routable_ip(ip)
            cls_list = ', '.join(node.get('classifications', [])[:4]) or 'Probe Activity'
            ports_str = ', '.join(str(p) for p in node.get('ports', [])[:8]) or 'Any'
            self.inspector_row.set_title(
                f"Tower [{GLib.markup_escape_text(node.get('layer', 'KERNEL'))}] "
                f"{GLib.markup_escape_text(ip)} — Threat Score {node.get('threat_score', 0)}/100"
            )
            self.inspector_row.set_subtitle(
                f"{node.get('hit_count', 0)} hit(s) • Ports: {GLib.markup_escape_text(ports_str)} • "
                f"Vectors: {GLib.markup_escape_text(cls_list)}"
            )
            self.btn_inspect_block.set_sensitive(routable and not bool(node.get('blocked')))
            self.btn_inspect_refract.set_sensitive(routable)
            self.btn_inspect_clear.set_sensitive(True)
        elif node.get('node_type') == 'service_tower':
            port = int(node.get('port', 0) or 0)
            self._selected_ip = None
            self._selected_port = port if port > 0 else None
            self.inspector_row.set_title(
                f"Service Tower {GLib.markup_escape_text(node.get('label', ''))}"
            )
            self.inspector_row.set_subtitle(
                f"{GLib.markup_escape_text(node.get('sublabel', ''))} — Showing probes targeting port :{port}"
            )
            self.btn_inspect_block.set_sensitive(False)
            self.btn_inspect_refract.set_sensitive(False)
            self.btn_inspect_clear.set_sensitive(True)
        else:
            self._selected_ip = None
            self._selected_port = None
            self.inspector_row.set_title(
                f"{GLib.markup_escape_text(node.get('label', 'GIBSON HOST CORE'))}"
            )
            self.inspector_row.set_subtitle(
                f"{GLib.markup_escape_text(node.get('sublabel', ''))} • Active matrix events: {node.get('hit_count', 0)}"
            )
            self.btn_inspect_block.set_sensitive(False)
            self.btn_inspect_refract.set_sensitive(False)
            self.btn_inspect_clear.set_sensitive(False)

        self._refresh_scene_and_log(force_logs=True)

    def _on_clear_tower_filter(self):
        self.city_widget.renderer.selected_node_id = None
        self.city_widget.queue_draw()
        self._on_node_selected(None)

    def _on_block_selected_ip(self):
        ip = self._selected_ip
        if not self._is_routable_ip(ip):
            return
        self._block_ip_async(ip)

    def _block_ip_async(self, ip: str):
        self.win._show_toast(f"Blocking attacker {ip}...")

        def worker():
            ok = False
            try:
                ok = self.app.core.block_ip(ip)
            except Exception as e:
                logger.error(f"IDS City block_ip error for {ip}: {e}")

            def done():
                if ok:
                    self._blocked_ips_cache.add(ip)
                    self.app.fw_logger.log_event("ip_blocked", "warning", f"Blocked IDS Cyber-City target {ip}")
                    if self.ledger:
                        self.ledger.ingest_external(
                            layer='KERNEL',
                            classification='CONTAINMENT_BLOCK',
                            severity='info',
                            src_ip=ip,
                            dst_port=0,
                            protocol='NFT',
                            details=f"Firewall block rule applied to {ip} from IDS 3D Matrix",
                            threat_score=100,
                            rule_marker='USER_BLOCK',
                        )
                    self.win._show_toast(f"Blocked {ip} in active firewall zone")
                    self._refresh_scene_and_log(force_scene=True, force_logs=True)
                else:
                    self.win._show_toast(f"Failed to block {ip} (cancelled or firewalld inactive)")
                return False

            GLib.idle_add(done)

        threading.Thread(target=worker, daemon=True, name="ids-city-block-ip").start()

    def _on_refract_selected_ip(self):
        ip = self._selected_ip
        ph = getattr(self.app, 'photonic', None)
        if not ph or not self._is_routable_ip(ip):
            return
        ok, msg = ph.refract_ip(ip)
        self.win._show_toast(msg)
        if ok:
            self._blocked_ips_cache.add(ip)
            self._refresh_scene_and_log(force_scene=True, force_logs=True)

    def _on_log_filter_changed(self):
        sel = self.combo_layer.get_selected_item()
        lbl = sel.get_string() if sel else "All Layers"
        self._selected_layer = "ALL" if lbl == "All Layers" else lbl
        self._refresh_scene_and_log(force_scene=True, force_logs=True)

    def _on_clear_ledger(self):
        if self.ledger:
            self.ledger.clear()
        self._on_clear_tower_filter()
        self._refresh_scene_and_log(force_scene=True, force_logs=True)
        self.win._show_toast("IDS forensic ledger cleared")

    def _dialog_export(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        fmt_combo = Gtk.DropDown.new_from_strings(["jsonl", "csv", "json"])
        entry_path = Gtk.Entry(text=os.path.expanduser("~/vfirewall_ids_forensic.jsonl"))

        def on_fmt_changed(dd, _):
            item = dd.get_selected_item()
            fmt = item.get_string() if item else "jsonl"
            cur = entry_path.get_text().strip()
            base = os.path.splitext(cur)[0] if cur else os.path.expanduser("~/vfirewall_ids_forensic")
            entry_path.set_text(f"{base}.{fmt}")

        fmt_combo.connect("notify::selected-item", on_fmt_changed)
        box.append(fmt_combo)
        box.append(entry_path)

        dialog = Adw.AlertDialog(
            heading="Export Full IDS Forensic Ledger",
            body="Select export format and destination file path:"
        )
        dialog.set_extra_child(box)
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("export", "Export")
        dialog.set_response_appearance("export", Adw.ResponseAppearance.SUGGESTED)

        def on_resp(d, resp):
            if resp == "export" and self.ledger:
                sel = fmt_combo.get_selected_item()
                fmt = sel.get_string() if sel else "jsonl"
                target = os.path.expanduser(entry_path.get_text().strip())
                if target and self.ledger.export_events(target, fmt=fmt):
                    self.win._show_toast(f"Exported IDS forensic {fmt.upper()} log to {target}")
                else:
                    self.win._show_toast("Failed to export forensic IDS log")

        dialog.connect("response", on_resp)
        dialog.present(self.win)

    def _compute_combined_blocked(self) -> set[str]:
        blocked = set(self._blocked_ips_cache)
        hp = getattr(self.app, 'honeypot', None)
        if hp and getattr(hp, 'quarantine', None):
            blocked.update(hp.quarantine.banned_ips)
        ph = getattr(self.app, 'photonic', None)
        if ph and getattr(ph, 'wdm', None):
            blocked.update(ph.wdm.dark_ips)
        return blocked

    def _refresh_scene_and_log(self, force_scene: bool = False, force_logs: bool = False):
        if not self.ledger:
            return

        # Compute full history bounds so the temporal scrubber has a meaningful range
        all_evs = self.ledger.get_events(limit=4000, include_multicast=True)
        now = time.time()
        as_of_ts = None
        if self._scrub_ratio < 0.995 and all_evs:
            oldest = all_evs[-1].timestamp
            newest = all_evs[0].timestamp
            if newest > oldest:
                as_of_ts = oldest + (newest - oldest) * self._scrub_ratio
                self.lbl_scrub_time.set_label(datetime.fromtimestamp(as_of_ts).strftime('%H:%M:%S'))
            else:
                self.lbl_scrub_time.set_label("LIVE HEAD")
        else:
            self.lbl_scrub_time.set_label("LIVE HEAD")

        blocked_ips = self._compute_combined_blocked()
        conns = self.app.monitor.get_cached_connections() if getattr(self.app, 'monitor', None) else None
        ph_status = None
        if getattr(self.app, 'photonic', None):
            try:
                _, score, _ = self.app.photonic.coherence.get_latest()
                ph_status = {'coherence_score': score}
            except Exception:
                pass

        snap = self.ledger.build_city_snapshot(
            window_sec=self._window_sec,
            as_of_ts=as_of_ts,
            include_multicast=self._include_multicast,
            layer_filter=self._selected_layer,
            blocked_ips=blocked_ips,
            live_connections=conns,
            photonic_status=ph_status,
        )
        summary = snap.get('summary', {})
        self.card_total['label'].set_label(str(summary.get('total_events', 0)))
        self.card_unicast['label'].set_label(str(summary.get('unicast_probes', 0)))
        self.card_attackers['label'].set_label(str(summary.get('attackers_count', 0)))
        self.card_ports['label'].set_label(str(summary.get('targeted_ports', 0)))

        city_sig = (
            summary.get('total_events', 0),
            summary.get('window_events', 0),
            len(snap.get('nodes', [])),
            len(snap.get('beams', [])),
            round(self._scrub_ratio, 3),
            self._window_sec,
            self._selected_layer,
            self._include_multicast,
            len(blocked_ips),
        )
        if force_scene or city_sig != self._last_city_sig:
            self._last_city_sig = city_sig
            self.city_widget.set_snapshot(snap)

        # Query matching forensic events for detailed inspectable ledger
        q = self.search_entry.get_text().strip()
        min_ts = ((as_of_ts or now) - self._window_sec) if self._window_sec is not None else None
        matched = self.ledger.get_events(
            limit=300,
            layer=self._selected_layer,
            search=q or None,
            src_ip=self._selected_ip,
            dst_port=self._selected_port,
            include_multicast=self._include_multicast,
            min_ts=min_ts,
            max_ts=as_of_ts,
        )
        log_sig = (
            len(matched),
            matched[0].event_id if matched else '',
            self._selected_layer,
            q,
            self._selected_ip,
            self._selected_port,
            self._include_multicast,
            len(blocked_ips),
            round(self._scrub_ratio, 3),
            self._window_sec,
        )
        if not force_logs and log_sig == self._last_log_sig:
            return
        self._last_log_sig = log_sig

        _clear_listbox(self.events_listbox)
        if not matched:
            self.events_listbox.append(Adw.ActionRow(
                title="No forensic probe events match current filter",
                subtitle="Try enabling Kernel Log-Denied, clicking 'mDNS/Multicast', or clicking 'Simulate Probe Wave'"
            ))
            return

        display_cap = 80
        icon_by_layer = {
            'KERNEL': 'security-low-symbolic',
            'HONEYPOT': 'dialog-warning-symbolic',
            'PHOTONIC': 'network-wired-symbolic',
            'LINEAGE': 'system-run-symbolic',
        }
        for ev in matched[:display_cap]:
            ts_str = ev.iso_time[:19].replace('T', ' ')
            svc_str = f"/{ev.service}" if ev.service else ""
            dpt_str = f":{ev.dst_port}{svc_str}" if ev.dst_port else ""
            flags_str = f" [{' '.join(ev.tcp_flags)}]" if ev.tcp_flags else ""
            sim_tag = " [SIM]" if ev.simulated else ""
            blk_tag = " [BLOCKED]" if ev.src_ip in blocked_ips else ""

            title_txt = (
                f"[{ev.layer}] {ev.classification}{sim_tag}: "
                f"{ev.src_ip}{blk_tag} → {ev.protocol}{dpt_str}{flags_str}"
            )
            sub_txt = f"{ts_str} • Score {ev.threat_score} • Iface {ev.in_iface or '-'} • {ev.details}"

            exp = Adw.ExpanderRow(
                title=GLib.markup_escape_text(title_txt),
                subtitle=GLib.markup_escape_text(sub_txt),
            )
            exp.add_prefix(Gtk.Image.new_from_icon_name(icon_by_layer.get(ev.layer, 'dialog-information-symbolic')))

            dims = ev.dimensions or {}
            coord_row = Adw.ActionRow(
                title="5D Vector Coordinates &amp; Telemetry",
                subtitle=GLib.markup_escape_text(
                    f"Sector X={dims.get('sector_x', 0)} Z={dims.get('sector_z', 0)} | "
                    f"Elevation Y={dims.get('elevation_y', 0)} | Spectral={dims.get('spectral_color', 'crimson')} | "
                    f"Rule={ev.rule_marker or '-'} | TTL={ev.ttl} Len={ev.pkt_len}"
                ),
            )
            if self._is_routable_ip(ev.src_ip):
                btn_row_blk = Gtk.Button(label="Blocked" if ev.src_ip in blocked_ips else "Block IP")
                btn_row_blk.set_valign(Gtk.Align.CENTER)
                btn_row_blk.set_sensitive(ev.src_ip not in blocked_ips)
                if ev.src_ip not in blocked_ips:
                    btn_row_blk.set_css_classes(["destructive-action"])
                    target_ip = ev.src_ip
                    btn_row_blk.connect("clicked", lambda b, ip=target_ip: self._block_ip_async(ip))
                coord_row.add_suffix(btn_row_blk)
            exp.add_row(coord_row)

            if ev.raw_log:
                raw_row = Adw.ActionRow(
                    title="Raw Kernel / Telemetry Frame",
                    subtitle=GLib.markup_escape_text(ev.raw_log[:450]),
                )
                exp.add_row(raw_row)

            self.events_listbox.append(exp)

        if len(matched) > display_cap:
            self.events_listbox.append(Adw.ActionRow(
                title=f"Showing newest {display_cap} of {len(matched)} matching forensic events",
                subtitle="Use Search, Layer filter, or Export to inspect earlier packets"
            ))

    def refresh(self):
        if self._refreshing:
            return
        self._refreshing = True
        try:
            self._poll_firewall_state_async()
            self._update_log_denied_ui()
            self._refresh_scene_and_log()
        finally:
            self._refreshing = False


# =====================================================================
#  5. SECURITY PROFILES PAGE (Standard vs Premium / Corporate)
# =====================================================================

class ProfilesPage(Gtk.ScrolledWindow):
    def __init__(self, main_win):
        super().__init__(vexpand=True, hexpand=True)
        self.win = main_win
        self.app = main_win.app

        clamp = Adw.Clamp(maximum_size=950, tightening_threshold=650)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=20)
        box.set_margin_top(20)
        box.set_margin_bottom(30)
        box.set_margin_start(20)
        box.set_margin_end(20)
        clamp.set_child(box)
        self.set_child(clamp)

        # Header
        grp_head = Adw.PreferencesGroup(
            title="Enterprise Security Profiles",
            description="Choose a security tier to enforce a predefined firewall policy. "
                        "On a fresh install, no profile is active — select one to get started. "
                        "Switching profiles applies a full clean-slate firewall configuration."
        )
        box.append(grp_head)

        # Backup & Restore toolbar
        bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        btn_backup = Gtk.Button(label="Backup Current Rules")
        btn_backup.connect("clicked", lambda b: self._backup_rules())
        btn_restore = Gtk.Button(label="Restore Backup")
        btn_restore.connect("clicked", lambda b: self._restore_rules())
        bar.append(btn_backup)
        bar.append(btn_restore)
        box.append(bar)

        # Profile Cards Container
        self.grp_profiles = Adw.PreferencesGroup(title="Available Security Tiers")
        self.list_profiles = Gtk.ListBox()
        self.list_profiles.set_css_classes(["boxed-list"])
        self.grp_profiles.add(self.list_profiles)
        box.append(self.grp_profiles)

        self.refresh()

    def refresh(self):
        while (row := self.list_profiles.get_first_child()) is not None:
            self.list_profiles.remove(row)

        profiles = self.app.profiles.get_profiles()
        active = self.app.profiles.get_active_profile()

        # ── Fresh-install / No Profile banner ───────────────────────
        if not active:
            banner_row = Adw.ActionRow(
                title="No Security Profile Active",
                subtitle="Your firewall is running on its current system configuration. "
                         "Choose a profile below to enforce a predefined security policy.",
            )
            banner_row.set_css_classes(["warning"])
            lbl_warn = Gtk.Label(label="⚠ No Profile")
            lbl_warn.set_css_classes(["warning"])
            banner_row.add_suffix(lbl_warn)
            self.list_profiles.append(banner_row)

        for name, data in profiles.items():
            row = Adw.ActionRow()
            tier = data.get('tier', 'standard').upper()
            icon = data.get('icon', 'security-medium-symbolic')

            img = Gtk.Image.new_from_icon_name(icon)
            img.set_pixel_size(28)
            row.add_prefix(img)

            title_str = f"{GLib.markup_escape_text(name)}  ({GLib.markup_escape_text(tier)})"
            if active == name:
                title_str += "  ✓ ACTIVE"
            row.set_title(title_str)

            features = []
            if data.get('compliance'):
                features.append(f"Compliance: {data.get('compliance')}")
            if data.get('ids_enabled'):
                features.append("IDS Heuristics")
            if data.get('geo_blocking'):
                features.append(f"Geo-Block ({len(data.get('blocked_countries', []))} regions)")
            if data.get('rate_limit'):
                features.append("Rate Limiting")
            if data.get('icmp_block_inversion'):
                features.append("ICMP Inversion")
            feat_str = f" • Features: {', '.join(features)}" if features else ""

            # Build a richer subtitle with zone, logging level and services summary
            zone_str = data.get('default_zone', '—')
            log_str = data.get('logging', 'minimal').capitalize()
            svcs = data.get('allowed_services', [])
            svcs_str = ", ".join(svcs[:4]) + (" +" + str(len(svcs) - 4) + " more" if len(svcs) > 4 else "") if svcs else "None"
            ports_count = len(data.get('allowed_ports', []))
            row.set_subtitle(
                f"{GLib.markup_escape_text(data.get('description', ''))}{GLib.markup_escape_text(feat_str)}\n"
                f"Zone: {GLib.markup_escape_text(zone_str)} • Logging: {GLib.markup_escape_text(log_str)} • "
                f"Services: {GLib.markup_escape_text(svcs_str)} • Open Ports: {ports_count}"
            )

            # Apply button
            btn_apply = Gtk.Button(label="Activate")
            if active == name:
                btn_apply.set_sensitive(False)
                btn_apply.set_label("Current")
            else:
                btn_apply.set_css_classes(["suggested-action"])
                btn_apply.connect("clicked", lambda b, pname=name: self._apply_profile(pname))

            btn_apply.set_valign(Gtk.Align.CENTER)
            row.add_suffix(btn_apply)
            self.list_profiles.append(row)

    def _apply_profile(self, name: str):
        self.win._show_toast(f"Activating profile '{name}'...")

        def worker():
            success, msg = self.app.profiles.apply_profile(name, self.app.core)
            def done():
                if success:
                    if hasattr(self.app, 'sync_ids_for_profile'):
                        self.app.sync_ids_for_profile(self.app.profiles.get_profile(name))
                    self.app.fw_logger.log_event("profile_changed", "info", f"Switched profile to: {name}")
                    self.win._show_toast(f"Profile '{name}' activated successfully")
                    self.refresh()
                    self.win._update_status()
                    if getattr(self.app, 'tray', None):
                        self.app.tray.update_status(profile_name=name, is_panic=self.app.core.get_panic_mode())
                    self.win.trigger_service_scan(silent=True)
                else:
                    self.win._show_toast(f"Profile change: {msg}")
                return False
            GLib.idle_add(done)

        threading.Thread(target=worker, daemon=True, name=f"apply-profile-{name}").start()

    def _backup_rules(self):
        backup_path = self.app.profiles.backup_rules(self.app.core)
        if backup_path:
            filename = os.path.basename(backup_path)
            self.win._show_toast(f"Backup saved: {filename}")
        else:
            self.win._show_toast("Failed to create backup")

    def _restore_rules(self):
        backups = self.app.profiles.get_backups()
        if not backups:
            self.win._show_toast("No backups available to restore")
            return

        names = [b['filename'] for b in backups]
        combo = Gtk.DropDown.new_from_strings(names)
        dialog = Adw.AlertDialog(heading="Restore Firewall Configuration")
        dialog.set_extra_child(combo)
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("restore", "Restore")
        dialog.set_response_appearance("restore", Adw.ResponseAppearance.DESTRUCTIVE)

        def on_resp(d, resp):
            if resp == "restore":
                idx = combo.get_selected()
                if idx >= len(backups):
                    return
                target_backup = backups[idx]['path']
                self.win._show_toast("Restoring firewall configuration...")

                def worker():
                    success, msg = self.app.profiles.restore_backup(target_backup, self.app.core)
                    def done():
                        if success:
                            self.app.fw_logger.log_event("config_changed", "warning", f"Restored backup: {names[idx]}")
                            self.win._show_toast("Firewall configuration restored")
                            self.refresh()
                            self.win._update_status()
                            if getattr(self.app, 'tray', None):
                                self.app.tray.update_status(
                                    profile_name=self.app.profiles.get_active_profile(),
                                    is_panic=self.app.core.get_panic_mode(),
                                )
                            self.win.trigger_service_scan(silent=True)
                        else:
                            self.win._show_toast(f"Restore: {msg}")
                        return False
                    GLib.idle_add(done)

                threading.Thread(target=worker, daemon=True).start()
        dialog.connect("response", on_resp)
        dialog.present(self.win)


# =====================================================================
#  6. EVENT LOG PAGE (Corporate SIEM / Audit Log)
# =====================================================================

class LogsPage(Gtk.Box):
    def __init__(self, main_win):
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        self.win = main_win
        self.app = main_win.app
        self.set_margin_top(12)
        self.set_margin_bottom(12)
        self.set_margin_start(16)
        self.set_margin_end(16)

        # Filters toolbar
        bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        self.search_logs = Gtk.SearchEntry(placeholder_text="Search audit log entries...")
        self.search_logs.set_hexpand(True)
        self._logs_search_timeout = None
        self.search_logs.connect("search-changed", self._on_log_search_changed)
        bar.append(self.search_logs)

        self.sev_filter = Gtk.DropDown.new_from_strings(["All Severities", "info", "warning", "alert", "critical"])
        self.sev_filter.connect("notify::selected-item", lambda d, p: self.refresh())
        bar.append(self.sev_filter)

        btn_export = Gtk.Button(label="Export Log")
        btn_export.connect("clicked", lambda b: self._dialog_export())
        bar.append(btn_export)

        btn_clear = Gtk.Button(label="Clear Log")
        btn_clear.set_css_classes(["destructive-action"])
        btn_clear.connect("clicked", lambda b: self._clear_log())
        bar.append(btn_clear)
        self.append(bar)

        # Log table
        scroll = Gtk.ScrolledWindow(vexpand=True)
        self.list_events = Gtk.ListBox()
        self.list_events.set_css_classes(["boxed-list"])
        scroll.set_child(self.list_events)
        self.append(scroll)

        # Footer stats
        self.lbl_stats = Gtk.Label()
        self.lbl_stats.set_css_classes(["dim-label", "caption"])
        self.lbl_stats.set_xalign(0)
        self.append(self.lbl_stats)

        self.refresh()

    def _on_log_search_changed(self, entry):
        if getattr(self, '_logs_search_timeout', None):
            GLib.source_remove(self._logs_search_timeout)
        self._logs_search_timeout = GLib.timeout_add(200, self._do_log_search_refresh)

    def _do_log_search_refresh(self):
        self._logs_search_timeout = None
        self.refresh()
        return False

    def refresh(self):
        while (row := self.list_events.get_first_child()) is not None:
            self.list_events.remove(row)

        query = self.search_logs.get_text().strip()
        sev_item = self.sev_filter.get_selected_item()
        sev_str = sev_item.get_string() if sev_item else "All Severities"
        sev = None if sev_str == "All Severities" else sev_str

        events = self.app.fw_logger.get_events(count=200, severity=sev, search=query)

        if not events:
            self.list_events.append(Adw.ActionRow(title="No events match current filter"))
        else:
            for e in reversed(events):
                row = Adw.ActionRow()
                severity = str(e.get('severity', 'info'))
                timestamp = str(e.get('timestamp', ''))[:19].replace('T', ' ')
                ev_type = GLib.markup_escape_text(str(e.get('type', '')))
                ev_details = GLib.markup_escape_text(str(e.get('details', '')))

                row.set_title(f"[{GLib.markup_escape_text(severity.upper())}] {ev_type}: {ev_details}")
                row.set_subtitle(GLib.markup_escape_text(timestamp))

                icon_map = {
                    'info': ('dialog-information-symbolic', 'severity-info'),
                    'warning': ('dialog-warning-symbolic', 'severity-warning'),
                    'alert': ('security-low-symbolic', 'severity-alert'),
                    'critical': ('dialog-error-symbolic', 'severity-critical'),
                }
                icon_name, css_class = icon_map.get(severity, ('dialog-information-symbolic', 'severity-info'))
                img = Gtk.Image.new_from_icon_name(icon_name)
                img.set_css_classes([css_class])
                row.add_prefix(img)

                self.list_events.append(row)

        stats = self.app.fw_logger.get_stats()
        self.lbl_stats.set_label(
            f"Total Audit Events: {stats.get('total_events', 0)} | "
            f"Blocked Connections: {stats.get('blocked_connections', 0)} | "
            f"Rules Changed: {stats.get('rules_changed', 0)} | "
            f"Alerts: {stats.get('alerts', 0)}"
        )

    def _clear_log(self):
        self.app.fw_logger.clear_events()
        self.win._show_toast("Event log cleared")
        self.refresh()

    def _dialog_export(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        fmt_combo = Gtk.DropDown.new_from_strings(["json", "csv", "txt"])
        entry_path = Gtk.Entry(text=os.path.expanduser("~/firewall_events_export.json"))

        def on_fmt_changed(dd, _):
            fmt = dd.get_selected_item().get_string()
            cur = entry_path.get_text().strip()
            base = os.path.splitext(cur)[0] if cur else os.path.expanduser("~/firewall_events_export")
            entry_path.set_text(f"{base}.{fmt}")

        fmt_combo.connect("notify::selected-item", on_fmt_changed)
        box.append(fmt_combo)
        box.append(entry_path)

        dialog = Adw.AlertDialog(
            heading="Export Security Audit Log",
            body="Choose export format and destination file path:"
        )
        dialog.set_extra_child(box)
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("export", "Export")
        dialog.set_response_appearance("export", Adw.ResponseAppearance.SUGGESTED)

        def on_resp(d, resp):
            if resp == "export":
                sel = fmt_combo.get_selected_item()
                fmt = sel.get_string() if sel else "json"
                target = os.path.expanduser(entry_path.get_text().strip())
                if target and self.app.fw_logger.export_logs(target, fmt=fmt):
                    self.win._show_toast(f"Exported {fmt.upper()} log to {target}")
                else:
                    self.win._show_toast("Failed to export logs")

        dialog.connect("response", on_resp)
        dialog.present(self.win)


# =====================================================================
#  7. SETTINGS PAGE
# =====================================================================

class SettingsPage(Gtk.ScrolledWindow):
    def __init__(self, main_win):
        super().__init__(vexpand=True, hexpand=True)
        self.win = main_win
        self.app = main_win.app

        clamp = Adw.Clamp(maximum_size=950, tightening_threshold=650)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=20)
        box.set_margin_top(20)
        box.set_margin_bottom(30)
        box.set_margin_start(20)
        box.set_margin_end(20)
        clamp.set_child(box)
        self.set_child(clamp)

        # General Preferences
        grp_gen = Adw.PreferencesGroup(title="Application Preferences")
        
        row_min = Adw.ActionRow(title="Start Minimized", subtitle="Launch V Firewall silently to the system tray")
        self.sw_min = Gtk.Switch()
        self.sw_min.set_valign(Gtk.Align.CENTER)
        self.sw_min.set_active(self.app.profiles.get_setting("start_minimized", False))
        self.sw_min.connect("state-set", lambda s, state: self._update_setting("start_minimized", state))
        row_min.add_suffix(self.sw_min)
        grp_gen.add(row_min)

        row_panic = Adw.ActionRow(title="Require Confirmation for Panic Mode", subtitle="Ask before cutting all network connections")
        self.sw_panic = Gtk.Switch()
        self.sw_panic.set_valign(Gtk.Align.CENTER)
        self.sw_panic.set_active(self.app.profiles.get_setting("panic_mode_confirm", True))
        self.sw_panic.connect("state-set", lambda s, state: self._update_setting("panic_mode_confirm", state))
        row_panic.add_suffix(self.sw_panic)
        grp_gen.add(row_panic)

        row_autostart = Adw.ActionRow(
            title="Start with System on User Login",
            subtitle="Automatically launch V Firewall when you log in to your desktop session"
        )
        self.sw_autostart = Gtk.Switch()
        self.sw_autostart.set_valign(Gtk.Align.CENTER)
        self.sw_autostart.set_active(self._is_autostart_enabled())
        self.sw_autostart.connect("state-set", lambda s, state: self._toggle_autostart(state))
        row_autostart.add_suffix(self.sw_autostart)
        grp_gen.add(row_autostart)

        row_tray = Adw.ActionRow(
            title="Minimize to System Tray on Close",
            subtitle="Keep firewall active next to the network icon when closing the window"
        )
        self.sw_tray = Gtk.Switch()
        self.sw_tray.set_valign(Gtk.Align.CENTER)
        self.sw_tray.set_active(self.app.profiles.get_setting("close_to_tray", True))
        self.sw_tray.connect("state-set", lambda s, state: self._update_setting("close_to_tray", state))
        row_tray.add_suffix(self.sw_tray)
        grp_gen.add(row_tray)

        row_rate = Adw.ActionRow(
            title="Monitor Refresh Interval",
            subtitle="Frequency for updating real-time socket statistics and traffic counters"
        )
        self.combo_rate = Gtk.DropDown.new_from_strings(["High Speed (1s)", "Standard (2s)", "Low Overhead (4s)"])
        rate_val = self.app.profiles.get_setting("monitor_refresh_ms", 2000)
        rate_idx = 0 if rate_val == 1000 else (2 if rate_val == 4000 else 1)
        self.combo_rate.set_selected(rate_idx)
        self.combo_rate.connect("notify::selected-item", lambda d, p: self._on_rate_changed())
        row_rate.add_suffix(self.combo_rate)
        grp_gen.add(row_rate)

        row_autoscan = Adw.ActionRow(
            title="Auto-Scan Services on Startup",
            subtitle="Automatically discover listening daemons, system services, and applications on startup"
        )
        self.sw_autoscan = Gtk.Switch()
        self.sw_autoscan.set_valign(Gtk.Align.CENTER)
        self.sw_autoscan.set_active(self.app.profiles.get_setting("auto_scan_on_startup", True))
        self.sw_autoscan.connect("state-set", lambda s, state: self._update_setting("auto_scan_on_startup", state))
        row_autoscan.add_suffix(self.sw_autoscan)
        grp_gen.add(row_autoscan)

        row_ids_always = Adw.ActionRow(
            title="Always-On Forensic IDS Capture",
            subtitle="Continuously capture kernel probes &amp; cross-engine threats into the 3D Cyber-City ledger across profiles"
        )
        self.sw_ids_always = Gtk.Switch()
        self.sw_ids_always.set_valign(Gtk.Align.CENTER)
        self.sw_ids_always.set_active(self.app.profiles.get_setting("ids_always_monitor", True))
        self.sw_ids_always.connect("state-set", lambda s, state: self._on_ids_always_toggled(state))
        row_ids_always.add_suffix(self.sw_ids_always)
        grp_gen.add(row_ids_always)

        row_scan_now = Adw.ActionRow(
            title="Scan Services &amp; Applications Now",
            subtitle="Trigger a full background discovery of system services and applications"
        )
        btn_scan_now = Gtk.Button(label="Run Scan")
        btn_scan_now.set_valign(Gtk.Align.CENTER)
        btn_scan_now.set_css_classes(["suggested-action"])
        btn_scan_now.connect("clicked", lambda b: self._trigger_scan())
        row_scan_now.add_suffix(btn_scan_now)
        grp_gen.add(row_scan_now)

        box.append(grp_gen)

        # System Diagnostics
        grp_diag = Adw.PreferencesGroup(title="Security Backend Diagnostics")
        
        row_fw = Adw.ActionRow(title="Firewalld Daemon", subtitle="Backend packet filtering service")
        self.lbl_fw_st = Gtk.Label(label=self.app.core.get_state())
        self.lbl_fw_st.set_css_classes(["status-good" if self.app.core.is_running() else "status-bad"])
        row_fw.add_suffix(self.lbl_fw_st)
        grp_diag.add(row_fw)

        row_nft = Adw.ActionRow(title="nftables Kernel Subsystem", subtitle="Low-level packet classification and NAT")
        lbl_nft = Gtk.Label(label="Available (Linux Kernel)")

        lbl_nft.set_css_classes(["dim-label"])
        row_nft.add_suffix(lbl_nft)
        grp_diag.add(row_nft)

        # Host Platform Detection (Fedora Linux)
        fedora_name, fedora_badge, fedora_css = self._get_host_platform_info()
        row_host = Adw.ActionRow(title="Host Platform", subtitle=GLib.markup_escape_text(fedora_name))
        lbl_host = Gtk.Label(label=fedora_badge)
        lbl_host.set_css_classes([fedora_css])
        row_host.add_suffix(lbl_host)
        grp_diag.add(row_host)

        box.append(grp_diag)

        # About / Version – read dynamically from default_config.json
        grp_about = Adw.PreferencesGroup(title="About V Firewall")
        cfg_version = self._read_version_from_config()
        cfg_codename = self._read_codename_from_config()
        self.row_version = Adw.ActionRow(
            title="Software Version",
            subtitle=f"Release {cfg_version} ({cfg_codename})"
        )
        self.lbl_version_badge = Gtk.Label(label=f"v{cfg_version} {cfg_codename}")
        self.lbl_version_badge.set_css_classes(["status-good"])
        self.row_version.add_suffix(self.lbl_version_badge)

        btn_about = Gtk.Button(label="About...")
        btn_about.set_valign(Gtk.Align.CENTER)
        btn_about.connect("clicked", lambda b: self.win._show_about_dialog())
        self.row_version.add_suffix(btn_about)
        grp_about.add(self.row_version)

        # Developer / Author
        row_creator = Adw.ActionRow(
            title="Created by Vitorius",
            subtitle="Original Author &amp; Lead Developer"
        )
        lbl_author_badge = Gtk.Label(label="Author")
        lbl_author_badge.set_css_classes(["status-good"])
        row_creator.add_suffix(lbl_author_badge)
        grp_about.add(row_creator)

        # License
        row_license = Adw.ActionRow(
            title="License",
            subtitle="MIT License — Copyright © 2026 Vitorius"
        )
        lbl_lic_badge = Gtk.Label(label="MIT")
        lbl_lic_badge.set_css_classes(["status-good"])
        row_license.add_suffix(lbl_lic_badge)

        btn_lic = Gtk.Button(label="View License")
        btn_lic.set_valign(Gtk.Align.CENTER)
        btn_lic.connect("clicked", lambda b: self.win._show_license_dialog())
        row_license.add_suffix(btn_lic)
        grp_about.add(row_license)

        box.append(grp_about)

        # Reset button
        btn_reset = Gtk.Button(label="Reset Application Settings to Default")
        btn_reset.set_css_classes(["destructive-action"])
        btn_reset.connect("clicked", lambda b: self._reset_settings())
        box.append(btn_reset)

    def _get_host_platform_info(self) -> tuple[str, str, str]:
        """Read /etc/os-release to detect Fedora version and platform details."""
        pretty_name = "Fedora Linux"
        is_fedora = False
        try:
            if os.path.exists('/etc/os-release'):
                data = {}
                with open('/etc/os-release', 'r', encoding='utf-8') as f:
                    for line in f:
                        if '=' in line:
                            k, v = line.strip().split('=', 1)
                            data[k.strip()] = v.strip().strip('"').strip("'")
                pretty_name = data.get('PRETTY_NAME', 'Fedora Linux')
                os_id = data.get('ID', '').lower()
                id_like = data.get('ID_LIKE', '').lower()
                if 'fedora' in os_id or 'fedora' in id_like:
                    is_fedora = True
        except Exception:
            pass

        if is_fedora:
            return pretty_name, "Fedora Verified", "status-good"
        else:
            return pretty_name, "Compatible (Fedora Optimized)", "status-info"

    def _read_version_from_config(self) -> str:
        """Load the version string from default_config.json.
        Returns 'unknown' if the file cannot be read or lacks a version key."""
        config_path = Path(__file__).resolve().parent.parent / "data" / "default_config.json"
        try:
            with open(config_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data.get("version", "unknown")
        except Exception as e:
            logger.error(f"Failed to read version from {config_path}: {e}")
            return "unknown"

    def _read_codename_from_config(self) -> str:
        """Load the release codename from default_config.json."""
        config_path = Path(__file__).resolve().parent.parent / "data" / "default_config.json"
        try:
            with open(config_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data.get("codename", CODENAME)
        except Exception:
            return CODENAME

    def _is_autostart_enabled(self) -> bool:
        autostart_file = Path.home() / ".config" / "autostart" / "v-firewall.desktop"
        return autostart_file.is_file() and self.app.profiles.get_setting("autostart", False)

    def _toggle_autostart(self, state: bool) -> bool:
        if getattr(self, '_syncing', False):
            return False

        autostart_dir = Path.home() / ".config" / "autostart"
        autostart_file = autostart_dir / "v-firewall.desktop"
        project_dir = Path(__file__).resolve().parent.parent
        run_sh = project_dir / "run.sh"

        try:
            if state:
                autostart_dir.mkdir(parents=True, exist_ok=True)
                content = (
                    "[Desktop Entry]\n"
                    "Version=1.5\n"
                    "Name=V Firewall\n"
                    "GenericName=Next-Gen Linux Firewall\n"
                    "Comment=Next-generation Linux firewall with Process Lineage Provenance, Micro-Freezing & Deception Honeypot\n"
                    f'Exec="{run_sh}" --minimized\n'
                    f'Path={project_dir}\n'
                    "Icon=v-firewall\n"
                    "Terminal=false\n"
                    "Type=Application\n"
                    "Categories=System;Security;Settings;Network;\n"
                    "StartupNotify=false\n"
                    "StartupWMClass=com.v.firewall\n"
                    "X-GNOME-Autostart-enabled=true\n"
                    "X-KDE-autostart-after=panel\n"
                    "X-KDE-autostart-phase=2\n"
                )
                autostart_file.write_text(content, encoding='utf-8')
                autostart_file.chmod(0o755)
                self.app.profiles.update_settings({"autostart": True, "auto_start": True})
                import subprocess
                subprocess.run(['systemctl', '--user', 'daemon-reload'], capture_output=True, timeout=3.0)
                self.win._show_toast("V Firewall will start automatically on login")
            else:
                if autostart_file.exists():
                    autostart_file.unlink()
                self.app.profiles.update_settings({"autostart": False, "auto_start": False})
                import subprocess
                subprocess.run(['systemctl', '--user', 'daemon-reload'], capture_output=True, timeout=3.0)
                self.win._show_toast("Autostart on login disabled")
        except Exception as e:
            logger.error(f"Error toggling autostart: {e}")
            self.win._show_toast(f"Failed to update autostart: {e}")
        return False

    def _on_rate_changed(self):
        if getattr(self, '_syncing', False):
            return
        idx = self.combo_rate.get_selected()
        rates = [1000, 2000, 4000]
        chosen = rates[idx] if idx < len(rates) else 2000
        self.app.profiles.update_settings({"monitor_refresh_ms": chosen})
        self.app.monitor.refresh_interval = max(1.0, chosen / 1000.0)
        if getattr(self.win, '_refresh_tag', None):
            try:
                GLib.source_remove(self.win._refresh_tag)
            except Exception:
                pass
        self.win._refresh_tag = GLib.timeout_add(max(1000, chosen), self.win._on_refresh_tick)

    def _update_setting(self, key, value):
        if getattr(self, '_syncing', False):
            return False
        self.app.profiles.update_settings({key: value})
        return False

    def _on_ids_always_toggled(self, state):
        if getattr(self, '_syncing', False):
            return False
        self.app.profiles.update_settings({"ids_always_monitor": bool(state)})
        if hasattr(self.app, 'sync_ids_for_profile'):
            active_name = self.app.profiles.get_active_profile()
            prof = self.app.profiles.get_profile(active_name) if active_name else None
            self.app.sync_ids_for_profile(prof)
        return False

    def _trigger_scan(self):
        self.win._show_toast("Scanning services and applications...")
        self.win.trigger_service_scan()

    def _reset_settings(self):
        autostart_file = Path.home() / ".config" / "autostart" / "v-firewall.desktop"
        if autostart_file.exists():
            try:
                autostart_file.unlink()
            except Exception:
                pass
        self.app.profiles.update_settings({
            "start_minimized": False,
            "panic_mode_confirm": True,
            "autostart": False,
            "auto_start": False,
            "close_to_tray": True,
            "monitor_refresh_ms": 2000,
            "auto_scan_on_startup": True,
            "ids_always_monitor": True,
            "ids_include_multicast": False,
            "lineage_guard_enabled": True,
            "lineage_freeze_enabled": True,
            "lineage_lease_preset": 1,
            "photonic_coherence_enabled": True,
            "photonic_phaselock_enabled": False,
            "photonic_phaselock_epoch_sec": 30,
            "photonic_phaselock_ports": [22, 9090],
        })
        if getattr(self.app, 'lineage_enforcer', None):
            self.app.lineage_enforcer.enabled = True
            self.app.lineage_enforcer.freeze_enabled = True
        if getattr(self.app, 'photonic', None):
            self.app.photonic.coherence_enabled = True
            self.app.photonic.set_phaselock_enabled(False)
        self.app.monitor.refresh_interval = 2.0
        if getattr(self.win, '_refresh_tag', None):
            try:
                GLib.source_remove(self.win._refresh_tag)
            except Exception:
                pass
        self.win._refresh_tag = GLib.timeout_add(2000, self.win._on_refresh_tick)
        self._syncing = True
        try:
            self.sw_min.set_active(False)
            self.sw_panic.set_active(True)
            self.sw_autostart.set_active(False)
            self.sw_tray.set_active(True)
            self.sw_autoscan.set_active(True)
            if hasattr(self, 'sw_ids_always'):
                self.sw_ids_always.set_active(True)
            self.combo_rate.set_selected(1)
        finally:
            self._syncing = False
        self.win._show_toast("Settings restored to defaults")

    def refresh(self):
        self._syncing = True
        try:
            self.sw_autostart.set_active(self._is_autostart_enabled())
            self.sw_min.set_active(self.app.profiles.get_setting("start_minimized", False))
            self.sw_panic.set_active(self.app.profiles.get_setting("panic_mode_confirm", True))
            self.sw_tray.set_active(self.app.profiles.get_setting("close_to_tray", True))
            self.sw_autoscan.set_active(self.app.profiles.get_setting("auto_scan_on_startup", True))
            if hasattr(self, 'sw_ids_always'):
                self.sw_ids_always.set_active(self.app.profiles.get_setting("ids_always_monitor", True))
            rate_val = self.app.profiles.get_setting("monitor_refresh_ms", 2000)
            rate_idx = 0 if rate_val == 1000 else (2 if rate_val == 4000 else 1)
            self.combo_rate.set_selected(rate_idx)
            # Update firewalld status and version dynamically on refresh
            if hasattr(self, 'lbl_fw_st') and self.lbl_fw_st:
                self.lbl_fw_st.set_label(self.app.core.get_state())
                self.lbl_fw_st.set_css_classes(["status-good" if self.app.core.is_running() else "status-bad"])
            cfg_version = self._read_version_from_config()
            cfg_codename = self._read_codename_from_config()
            if hasattr(self, 'lbl_version_badge') and self.lbl_version_badge:
                self.lbl_version_badge.set_label(f"v{cfg_version} {cfg_codename}")
            if hasattr(self, 'row_version') and self.row_version:
                self.row_version.set_subtitle(f"Release {cfg_version} ({cfg_codename})")
        finally:
            self._syncing = False
