"""
Vitorius Firewall - 3D "Gibson" Cyber-City IDS Visualization Engine
Renders an interactive 3D perspective city using native PyCairo + GTK4 DrawingArea:
  - Translucent neon wireframe skyscraper districts (Host Citadels & Attacker Towers)
  - Clipping-safe 3D perspective floor grid with animated avenue data pulses
  - Animated 3D parabolic attack beams, packet orbs, and rooftop impact ripples
  - Rotating 3D Photonic Coherence orbital rings around the host core
  - Mouse orbit/pan/scroll + WASD/Arrow fly-through + click-to-inspect tower picking
"""

import math
import time
from typing import Callable, Optional

import cairo
import gi

gi.require_version('Gtk', '4.0')
from gi.repository import Gdk, GLib, Gtk


def _vec_sub(a: tuple[float, float, float], b: tuple[float, float, float]) -> tuple[float, float, float]:
    return (a[0] - b[0], a[1] - b[1], a[2] - b[2])


def _vec_dot(a: tuple[float, float, float], b: tuple[float, float, float]) -> float:
    return a[0] * b[0] + a[1] * b[1] + a[2] * b[2]


def _vec_cross(a: tuple[float, float, float], b: tuple[float, float, float]) -> tuple[float, float, float]:
    return (
        a[1] * b[2] - a[2] * b[1],
        a[2] * b[0] - a[0] * b[2],
        a[0] * b[1] - a[1] * b[0],
    )


def _vec_norm(v: tuple[float, float, float]) -> tuple[float, float, float]:
    mag = math.sqrt(v[0] * v[0] + v[1] * v[1] + v[2] * v[2])
    if mag < 1e-9:
        return (0.0, 0.0, 1.0)
    return (v[0] / mag, v[1] / mag, v[2] / mag)


def _build_ambient_skyline() -> list[dict]:
    """Generate deterministic distant horizon wireframe monoliths for Gibson city depth."""
    blocks = []
    ring_r = 21.5
    count = 28
    for idx in range(count):
        ang = (2.0 * math.pi * idx) / count
        x = round(math.cos(ang) * ring_r, 2)
        z = round(math.sin(ang) * ring_r, 2)
        h = 2.0 + ((idx * 7) % 6) * 0.95
        blocks.append({
            'id': f'ambient:{idx}',
            'x': x,
            'z': z,
            'height': h,
            'width': 1.35,
            'color_rgb': (0.08, 0.38, 0.72),
            'node_type': 'ambient',
            'label': '',
            'sublabel': '',
            'hit_count': 0,
            'blocked': False,
        })
    return blocks


AMBIENT_MONOLITHS = _build_ambient_skyline()


class CyberCityRenderer:
    """Stateless-capable 3D perspective renderer for the Cyber-City IDS snapshot."""

    NEAR_Z = 0.45

    def __init__(self):
        self.cam_yaw = 0.65
        self.cam_pitch = 0.46
        self.cam_dist = 23.5
        self.target_x = 0.0
        self.target_y = 1.8
        self.target_z = 0.0
        self.autopilot = True
        self.selected_node_id: Optional[str] = None
        self.hovered_node_id: Optional[str] = None
        self.hit_boxes: list[tuple[float, float, float, float, dict]] = []

    def reset_camera(self):
        self.cam_yaw = 0.65
        self.cam_pitch = 0.46
        self.cam_dist = 23.5
        self.target_x = 0.0
        self.target_y = 1.8
        self.target_z = 0.0

    def fly_step(self, forward_amt: float, right_amt: float, up_amt: float):
        """Move camera target in camera-relative horizontal plane & altitude."""
        fx = -math.sin(self.cam_yaw)
        fz = -math.cos(self.cam_yaw)
        rx = math.cos(self.cam_yaw)
        rz = -math.sin(self.cam_yaw)
        self.target_x = max(-22.0, min(22.0, self.target_x + fx * forward_amt + rx * right_amt))
        self.target_z = max(-22.0, min(22.0, self.target_z + fz * forward_amt + rz * right_amt))
        self.target_y = max(0.2, min(14.0, self.target_y + up_amt))

    def _camera_basis(self):
        cp = math.cos(self.cam_pitch)
        sp = math.sin(self.cam_pitch)
        cy = math.cos(self.cam_yaw)
        sy = math.sin(self.cam_yaw)

        eye = (
            self.target_x + self.cam_dist * cp * sy,
            self.target_y + self.cam_dist * sp,
            self.target_z + self.cam_dist * cp * cy,
        )
        target = (self.target_x, self.target_y, self.target_z)
        forward = _vec_norm(_vec_sub(target, eye))
        right = _vec_norm(_vec_cross(forward, (0.0, 1.0, 0.0)))
        cam_up = _vec_cross(right, forward)
        return eye, right, cam_up, forward

    def _to_cam(
        self,
        pt: tuple[float, float, float],
        eye: tuple[float, float, float],
        right: tuple[float, float, float],
        cam_up: tuple[float, float, float],
        forward: tuple[float, float, float],
    ) -> tuple[float, float, float]:
        d = _vec_sub(pt, eye)
        return (_vec_dot(d, right), _vec_dot(d, cam_up), _vec_dot(d, forward))

    @staticmethod
    def _proj_cam(
        cam_pt: tuple[float, float, float],
        width: float,
        height: float,
        fov_scale: float,
    ) -> Optional[tuple[float, float, float]]:
        cx, cy, cz = cam_pt
        if cz < CyberCityRenderer.NEAR_Z:
            return None
        return (
            width * 0.5 + (cx / cz) * fov_scale,
            height * 0.54 - (cy / cz) * fov_scale,
            cz,
        )

    def _draw_clipped_segment(
        self,
        ctx: cairo.Context,
        p1: tuple[float, float, float],
        p2: tuple[float, float, float],
        eye, right, cam_up, forward,
        width: float,
        height: float,
        fov_scale: float,
    ):
        c1 = self._to_cam(p1, eye, right, cam_up, forward)
        c2 = self._to_cam(p2, eye, right, cam_up, forward)
        z1, z2 = c1[2], c2[2]
        nz = self.NEAR_Z
        if z1 < nz and z2 < nz:
            return
        if z1 < nz:
            t = (nz - z1) / (z2 - z1)
            c1 = (c1[0] + (c2[0] - c1[0]) * t, c1[1] + (c2[1] - c1[1]) * t, nz)
        elif z2 < nz:
            t = (nz - z2) / (z1 - z2)
            c2 = (c2[0] + (c1[0] - c2[0]) * t, c2[1] + (c1[1] - c2[1]) * t, nz)

        s1 = self._proj_cam(c1, width, height, fov_scale)
        s2 = self._proj_cam(c2, width, height, fov_scale)
        if s1 and s2:
            ctx.move_to(s1[0], s1[1])
            ctx.line_to(s2[0], s2[1])

    def _draw_floor_grid(self, ctx: cairo.Context, eye, right, cam_up, forward, width, height, fov_scale, anim_t: float):
        grid_max = 22.0
        step = 2.0

        # Regular city blocks grid
        ctx.set_line_width(1.0)
        ctx.set_source_rgba(0.0, 0.72, 0.96, 0.16)
        v = -grid_max
        while v <= grid_max + 0.01:
            self._draw_clipped_segment(ctx, (v, 0.0, -grid_max), (v, 0.0, grid_max), eye, right, cam_up, forward, width, height, fov_scale)
            self._draw_clipped_segment(ctx, (-grid_max, 0.0, v), (grid_max, 0.0, v), eye, right, cam_up, forward, width, height, fov_scale)
            v += step
        ctx.stroke()

        # Primary cyber-highways along X=0, Z=0, and +/-6
        ctx.set_line_width(1.6)
        ctx.set_source_rgba(0.0, 0.95, 1.0, 0.34)
        for av in (-6.0, 0.0, 6.0):
            self._draw_clipped_segment(ctx, (av, 0.01, -grid_max), (av, 0.01, grid_max), eye, right, cam_up, forward, width, height, fov_scale)
            self._draw_clipped_segment(ctx, (-grid_max, 0.01, av), (grid_max, 0.01, av), eye, right, cam_up, forward, width, height, fov_scale)
        ctx.stroke()

        # Animated street data-pulses rushing along primary avenues
        ctx.set_line_width(2.4)
        ctx.set_source_rgba(0.35, 1.0, 0.95, 0.72)
        for lane_idx, av in enumerate((-6.0, 0.0, 6.0)):
            pos = ((anim_t * (5.5 + lane_idx * 1.3) + lane_idx * 9.0) % (grid_max * 2.0)) - grid_max
            p_end = min(grid_max, pos + 2.6)
            self._draw_clipped_segment(ctx, (av, 0.02, pos), (av, 0.02, p_end), eye, right, cam_up, forward, width, height, fov_scale)
            self._draw_clipped_segment(ctx, (pos, 0.02, av), (p_end, 0.02, av), eye, right, cam_up, forward, width, height, fov_scale)
        ctx.stroke()

    def _draw_photonic_rings(self, ctx: cairo.Context, coherence_score: float, eye, right, cam_up, forward, width, height, fov_scale, anim_t: float):
        if coherence_score >= 90.0:
            col = (0.0, 0.95, 0.85, 0.55)
        elif coherence_score >= 70.0:
            col = (1.0, 0.76, 0.1, 0.65)
        else:
            col = (1.0, 0.18, 0.38, 0.8)

        segs = 32
        for ring_i, (radius, y_base, tilt, spd) in enumerate(((2.55, 1.2, 0.14, 0.45), (5.05, 0.35, -0.06, -0.28))):
            ctx.set_line_width(1.6 if ring_i == 0 else 1.2)
            ctx.set_source_rgba(*col)
            rot = anim_t * spd
            for i in range(segs):
                a1 = rot + (2.0 * math.pi * i) / segs
                a2 = rot + (2.0 * math.pi * (i + 1)) / segs
                p1 = (math.cos(a1) * radius, y_base + math.sin(a1) * tilt * radius * 0.25, math.sin(a1) * radius)
                p2 = (math.cos(a2) * radius, y_base + math.sin(a2) * tilt * radius * 0.25, math.sin(a2) * radius)
                self._draw_clipped_segment(ctx, p1, p2, eye, right, cam_up, forward, width, height, fov_scale)
            ctx.stroke()

    def _draw_skyscraper(
        self,
        ctx: cairo.Context,
        node: dict,
        eye, right, cam_up, forward,
        width: float,
        height: float,
        fov_scale: float,
        anim_t: float,
    ):
        cx = float(node['x'])
        cz = float(node['z'])
        h = float(node['height'])
        hw = float(node.get('width', 1.0)) * 0.5
        r, g, b = node.get('color_rgb', (0.0, 0.9, 1.0))
        is_ambient = (node.get('node_type') == 'ambient')
        is_selected = (node.get('id') == self.selected_node_id)
        is_hovered = (node.get('id') == self.hovered_node_id)

        verts_w = [
            (cx - hw, 0.0, cz - hw),  # 0: front-left bottom
            (cx + hw, 0.0, cz - hw),  # 1: front-right bottom
            (cx + hw, 0.0, cz + hw),  # 2: back-right bottom
            (cx - hw, 0.0, cz + hw),  # 3: back-left bottom
            (cx - hw, h,   cz - hw),  # 4: front-left top
            (cx + hw, h,   cz - hw),  # 5: front-right top
            (cx + hw, h,   cz + hw),  # 6: back-right top
            (cx - hw, h,   cz + hw),  # 7: back-left top
        ]

        proj = []
        for v in verts_w:
            cam_v = self._to_cam(v, eye, right, cam_up, forward)
            pv = self._proj_cam(cam_v, width, height, fov_scale)
            if pv is None:
                return
            proj.append(pv)

        # Track screen-space clickable bounding box
        if not is_ambient:
            xs = [p[0] for p in proj]
            ys = [p[1] for p in proj]
            self.hit_boxes.append((min(xs) - 4, min(ys) - 4, max(xs) + 4, max(ys) + 4, node))

        faces = [
            ((0, 1, 5, 4), (0.0, 0.0, -1.0), (cx, h * 0.5, cz - hw), 0.24),
            ((1, 2, 6, 5), (1.0, 0.0, 0.0),  (cx + hw, h * 0.5, cz), 0.19),
            ((2, 3, 7, 6), (0.0, 0.0, 1.0),  (cx, h * 0.5, cz + hw), 0.16),
            ((3, 0, 4, 7), (-1.0, 0.0, 0.0), (cx - hw, h * 0.5, cz), 0.21),
            ((4, 5, 6, 7), (0.0, 1.0, 0.0),  (cx, h, cz),            0.34),
        ]

        fill_mult = 0.35 if is_ambient else (1.35 if is_selected else (1.15 if is_hovered else 1.0))
        edge_alpha = 0.26 if is_ambient else (1.0 if is_selected else (0.95 if is_hovered else 0.82))

        for idxs, normal, fcenter, base_alpha in faces:
            if _vec_dot(normal, _vec_sub(eye, fcenter)) <= 0.0:
                continue
            pts = [proj[i] for i in idxs]
            ctx.move_to(pts[0][0], pts[0][1])
            for p in pts[1:]:
                ctx.line_to(p[0], p[1])
            ctx.close_path()
            ctx.set_source_rgba(r, g, b, min(0.65, base_alpha * fill_mult))
            ctx.fill_preserve()
            ctx.set_line_width(2.0 if is_selected else (1.0 if is_ambient else 1.35))
            ctx.set_source_rgba(min(1.0, r + 0.2), min(1.0, g + 0.2), min(1.0, b + 0.2), edge_alpha)
            ctx.stroke()

        # Draw internal Gibson glowing data floor slices on active towers
        if not is_ambient and h > 1.2:
            ctx.set_line_width(0.85)
            ctx.set_source_rgba(min(1.0, r + 0.25), min(1.0, g + 0.25), min(1.0, b + 0.25), 0.42)
            floor_y = 0.75
            while floor_y < h - 0.3:
                ring_w = [
                    (cx - hw, floor_y, cz - hw),
                    (cx + hw, floor_y, cz - hw),
                    (cx + hw, floor_y, cz + hw),
                    (cx - hw, floor_y, cz + hw),
                ]
                ring_p = [self._proj_cam(self._to_cam(v, eye, right, cam_up, forward), width, height, fov_scale) for v in ring_w]
                if all(ring_p):
                    ctx.move_to(ring_p[0][0], ring_p[0][1])
                    for rp in ring_p[1:]:
                        ctx.line_to(rp[0], rp[1])
                    ctx.close_path()
                    ctx.stroke()
                floor_y += 0.75

        # Rooftop beacon & blocked indicator
        if not is_ambient:
            top_pt = self._proj_cam(self._to_cam((cx, h + 0.18, cz), eye, right, cam_up, forward), width, height, fov_scale)
            if top_pt:
                pulse = 0.55 + 0.45 * math.sin(anim_t * 4.5 + cx + cz)
                rad = 4.2 if (is_selected or node.get('hit_count', 0) > 0) else 2.5
                ctx.arc(top_pt[0], top_pt[1], rad + pulse * 1.5, 0, 2.0 * math.pi)
                ctx.set_source_rgba(r, g, b, 0.28 * pulse)
                ctx.fill()
                ctx.arc(top_pt[0], top_pt[1], 2.2, 0, 2.0 * math.pi)
                ctx.set_source_rgba(1.0, 1.0, 1.0, 0.95)
                ctx.fill()

                # Selection targeting bracket
                if is_selected:
                    xs = [p[0] for p in proj]
                    ys = [p[1] for p in proj]
                    bx1, by1, bx2, by2 = min(xs) - 7, min(ys) - 7, max(xs) + 7, max(ys) + 7
                    ctx.set_line_width(1.8)
                    ctx.set_source_rgba(1.0, 0.95, 0.35, 0.95)
                    blen = 9.0
                    for px, py, dx, dy in (
                        (bx1, by1, 1, 1), (bx2, by1, -1, 1), (bx1, by2, 1, -1), (bx2, by2, -1, -1)
                    ):
                        ctx.move_to(px + dx * blen, py)
                        ctx.line_to(px, py)
                        ctx.line_to(px, py + dy * blen)
                    ctx.stroke()

                # Crisp floating label when close enough, selected, hovered, or high-priority
                if top_pt[2] < 29.0 or is_selected or is_hovered or node.get('node_type') == 'host_core':
                    lbl = node.get('label', '')
                    if lbl:
                        ctx.select_font_face("monospace", cairo.FONT_SLANT_NORMAL, cairo.FONT_WEIGHT_BOLD)
                        ctx.set_font_size(10.5 if is_selected else 9.5)
                        ext = ctx.text_extents(lbl)
                        tx = top_pt[0] - ext.width * 0.5
                        ty = top_pt[1] - 11.0
                        ctx.set_source_rgba(0.02, 0.05, 0.12, 0.78)
                        ctx.rectangle(tx - 4, ty - ext.height - 3, ext.width + 8, ext.height + 6)
                        ctx.fill()
                        ctx.set_source_rgba(0.95, 0.98, 1.0, 0.95 if not node.get('blocked') else 0.7)
                        ctx.move_to(tx, ty)
                        ctx.show_text(lbl)

    def _draw_attack_beams(self, ctx: cairo.Context, snapshot: dict, eye, right, cam_up, forward, width, height, fov_scale, anim_t: float):
        node_map = {n['id']: n for n in snapshot.get('nodes', [])}
        for idx, beam in enumerate(snapshot.get('beams', [])):
            src = node_map.get(beam['src_id'])
            dst = node_map.get(beam['dst_id'])
            if not src or not dst:
                continue

            sx, sz, sh = float(src['x']), float(src['z']), float(src['height'])
            dx, dz, dh = float(dst['x']), float(dst['z']), float(dst['height']) * 0.85
            peak = max(sh, dh) + 2.4 + (idx % 3) * 0.65
            r, g, b = beam.get('color_rgb', (1.0, 0.2, 0.45))
            alpha = 0.35 + 0.55 * float(beam.get('intensity', 0.8))

            arc_pts_w = []
            steps = 14
            for s in range(steps + 1):
                t = s / steps
                u = 1.0 - t
                px = u * sx + t * dx
                pz = u * sz + t * dz
                py = (u * u) * sh + 2.0 * u * t * peak + (t * t) * dh
                arc_pts_w.append((px, py, pz))

            ctx.set_line_width(1.7)
            ctx.set_source_rgba(r, g, b, alpha)
            for s in range(steps):
                self._draw_clipped_segment(
                    ctx, arc_pts_w[s], arc_pts_w[s + 1],
                    eye, right, cam_up, forward, width, height, fov_scale,
                )
            ctx.stroke()

            # Animated packet orb flying along the parabolic beam
            orb_t = (anim_t * (0.65 + (idx % 4) * 0.12) + idx * 0.19) % 1.0
            ou = 1.0 - orb_t
            ox = ou * sx + orb_t * dx
            oz = ou * sz + orb_t * dz
            oy = (ou * ou) * sh + 2.0 * ou * orb_t * peak + (orb_t * orb_t) * dh
            op = self._proj_cam(self._to_cam((ox, oy, oz), eye, right, cam_up, forward), width, height, fov_scale)
            if op:
                ctx.arc(op[0], op[1], 5.5, 0, 2.0 * math.pi)
                ctx.set_source_rgba(r, g, b, 0.35)
                ctx.fill()
                ctx.arc(op[0], op[1], 2.6, 0, 2.0 * math.pi)
                ctx.set_source_rgba(1.0, 0.98, 0.9, 0.98)
                ctx.fill()

    def _draw_hud(self, ctx: cairo.Context, snapshot: dict, width: float, height: float):
        summary = snapshot.get('summary', {})
        ctx.select_font_face("monospace", cairo.FONT_SLANT_NORMAL, cairo.FONT_WEIGHT_BOLD)
        ctx.set_font_size(11.0)
        top_txt = (
            f"GIBSON 3D IDS MATRIX  |  EVENTS: {summary.get('window_events', 0)}  |  "
            f"SOURCES: {summary.get('attackers_count', 0)}  |  "
            f"YAW {math.degrees(self.cam_yaw) % 360:05.1f}°  DIST {self.cam_dist:.1f}"
            + ("  [AUTOPILOT]" if self.autopilot else "  [MANUAL]")
        )
        ctx.set_source_rgba(0.02, 0.05, 0.12, 0.72)
        ctx.rectangle(10, 10, min(width - 20, len(top_txt) * 6.9 + 18), 24)
        ctx.fill()
        ctx.set_source_rgba(0.15, 0.92, 1.0, 0.95)
        ctx.move_to(18, 26)
        ctx.show_text(top_txt)

        # Bottom controls & spectral legend
        ctx.select_font_face("monospace", cairo.FONT_SLANT_NORMAL, cairo.FONT_WEIGHT_NORMAL)
        ctx.set_font_size(10.0)
        legend = "CYAN: Core/Service  |  CRIMSON: Kernel Probe  |  AMBER: Honeypot  |  VIOLET: Photonic  |  LIME: Lineage"
        controls = "Drag: Orbit  •  Right-Drag / WASD / Arrows: Fly  •  Scroll: Zoom  •  Space: Autopilot  •  Click Tower: Inspect"
        ctx.set_source_rgba(0.02, 0.05, 0.12, 0.72)
        ctx.rectangle(10, height - 46, min(width - 20, 690), 38)
        ctx.fill()
        ctx.set_source_rgba(0.78, 0.9, 1.0, 0.9)
        ctx.move_to(18, height - 30)
        ctx.show_text(legend)
        ctx.set_source_rgba(0.5, 0.72, 0.9, 0.85)
        ctx.move_to(18, height - 14)
        ctx.show_text(controls)

    def render_to_context(
        self,
        ctx: cairo.Context,
        width: float,
        height: float,
        snapshot: dict,
        anim_t: float = 0.0,
    ):
        """Render one full 3D cyber-city frame onto a Cairo context."""
        if width <= 2 or height <= 2:
            return
        self.hit_boxes.clear()

        # Deep cyber-sky vertical gradient
        sky = cairo.LinearGradient(0, 0, 0, height)
        sky.add_color_stop_rgb(0.0, 0.015, 0.025, 0.065)
        sky.add_color_stop_rgb(0.55, 0.03, 0.06, 0.14)
        sky.add_color_stop_rgb(1.0, 0.015, 0.03, 0.08)
        ctx.set_source(sky)
        ctx.paint()

        fov_scale = min(width, height) * 1.15
        eye, right, cam_up, forward = self._camera_basis()

        self._draw_floor_grid(ctx, eye, right, cam_up, forward, width, height, fov_scale, anim_t)

        core_nodes = [n for n in snapshot.get('nodes', []) if n.get('node_type') == 'host_core']
        coh_score = float(core_nodes[0].get('coherence_score', 100.0)) if core_nodes else 100.0
        self._draw_photonic_rings(ctx, coh_score, eye, right, cam_up, forward, width, height, fov_scale, anim_t)

        all_towers = list(AMBIENT_MONOLITHS) + list(snapshot.get('nodes', []))
        # Painter's algorithm Z-sort: farthest towers drawn first
        all_towers.sort(
            key=lambda n: (n['x'] - eye[0]) ** 2 + (n['z'] - eye[2]) ** 2,
            reverse=True,
        )
        for node in all_towers:
            self._draw_skyscraper(ctx, node, eye, right, cam_up, forward, width, height, fov_scale, anim_t)

        self._draw_attack_beams(ctx, snapshot, eye, right, cam_up, forward, width, height, fov_scale, anim_t)
        self._draw_hud(ctx, snapshot, width, height)

    def pick_node(self, mx: float, my: float) -> Optional[dict]:
        """Return the front-most clickable tower under screen coordinates (mx, my)."""
        for x1, y1, x2, y2, node in reversed(self.hit_boxes):
            if x1 <= mx <= x2 and y1 <= my <= y2:
                return node
        return None


class CyberCityWidget(Gtk.DrawingArea):
    """Interactive GTK4 3D Cyber-City widget with orbit, fly-through, zoom, and tower picking."""

    def __init__(self, on_node_selected: Optional[Callable[[Optional[dict]], None]] = None):
        super().__init__()
        self.renderer = CyberCityRenderer()
        self.on_node_selected = on_node_selected
        self._snapshot: dict = {'nodes': [], 'beams': [], 'summary': {}}
        self._start_time = time.monotonic()
        self._last_tick = self._start_time
        self._anim_tag: Optional[int] = None
        self._drag_mode: Optional[str] = None
        self._drag_last = (0.0, 0.0)
        self._drag_max = 0.0
        self._pressed_keys: set[str] = set()

        self.set_hexpand(True)
        self.set_vexpand(True)
        self.set_content_height(430)
        self.set_focusable(True)
        self.set_draw_func(self._on_draw)

        # Left drag: orbit camera
        drag_orbit = Gtk.GestureDrag()
        drag_orbit.set_button(1)
        drag_orbit.connect("drag-begin", lambda g, x, y: self._on_drag_begin('orbit', x, y))
        drag_orbit.connect("drag-update", self._on_drag_update)
        drag_orbit.connect("drag-end", lambda g, dx, dy: self._on_drag_end())
        self.add_controller(drag_orbit)

        # Right/Middle drag: fly/pan across streets
        drag_pan = Gtk.GestureDrag()
        drag_pan.set_button(3)
        drag_pan.connect("drag-begin", lambda g, x, y: self._on_drag_begin('pan', x, y))
        drag_pan.connect("drag-update", self._on_drag_update)
        drag_pan.connect("drag-end", lambda g, dx, dy: self._on_drag_end())
        self.add_controller(drag_pan)

        # Click tower picking
        click = Gtk.GestureClick()
        click.set_button(1)
        click.connect("released", self._on_click_released)
        self.add_controller(click)

        # Scroll zoom
        scroll = Gtk.EventControllerScroll.new(Gtk.EventControllerScrollFlags.VERTICAL)
        scroll.connect("scroll", self._on_scroll)
        self.add_controller(scroll)

        # Hover cursor highlight
        motion = Gtk.EventControllerMotion()
        motion.connect("motion", self._on_motion)
        self.add_controller(motion)

        # Keyboard fly-through (WASD / Arrows / Q / E / Space / R)
        key_ctrl = Gtk.EventControllerKey()
        key_ctrl.connect("key-pressed", self._on_key_pressed)
        key_ctrl.connect("key-released", self._on_key_released)
        self.add_controller(key_ctrl)

        self.connect("map", lambda w: self.start_animation())
        self.connect("unmap", lambda w: self.stop_animation())

    def set_snapshot(self, snapshot: dict):
        self._snapshot = snapshot or {'nodes': [], 'beams': [], 'summary': {}}
        self.queue_draw()

    def set_autopilot(self, enabled: bool):
        self.renderer.autopilot = bool(enabled)
        self.queue_draw()

    def start_animation(self):
        if self._anim_tag is None:
            self._last_tick = time.monotonic()
            self._anim_tag = GLib.timeout_add(33, self._on_anim_tick)

    def stop_animation(self):
        if self._anim_tag is not None:
            try:
                GLib.source_remove(self._anim_tag)
            except Exception:
                pass
            self._anim_tag = None

    def _on_anim_tick(self) -> bool:
        if not self.get_mapped():
            self._anim_tag = None
            return False
        now = time.monotonic()
        dt = min(0.1, max(0.001, now - self._last_tick))
        self._last_tick = now

        if self.renderer.autopilot and self._drag_mode is None and not self._pressed_keys:
            self.renderer.cam_yaw += dt * 0.16

        if self._pressed_keys:
            spd = dt * 12.0
            fwd = (spd if ('w' in self._pressed_keys or 'up' in self._pressed_keys) else 0.0) - (
                spd if ('s' in self._pressed_keys or 'down' in self._pressed_keys) else 0.0
            )
            rt = (spd if ('d' in self._pressed_keys or 'right' in self._pressed_keys) else 0.0) - (
                spd if ('a' in self._pressed_keys or 'left' in self._pressed_keys) else 0.0
            )
            up = (spd * 0.6 if 'e' in self._pressed_keys else 0.0) - (
                spd * 0.6 if 'q' in self._pressed_keys else 0.0
            )
            if fwd or rt or up:
                self.renderer.fly_step(fwd, rt, up)

        self.queue_draw()
        return True

    def _on_draw(self, area, ctx: cairo.Context, width: int, height: int):
        anim_t = time.monotonic() - self._start_time
        self.renderer.render_to_context(ctx, float(width), float(height), self._snapshot, anim_t=anim_t)

    def _on_drag_begin(self, mode: str, x: float, y: float):
        self.grab_focus()
        self._drag_mode = mode
        self._drag_last = (0.0, 0.0)
        self._drag_max = 0.0

    def _on_drag_update(self, gesture, offset_x: float, offset_y: float):
        self._drag_max = max(self._drag_max, abs(offset_x), abs(offset_y))
        dx = offset_x - self._drag_last[0]
        dy = offset_y - self._drag_last[1]
        self._drag_last = (offset_x, offset_y)
        if self._drag_mode == 'orbit':
            self.renderer.autopilot = False
            self.renderer.cam_yaw -= dx * 0.0085
            self.renderer.cam_pitch = max(0.1, min(1.38, self.renderer.cam_pitch + dy * 0.007))
        elif self._drag_mode == 'pan':
            self.renderer.autopilot = False
            self.renderer.fly_step(dy * 0.035, -dx * 0.035, 0.0)
        self.queue_draw()

    def _on_drag_end(self):
        self._drag_mode = None

    def _on_click_released(self, gesture, n_press: int, x: float, y: float):
        self.grab_focus()
        if self._drag_max > 5.0:
            return
        picked = self.renderer.pick_node(x, y)
        self.renderer.selected_node_id = picked['id'] if picked else None
        if self.on_node_selected:
            self.on_node_selected(picked)
        self.queue_draw()

    def _on_scroll(self, controller, dx: float, dy: float) -> bool:
        self.renderer.cam_dist = max(7.0, min(42.0, self.renderer.cam_dist + dy * 1.6))
        self.queue_draw()
        return True

    def _on_motion(self, controller, x: float, y: float):
        picked = self.renderer.pick_node(x, y)
        new_id = picked['id'] if picked else None
        if new_id != self.renderer.hovered_node_id:
            self.renderer.hovered_node_id = new_id
            self.queue_draw()

    def _on_key_pressed(self, controller, keyval: int, keycode: int, state) -> bool:
        name = (Gdk.keyval_name(keyval) or '').lower()
        if name == 'space':
            self.renderer.autopilot = not self.renderer.autopilot
            self.queue_draw()
            return True
        if name == 'r':
            self.renderer.reset_camera()
            self.queue_draw()
            return True
        if name in ('w', 'a', 's', 'd', 'q', 'e', 'up', 'down', 'left', 'right'):
            self.renderer.autopilot = False
            self._pressed_keys.add(name)
            return True
        return False

    def _on_key_released(self, controller, keyval: int, keycode: int, state):
        name = (Gdk.keyval_name(keyval) or '').lower()
        self._pressed_keys.discard(name)
