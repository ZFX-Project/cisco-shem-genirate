#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
autolayout.py — Multi-tier Barycenter Hierarchical Autolayout for Cisco Packet Tracer.

Places devices cleanly across 5 semantic tiers:
  Tier 0 (y=75)  : Cloud / ISP / WAN
  Tier 1 (y=190) : Core / Edge Routers & Firewalls (ASA)
  Tier 2 (y=320) : Distribution / Multilayer L3 Switches (3560 / 3650)
  Tier 3 (y=430) : Access Switches (2960) & Access Points / WLC
  Tier 4 (y=560) : End Hosts (PC, Server, Laptop, Printer, Smartphone, IP Phone)

Minimizes cable crossings via 2-pass barycenter ordering and places disconnected
components cleanly side by side.
"""
from __future__ import annotations

import json
import random
import sys
from collections import deque
from pathlib import Path

CLOUD_KEYS = ("cloud", "wan", "internet", "isp")
ROUTER_KEYS = ("router", "2911", "1841", "2811", "1941", "2901", "4321", "4331", "isr", "819", "829", "asa", "5505", "5506")
L3_SWITCH_KEYS = ("3560", "3650", "multilayer", "mls", "core-sw", "dist")
SWITCH_KEYS = ("switch", "2960", "2950", "ie-2000", "bridge", "hub")
AP_KEYS = ("accesspoint", "access point", "ap-", "-ap", "wlc", "lap-pt", "3702", "wireless router", "homerouter")
HOST_KEYS = ("pc", "server", "srv", "laptop", "smartphone", "tablet", "printer", "phone", "cli", "host", "workstation")

_TIER_Y = {
    "cloud": 75,
    "router": 185,
    "l3switch": 310,
    "switch": 405,
    "ap": 405,
    "host": 555,
}
_X_STEP = 185
_MIN_DIST = 105
_BLOCK_GAP = 150


def classify(device: dict) -> str:
    """Return tier: 'cloud' | 'router' | 'l3switch' | 'switch' | 'ap' | 'host'."""
    model = str(device.get("model", "")).lower()
    tpl = str(device.get("template", "")).lower()
    name = str(device.get("name", "")).lower()
    mt = f"{model} {tpl}"
    full = f"{mt} {name}"

    if any(k in mt for k in ("cloud",)) or name in ("isp", "wan", "internet", "cloud"):
        return "cloud"
    if any(k in mt for k in L3_SWITCH_KEYS) or any(k in name for k in ("mls", "l3sw", "core-sw")):
        return "l3switch"
    if any(k in mt for k in AP_KEYS):
        return "ap"
    if any(k in mt for k in ROUTER_KEYS):
        return "router"
    if any(k in mt for k in SWITCH_KEYS):
        return "switch"
    if any(k in mt for k in HOST_KEYS):
        return "host"
    # Fallback to name heuristics
    if any(k in full for k in CLOUD_KEYS):
        return "cloud"
    if any(k in full for k in ROUTER_KEYS):
        return "router"
    if any(k in full for k in AP_KEYS):
        return "ap"
    if any(k in full for k in SWITCH_KEYS):
        return "switch"
    if any(k in full for k in HOST_KEYS):
        return "host"
    return "switch"


def _index(spec: dict) -> tuple[dict[str, dict], dict[str, list[str]]]:
    devices = {d["name"]: d for d in spec.get("devices", []) if d.get("name")}
    adj: dict[str, list[str]] = {n: [] for n in devices}
    for l in spec.get("links", []):
        a, b = l.get("from"), l.get("to")
        if a in devices and b in devices and b != a:
            if b not in adj[a]:
                adj[a].append(b)
            if a not in adj[b]:
                adj[b].append(a)
    return devices, adj


def needs_layout(spec: dict) -> bool:
    devices = spec.get("devices", [])
    if not devices:
        return False
    pts: list[tuple[float, float]] = []
    for d in devices:
        if "x" not in d or "y" not in d:
            return True
        try:
            pts.append((float(d["x"]), float(d["y"])))
        except (TypeError, ValueError):
            return True
    for i in range(len(pts)):
        for j in range(i + 1, len(pts)):
            dx, dy = pts[i][0] - pts[j][0], pts[i][1] - pts[j][1]
            if (dx * dx + dy * dy) ** 0.5 < _MIN_DIST:
                return True
    return False


def apply_layout(spec: dict, force: bool = True) -> list[str]:
    """Arrange devices in hierarchical tiers with barycenter crossing minimization."""
    if not force and not needs_layout(spec):
        return []
    devices, adj = _index(spec)
    if not devices:
        return []

    names = [d["name"] for d in spec.get("devices", []) if d.get("name")]
    idx_map = {n: i for i, n in enumerate(names)}
    cls = {n: classify(devices[n]) for n in names}

    # Connected components
    comp_of: dict[str, int] = {}
    comps: list[list[str]] = []
    for n in names:
        if n in comp_of:
            continue
        cid = len(comps)
        comp: list[str] = []
        dq = deque([n])
        comp_of[n] = cid
        while dq:
            cur = dq.popleft()
            comp.append(cur)
            for nb in adj[cur]:
                if nb not in comp_of:
                    comp_of[nb] = cid
                    dq.append(nb)
        comps.append(comp)

    notes = ["раскладка: авто (многоуровневая иерархия + минимизация пересечений)"]
    x_cursor = 140.0

    for comp in comps:
        by_y: dict[int, list[str]] = {}
        for n in comp:
            by_y.setdefault(_TIER_Y[cls[n]], []).append(n)

        # Compress empty middle tiers so simple topologies stay compact and aesthetic
        present_ys = sorted(by_y.keys())
        compact_y_map = {orig_y: 110 + i * 165 for i, orig_y in enumerate(present_ys)}
        tiers: list[list[str]] = [sorted(by_y[y], key=lambda x: idx_map[x]) for y in present_ys]

        # 2-pass barycenter ordering (top-down then bottom-up) to reduce link crossings
        pos_in_tier: dict[str, float] = {}
        for t in tiers:
            for i, n in enumerate(t):
                pos_in_tier[n] = float(i)

        for _ in range(3):
            # Top-down
            for ti in range(1, len(tiers)):
                def _bary_up(node: str) -> tuple[float, int]:
                    nbs = [pos_in_tier[nb] for nb in adj[node] if nb in pos_in_tier and nb in tiers[ti - 1]]
                    if not nbs:
                        nbs = [pos_in_tier[nb] for nb in adj[node] if nb in pos_in_tier]
                    return (sum(nbs) / len(nbs) if nbs else pos_in_tier[node], idx_map[node])
                tiers[ti].sort(key=_bary_up)
                for i, n in enumerate(tiers[ti]):
                    pos_in_tier[n] = float(i)
            # Bottom-up
            for ti in range(len(tiers) - 2, -1, -1):
                def _bary_down(node: str) -> tuple[float, int]:
                    nbs = [pos_in_tier[nb] for nb in adj[node] if nb in pos_in_tier and nb in tiers[ti + 1]]
                    return (sum(nbs) / len(nbs) if nbs else pos_in_tier[node], idx_map[node])
                tiers[ti].sort(key=_bary_down)
                for i, n in enumerate(tiers[ti]):
                    pos_in_tier[n] = float(i)

        widest = max(len(t) for t in tiers)
        block_w = max(widest * _X_STEP, 240)
        cx = x_cursor + block_w / 2.0

        for orig_y, members in zip(present_ys, tiers):
            y_val = compact_y_map[orig_y]
            span = len(members) * _X_STEP
            for i, n in enumerate(members):
                devices[n]["x"] = round(cx - span / 2.0 + _X_STEP / 2.0 + i * _X_STEP)
                devices[n]["y"] = y_val

        x_cursor += block_w + _BLOCK_GAP

    if len(comps) > 1:
        notes.append(f"раскладка: {len(comps)} несвязных компонент размещены отдельными блоками")
    return notes


def apply_human_jitter(spec: dict, *, strength: float = 1.0, seed: int | None = None) -> list[str]:
    """Slightly offset device coordinates to look naturally hand-placed without overlapping."""
    devs = [d for d in (spec.get("devices") or []) if d.get("name")]
    if not devs:
        return []
    if needs_layout(spec):
        apply_layout(spec, force=False)

    rng = random.Random(seed)
    global_dx = rng.randint(10, 40) * strength
    global_dy = rng.randint(8, 30) * strength
    min_dist = 88.0

    placed: list[tuple[float, float]] = []
    notes: list[str] = []
    for d in devs:
        orig_x = float(d.get("x", 150))
        orig_y = float(d.get("y", 150))
        best_x, best_y = orig_x + global_dx, orig_y + global_dy
        for attempt in range(18):
            scale = strength * (1.0 if attempt < 12 else 0.6)
            dx = rng.choice([-1, 1]) * rng.uniform(16.0, 42.0) * scale
            dy = rng.choice([-1, 1]) * rng.uniform(12.0, 30.0) * scale
            cand_x = max(65.0, round(orig_x + global_dx + dx))
            cand_y = max(65.0, round(orig_y + global_dy + dy))
            if all(((cand_x - px) ** 2 + (cand_y - py) ** 2) ** 0.5 >= min_dist for px, py in placed):
                best_x, best_y = cand_x, cand_y
                break
        else:
            best_x = max(65.0, round(best_x))
            best_y = max(65.0, round(best_y))
            while any(((best_x - px) ** 2 + (best_y - py) ** 2) ** 0.5 < min_dist for px, py in placed):
                best_x += 32.0

        d["x"] = int(round(best_x))
        d["y"] = int(round(best_y))
        placed.append((float(d["x"]), float(d["y"])))
        notes.append(f"{d['name']}: ({int(orig_x)}, {int(orig_y)}) -> ({d['x']}, {d['y']})")
    return notes


def main(argv=None) -> int:
    import argparse

    ap = argparse.ArgumentParser(description="Apply hierarchical autolayout to a lab spec JSON")
    ap.add_argument("spec")
    ap.add_argument("-o", "--output")
    args = ap.parse_args(argv)

    spec = json.loads(Path(args.spec).read_text(encoding="utf-8"))
    notes = apply_layout(spec)
    for n in notes:
        print(n)
    out = args.output or args.spec
    Path(out).write_text(json.dumps(spec, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
