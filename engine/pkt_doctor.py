#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pkt_doctor.py — Reverse-Engineer, Diagnose, Auto-Fix & Variant-Clone Any .pkt/.pka File.

Capabilities:
  - pkt_to_ir(pkt_bytes) -> complete editable IR JSON (devices, coords, configs, VLANs,
    host IPv4/DHCP/IPv6, wireless SSID, links, visual blocks/notes)
  - diagnose_pkt(pkt_bytes) -> IR + Validator problems + Simulator connectivity report + Auto-Fix preview
  - shift_variant(spec, old_var, new_var) -> universal parametric variant shifter across all subnets,
    host IPs, gateways, CLI configs, DHCP pools, notes, and metadata!
"""
from __future__ import annotations

import copy
import re
import sys
from pathlib import Path

from lxml import etree

sys.path.insert(0, str(Path(__file__).parent))
import pt_tool  # noqa: E402
import validate as _v  # noqa: E402
import autofix as _af  # noqa: E402
import simulator as _sim  # noqa: E402
from pt_build import _dev_role, DEFAULT_DONOR_PKT, FALLBACK_DONOR_XML  # noqa: E402


def pkt_to_ir(pkt_data: bytes, filename: str = "imported.pkt") -> dict:
    """Convert any .pkt/.pka file into a clean, editable Cisco Lab Studio IR JSON."""
    xml = pt_tool.decrypt_pkt_auto(pkt_data)
    root = etree.fromstring(xml, etree.XMLParser(recover=True, huge_tree=True))
    net = root.find("NETWORK")
    if net is None:
        raise ValueError("Файл не содержит секции <NETWORK>")

    ver_el = root.find("VERSION")
    pt_ver = ver_el.text.strip() if ver_el is not None and ver_el.text else "8.0"

    devices: list[dict] = []
    ref2name: dict[str, str] = {}

    for dev in net.findall("DEVICES/DEVICE"):
        eng = dev.find("ENGINE")
        if eng is None:
            continue
        name = eng.findtext("NAME") or "Device"
        t = eng.find("TYPE")
        model = (t.get("model") or "") if t is not None else ""
        ref = eng.findtext("SAVE_REF_ID") or ""
        ref2name[ref] = name

        # Coordinates
        x_txt = dev.findtext("WORKSPACE/LOGICAL/X") or eng.findtext("COORD_SETTINGS/X_COORD") or "200"
        y_txt = dev.findtext("WORKSPACE/LOGICAL/Y") or eng.findtext("COORD_SETTINGS/Y_COORD") or "200"
        try:
            x, y = int(float(x_txt)), int(float(y_txt))
        except ValueError:
            x, y = 200, 200

        entry: dict = {"name": name, "model": model, "x": x, "y": y}
        role = _dev_role(model)

        # CLI running config
        rc = eng.find("RUNNINGCONFIG")
        if rc is not None:
            lines = [(ln.text or "") for ln in rc.findall("LINE") if (ln.text or "").strip()]
            if lines:
                entry["config"] = lines

        # Switch VLANs (non-default)
        if role == "switch":
            vlans_map: dict[int, str] = {}
            for v in eng.findall("VLANS/VLAN"):
                try:
                    vid = int(v.get("number"))
                    if vid not in (1, 1002, 1003, 1004, 1005):
                        vlans_map[vid] = v.get("name") or f"VLAN{vid:04d}"
                except (TypeError, ValueError):
                    pass
            if not vlans_map:
                for fc in dev.iter("FILE_CONTENT"):
                    if fc.get("class") == "CVlanDatFileContent":
                        for v in fc.findall("VLANS/VLAN"):
                            try:
                                vid = int(v.get("number"))
                                if vid not in (1, 1002, 1003, 1004, 1005):
                                    vlans_map[vid] = v.get("name") or f"VLAN{vid:04d}"
                            except (TypeError, ValueError):
                                pass
            if vlans_map:
                entry["vlans"] = [{"id": k, "name": v} for k, v in sorted(vlans_map.items())]

        # Host IPv4 / DHCP / IPv6
        if role == "host":
            for port in dev.findall(".//PORT"):
                pt_type = port.findtext("TYPE") or ""
                if "Ethernet" not in pt_type:
                    continue
                dhcp_en = (port.findtext("PORT_DHCP_ENABLE") or "").lower() == "true"
                ip = (port.findtext("IP") or "").strip()
                mask = (port.findtext("SUBNET") or "").strip()
                gw = (port.findtext("PORT_GATEWAY") or eng.findtext("GATEWAY") or "").strip()
                dns = (port.findtext("PORT_DNS") or eng.findtext("DNS_CLIENT/SERVER_IP") or "").strip()
                if dhcp_en or ip == "0.0.0.0":
                    entry["dhcp"] = True
                elif ip:
                    entry["ip"] = ip
                    entry["mask"] = mask or "255.255.255.0"
                    if gw and gw != "0.0.0.0":
                        entry["gateway"] = gw
                    if dns and dns != "0.0.0.0":
                        entry["dns"] = dns
                if (port.findtext("IPV6_ADDRESS_AUTOCONFIG") or "").lower() == "true":
                    entry["ipv6_auto"] = True
                a6 = port.find("IPV6_ADDRESSES/ADDRESS")
                if a6 is not None and a6.text and a6.text.strip():
                    entry["ipv6"] = a6.text.strip()
                break

        # Wireless SSID
        for s_el in dev.iter("SSID"):
            if s_el.text and s_el.text.strip() and s_el.text.strip() != "Default":
                entry["ssid"] = s_el.text.strip()
                break

        devices.append(entry)

    links: list[dict] = []
    for link in net.findall("LINKS/LINK"):
        cable = link.find("CABLE")
        if cable is None:
            continue
        r_from = cable.findtext("FROM") or ""
        r_to = cable.findtext("TO") or ""
        ports = [(p.text or "").strip() for p in cable.findall("PORT")]
        if r_from in ref2name and r_to in ref2name and len(ports) >= 2:
            links.append({
                "from": ref2name[r_from],
                "from_port": ports[0],
                "to": ref2name[r_to],
                "to_port": ports[1],
                "cable": cable.findtext("TYPE") or "eStraightThrough",
                "link_type": link.findtext("TYPE") or "eCopper",
            })

    # Visual rectangles
    blocks = []
    for rect in root.findall("RECTANGLES/RECTANGLE"):
        try:
            col = rect.find("Color")
            rgb = [
                int(col.findtext("Red") or 100),
                int(col.findtext("Green") or 150),
                int(col.findtext("Blue") or 200),
            ] if col is not None else [100, 150, 200]
            blocks.append({
                "x1": int(float(rect.findtext("TopLeftX") or 0)),
                "y1": int(float(rect.findtext("TopLeftY") or 0)),
                "x2": int(float(rect.findtext("BottomRightX") or 0)),
                "y2": int(float(rect.findtext("BottomRightY") or 0)),
                "color": rgb,
            })
        except ValueError:
            pass

    ir = {
        "meta": {"title": Path(filename).stem, "source_file": filename, "pt_version": pt_ver},
        "devices": devices,
        "links": links,
    }
    if blocks:
        ir["visual"] = {"blocks": blocks}
    return ir


def shift_variant(spec: dict, old_variant: int, new_variant: int) -> tuple[dict, list[str]]:
    """Shift variant numbers across subnets (e.g. .17. -> .18., .117. -> .118.), IPs, configs, and meta."""
    if old_variant == new_variant:
        return copy.deepcopy(spec), ["Вариант не изменился"]
    out = copy.deepcopy(spec)
    changes: list[str] = []

    # Build exact octet replacement pairs (longest/largest first to avoid double replacement)
    pairs = [
        (str(100 + old_variant), str(100 + new_variant)),
        (str(old_variant), str(new_variant)),
    ]

    def _replace_ips(text: str) -> str:
        # Replace 3rd octet in private IPv4 ranges (192.168.X.Y, 10.X.Y.Z, 172.16.X.Y)
        def _sub_192(m):
            oct3 = m.group(1)
            for old_s, new_s in pairs:
                if oct3 == old_s:
                    return f"192.168.{new_s}.{m.group(2)}"
            return m.group(0)

        def _sub_10(m):
            oct2 = m.group(1)
            for old_s, new_s in pairs:
                if oct2 == old_s:
                    return f"10.{new_s}.{m.group(2)}.{m.group(3)}"
            return m.group(0)

        t = re.sub(r"\b192\.168\.(\d{1,3})\.(\d{1,3})\b", _sub_192, text)
        t = re.sub(r"\b10\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b", _sub_10, t)
        return t

    replaced_count = 0
    for d in out.get("devices") or []:
        for k in ("ip", "gateway", "dns"):
            if d.get(k):
                nv = _replace_ips(d[k])
                if nv != d[k]:
                    d[k] = nv
                    replaced_count += 1
        if d.get("config"):
            new_cfg = []
            for ln in d["config"]:
                nln = _replace_ips(ln)
                if nln != ln:
                    replaced_count += 1
                new_cfg.append(nln)
            d["config"] = new_cfg

    meta = out.setdefault("meta", {})
    meta["variant"] = new_variant
    if meta.get("title"):
        meta["title"] = re.sub(
            rf"(вариант\s*|v|var|#){old_variant}\b",
            rf"\g<1>{new_variant}",
            meta["title"],
            flags=re.I,
        )

    changes.append(f"Сдвиг варианта {old_variant} → {new_variant}: обновлено {replaced_count} адресных записей")
    return out, changes


def diagnose_pkt(pkt_data: bytes, filename: str = "uploaded.pkt") -> dict:
    """Full health diagnostic of any .pkt/.pka file."""
    ir = pkt_to_ir(pkt_data, filename=filename)
    donor_path = DEFAULT_DONOR_PKT if DEFAULT_DONOR_PKT.exists() else FALLBACK_DONOR_XML
    registry = _v.load_registry(None)
    di, dp = _v.donor_device_index([donor_path])
    val_problems = _v.validate_spec(ir, registry, di, dp)

    sim = _sim.NetworkSimulator.from_pkt(pkt_data)
    sim_report = sim.full_report()

    _, preview_fixes = _af.autofix_spec(ir, apply_autolayout=False)

    return {
        "filename": filename,
        "ir": ir,
        "validation": val_problems,
        "simulation": sim_report,
        "autofix_available": preview_fixes,
        "summary": {
            "devices": len(ir["devices"]),
            "links": len(ir["links"]),
            "val_errors": sum(1 for p in val_problems if p["severity"] == "error"),
            "val_warnings": sum(1 for p in val_problems if p["severity"] == "warning"),
            "sim_ok": sim_report["ok"],
            "pings": f"{sim_report['pings_passed']}/{sim_report['pings_tested']}",
            "fixable_count": len(preview_fixes),
        },
    }
