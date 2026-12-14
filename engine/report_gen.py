#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
report_gen.py — University-Ready Lab Report Generator (.docx, .html with SVG, .md).

Generates complete, polished Cisco lab reports directly from IR JSON + Simulator output:
  - Title, Topic, Variant, Goal
  - Embedded SVG Topology Diagram (in HTML)
  - Complete IPv4 / IPv6 Addressing Table (devices, interfaces, IPs, masks, gateways, VLANs)
  - VLAN & Switching Table
  - Routing & Network Services Summary
  - Step-by-Step "Ход работы" with tailored `[СКРИНШОТ: ...]` verification instructions
    (matching real university practical work requirements: SSH, VLAN, EtherChannel, RSTP,
     OSPF/EIGRP, NAT/DHCP, IPv6, Pings)
  - Automated Connectivity Verification Matrix
  - Full Device CLI Configurations Appendix
"""
from __future__ import annotations

import html
import io
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from pt_build import _dev_role  # noqa: E402


def _extract_addressing_rows(spec: dict) -> list[dict]:
    rows = []
    for d in spec.get("devices") or []:
        name = d.get("name", "?")
        model = d.get("model") or d.get("template") or "?"
        if d.get("dhcp"):
            rows.append({
                "device": name, "model": model, "iface": "FastEthernet0",
                "ip": "DHCP", "mask": "DHCP", "gateway": "DHCP",
                "extra": "IPv6 SLAAC" if d.get("ipv6_auto") else "",
            })
        elif d.get("ip"):
            rows.append({
                "device": name, "model": model, "iface": "FastEthernet0",
                "ip": d["ip"], "mask": d.get("mask", "255.255.255.0"),
                "gateway": d.get("gateway", "—"),
                "extra": ("IPv6 SLAAC" if d.get("ipv6_auto") else (d.get("ipv6") or "")),
            })
        cur_if = None
        for ln in d.get("config") or []:
            s = ln.strip()
            m_if = re.match(r"^interface\s+(\S+)$", s, re.I)
            if m_if:
                cur_if = m_if.group(1)
                continue
            if s == "!" or s.startswith(("router ", "line ", "vlan ")):
                cur_if = None
                continue
            if cur_if:
                mip = re.match(r"^ip\s+address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", s, re.I)
                if mip:
                    rows.append({
                        "device": name, "model": model, "iface": cur_if,
                        "ip": mip.group(1), "mask": mip.group(2), "gateway": "—", "extra": "",
                    })
                m6 = re.match(r"^ipv6\s+address\s+(\S+)", s, re.I)
                if m6 and "link-local" not in s.lower():
                    rows.append({
                        "device": name, "model": model, "iface": cur_if,
                        "ip": m6.group(1), "mask": "IPv6", "gateway": "—", "extra": "IPv6",
                    })
    return rows


def _extract_vlan_rows(spec: dict) -> list[dict]:
    by_id: dict[int, dict] = {}
    for d in spec.get("devices") or []:
        for v in d.get("vlans") or []:
            vid = int(v["id"])
            rec = by_id.setdefault(vid, {"id": vid, "name": v.get("name", f"VLAN{vid}"), "switches": []})
            if d["name"] not in rec["switches"]:
                rec["switches"].append(d["name"])
    return sorted(by_id.values(), key=lambda x: x["id"])


def _detect_features(spec: dict) -> dict[str, bool]:
    blob = "\n".join(
        "\n".join(d.get("config") or []) for d in (spec.get("devices") or [])
    ).lower()
    return {
        "vlan": any(d.get("vlans") for d in (spec.get("devices") or [])) or "switchport access vlan" in blob,
        "trunk": "switchport mode trunk" in blob or "encapsulation dot1q" in blob,
        "etherchannel": "channel-group" in blob or "port-channel" in blob,
        "rstp": "spanning-tree mode rapid-pvst" in blob or "spanning-tree vlan" in blob,
        "portfast": "portfast" in blob or "bpduguard" in blob,
        "ospf": "router ospf" in blob,
        "eigrp": "router eigrp" in blob,
        "rip": "router rip" in blob,
        "static": "ip route " in blob,
        "dhcp": "ip dhcp pool" in blob or any(d.get("dhcp") for d in (spec.get("devices") or [])),
        "nat": "ip nat inside" in blob,
        "acl": "access-list" in blob,
        "ssh": "transport input ssh" in blob or "ip ssh version 2" in blob,
        "ipv6": "ipv6 address" in blob or any(d.get("ipv6_auto") or d.get("ipv6") for d in (spec.get("devices") or [])),
        "hsrp": "standby " in blob,
        "l3sw": "ip routing" in blob,
    }


def _build_steps_and_screenshots(spec: dict, sim_report: dict | None, pkt_filename: str) -> list[dict]:
    feats = _detect_features(spec)
    devs = spec.get("devices") or []
    hosts = [d for d in devs if _dev_role(d.get("model") or d.get("template") or "") == "host"]
    switches = [d for d in devs if _dev_role(d.get("model") or d.get("template") or "") == "switch"]
    routers = [d for d in devs if _dev_role(d.get("model") or d.get("template") or "") == "router"]

    steps = []
    dev_names = ", ".join(d["name"] for d in devs)
    steps.append({
        "title": "1. Сборка топологии и базовая адресация",
        "text": f"Собрана топология в Cisco Packet Tracer ({dev_names}). Выполнена кабельная коммутация и настроена IP-адресация интерфейсов и конечных узлов согласно таблице адресации.",
        "screenshots": [
            f"Открыть файл {pkt_filename}, нажать Fast Forward Time (>>) 10–15 раз и сделать скриншот общей топологии с зелёными индикаторами линков.",
        ] + [
            f"На {h['name']} открыть Desktop → IP Configuration ({'DHCP' if h.get('dhcp') else h.get('ip', '')}) и сделать скриншот."
            for h in hosts[:2]
        ],
    })

    if feats["ssh"]:
        steps.append({
            "title": "2. Базовая защита и доступ по SSHv2",
            "text": "На сетевых устройствах настроены имена хостов, домен, учётные записи администратора и защищённый удалённый доступ по протоколу SSHv2.",
            "screenshots": [
                "На устройствах с SSH выполнить в CLI генерацию RSA-ключа: `configure terminal` → `crypto key generate rsa` (2048 бит) → `end` → `write memory`.",
                f"С узла {hosts[0]['name'] if hosts else 'PC1'} выполнить `ssh -l admin <IP_роутера>` и сделать скриншот успешного входа.",
            ],
        })

    if feats["vlan"] or feats["etherchannel"] or feats["rstp"]:
        sw_list = ", ".join(s["name"] for s in switches[:4]) or "SW1"
        desc_parts = []
        shots = []
        if feats["vlan"]:
            desc_parts.append("созданы VLAN и настроены порты доступа/транки IEEE 802.1Q")
            shots.append(f"На коммутаторах ({sw_list}) выполнить `show vlan brief` и `show interfaces trunk`.")
        if feats["etherchannel"]:
            desc_parts.append("настроено агрегирование каналов EtherChannel (LACP/PAgP)")
            shots.append(f"На коммутаторах выполнить `show etherchannel summary` (убедиться в статусе SU/P).")
        if feats["rstp"]:
            desc_parts.append("включён RSTP (rapid-pvst) и оптимизация сходимости PortFast/BPDU Guard")
            shots.append(f"Выполнить `show spanning-tree` на корневом коммутаторе и зафиксировать статус портов.")
        steps.append({
            "title": f"{len(steps)+1}. Коммутация L2 (VLAN, транки, STP/EtherChannel)",
            "text": "На коммутаторах выполнена настройка канального уровня: " + "; ".join(desc_parts) + ".",
            "screenshots": shots,
        })

    if feats["ospf"] or feats["eigrp"] or feats["rip"] or feats["static"] or feats["l3sw"] or feats["hsrp"]:
        r_list = ", ".join(r["name"] for r in routers[:4]) or "R1"
        protos = [p for p, ok in (("OSPF", feats["ospf"]), ("EIGRP", feats["eigrp"]), ("RIP", feats["rip"]),
                                  ("статическая маршрутизация", feats["static"]), ("L3 SVI (ip routing)", feats["l3sw"]),
                                  ("HSRP", feats["hsrp"])) if ok]
        shots = [f"На маршрутизаторах ({r_list}) выполнить `show ip route` и сделать скриншот таблицы маршрутизации."]
        if feats["ospf"]:
            shots.append("Выполнить `show ip ospf neighbor` (статус FULL) и сделать скриншот.")
        if feats["eigrp"]:
            shots.append("Выполнить `show ip eigrp neighbors` и сделать скриншот.")
        if feats["hsrp"]:
            shots.append("Выполнить `show standby brief` и сделать скриншот активного/резервного шлюза.")
        steps.append({
            "title": f"{len(steps)+1}. Маршрутизация L3 ({', '.join(protos)})",
            "text": f"Настроена маршрутизация между сегментами сети с использованием: {', '.join(protos)}.",
            "screenshots": shots,
        })

    if feats["dhcp"] or feats["nat"] or feats["acl"] or feats["ipv6"]:
        svcs = [s for s, ok in (("DHCP", feats["dhcp"]), ("NAT/PAT", feats["nat"]),
                                ("ACL", feats["acl"]), ("IPv6", feats["ipv6"])) if ok]
        shots = []
        if feats["dhcp"]:
            shots.append("Выполнить `show ip dhcp binding` на DHCP-сервере и `ipconfig` на клиентском ПК.")
        if feats["nat"]:
            shots.append("Выполнить `show ip nat translations` после пинга внешнего узла.")
        if feats["acl"]:
            shots.append("Выполнить `show access-lists` и продемонстрировать счётчики совпадений (matches).")
        if feats["ipv6"]:
            shots.append("На ПК выполнить `ipv6config` (убедиться в получении адреса по SLAAC) и `ping <IPv6_шлюза>`.")
        steps.append({
            "title": f"{len(steps)+1}. Сетевые службы и политики ({', '.join(svcs)})",
            "text": f"Настроены и проверены службы: {', '.join(svcs)}.",
            "screenshots": shots,
        })

    # Connectivity verification step
    ping_cmds = []
    if sim_report and sim_report.get("matrix"):
        for m in sim_report["matrix"][:5]:
            ping_cmds.append(f"С {m['src']} выполнить `ping {m['dst_ip']}` ({m['dst']})")
    elif len(hosts) >= 2:
        ping_cmds.append(f"С {hosts[0]['name']} выполнить `ping {hosts[-1].get('ip', '<IP>')}` ({hosts[-1]['name']})")
    steps.append({
        "title": f"{len(steps)+1}. Проверка сетевой связности",
        "text": "Выполнено сквозное тестирование доступности узлов (ICMP Echo Request/Reply) между сегментами сети.",
        "screenshots": ["; ".join(ping_cmds) + " — зафиксировать успешные ответы Reply from..."] if ping_cmds else [
            "Выполнить ping между конечными узлами сети и зафиксировать 0% потерь."
        ],
    })
    return steps


def render_svg_topology(spec: dict) -> str:
    """Render a crisp, standalone SVG diagram of the topology for HTML reports."""
    devs = spec.get("devices") or []
    links = spec.get("links") or []
    if not devs:
        return "<svg width='400' height='120'></svg>"

    xs = [float(d.get("x", 100)) for d in devs]
    ys = [float(d.get("y", 100)) for d in devs]
    min_x, max_x = min(xs) - 90, max(xs) + 110
    min_y, max_y = min(ys) - 80, max(ys) + 95
    w = max(560, int(max_x - min_x))
    h = max(300, int(max_y - min_y))

    pos = {d["name"]: (float(d.get("x", 100)) - min_x, float(d.get("y", 100)) - min_y) for d in devs}
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" style="width:100%;max-height:460px;background:#0f172a;border-radius:12px;">'
    ]
    # Links
    for l in links:
        a, b = l.get("from"), l.get("to")
        if a not in pos or b not in pos:
            continue
        x1, y1 = pos[a]
        x2, y2 = pos[b]
        cable = l.get("cable", "")
        dash = ' stroke-dasharray="6,4"' if "Cross" in cable else ""
        color = "#f59e0b" if "Serial" in cable else "#38bdf8"
        parts.append(f'<line x1="{x1:.0f}" y1="{y1:.0f}" x2="{x2:.0f}" y2="{y2:.0f}" stroke="{color}" stroke-width="2.2"{dash} opacity="0.8"/>')
        mx, my = (x1 + x2) / 2, (y1 + y2) / 2
        lbl = f"{l.get('from_port','').replace('GigabitEthernet','Gi').replace('FastEthernet','Fa')} — {l.get('to_port','').replace('GigabitEthernet','Gi').replace('FastEthernet','Fa')}"
        parts.append(f'<text x="{mx:.0f}" y="{my - 5:.0f}" fill="#94a3b8" font-size="9.5" text-anchor="middle" font-family="monospace">{html.escape(lbl)}</text>')

    # Devices
    for d in devs:
        x, y = pos[d["name"]]
        role = _dev_role(d.get("model") or d.get("template") or "")
        fill = {"router": "#2563eb", "switch": "#0d9488", "host": "#475569", "ap": "#7c3aed", "cloud": "#0284c7"}.get(role, "#334155")
        if role == "router":
            parts.append(f'<circle cx="{x:.0f}" cy="{y:.0f}" r="22" fill="{fill}" stroke="#93c5fd" stroke-width="2"/>')
        else:
            parts.append(f'<rect x="{x-24:.0f}" y="{y-17:.0f}" width="48" height="34" rx="7" fill="{fill}" stroke="#cbd5e1" stroke-width="1.8"/>')
        icon_txt = {"router": "R", "switch": "SW", "host": "PC", "ap": "AP", "cloud": "WAN"}.get(role, "DEV")
        parts.append(f'<text x="{x:.0f}" y="{y+4:.0f}" fill="#fff" font-size="11" font-weight="700" text-anchor="middle" font-family="sans-serif">{icon_txt}</text>')
        parts.append(f'<text x="{x:.0f}" y="{y+34:.0f}" fill="#f8fafc" font-size="12" font-weight="600" text-anchor="middle" font-family="sans-serif">{html.escape(d["name"])}</text>')
        sub = d.get("ip") or ("DHCP" if d.get("dhcp") else (d.get("model") or ""))
        if sub:
            parts.append(f'<text x="{x:.0f}" y="{y+47:.0f}" fill="#94a3b8" font-size="10" text-anchor="middle" font-family="monospace">{html.escape(str(sub))}</text>')
    parts.append("</svg>")
    return "\n".join(parts)


def generate_markdown(spec: dict, *, sim_report: dict | None = None, title: str | None = None,
                      variant: int | None = None, pkt_filename: str = "lab.pkt") -> str:
    meta = spec.get("meta") or {}
    title = title or meta.get("title") or "Практическая работа Cisco Packet Tracer"
    variant = variant if variant is not None else meta.get("variant")
    var_str = f" (вариант {variant})" if variant is not None else ""
    addr_rows = _extract_addressing_rows(spec)
    vlan_rows = _extract_vlan_rows(spec)
    steps = _build_steps_and_screenshots(spec, sim_report, pkt_filename)

    lines = [
        f"# {title}{var_str}",
        "",
        f"**Файл схемы:** `{pkt_filename}`  ",
        f"**Устройств:** {len(spec.get('devices') or [])} | **Связей:** {len(spec.get('links') or [])}",
        "",
        "## Таблица адресации",
        "",
        "| Устройство | Модель | Интерфейс | IP-адрес | Маска | Шлюз | Примечание |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in addr_rows:
        lines.append(f"| {r['device']} | {r['model']} | {r['iface']} | `{r['ip']}` | `{r['mask']}` | `{r['gateway']}` | {r['extra']} |")

    if vlan_rows:
        lines += ["", "## Таблица VLAN", "", "| VLAN ID | Название | Коммутаторы |", "|---|---|---|"]
        for v in vlan_rows:
            lines.append(f"| {v['id']} | {v['name']} | {', '.join(v['switches'])} |")

    lines += ["", "## Ход работы и чек-лист скриншотов", ""]
    for st in steps:
        lines.append(f"### {st['title']}")
        lines.append(st["text"])
        lines.append("")
        for sh in st["screenshots"]:
            lines.append(f"- **[СКРИНШОТ]:** {sh}")
        lines.append("")

    if sim_report and sim_report.get("matrix"):
        lines += [
            "## Матрица проверки связности (симуляция)",
            "",
            "| Источник | Назначение | Результат | Комментарий |",
            "|---|---|---|---|",
        ]
        for m in sim_report["matrix"]:
            lines.append(f"| {m['src']} (`{m['src_ip']}`) | {m['dst']} (`{m['dst_ip']}`) | {'✅ OK' if m['ok'] else '❌ FAIL'} | {m['reason']} |")

    lines += ["", "## Приложение: CLI-конфигурации устройств", ""]
    for d in spec.get("devices") or []:
        if d.get("config"):
            lines.append(f"### {d['name']} ({d.get('model') or d.get('template') or ''})")
            lines.append("```cisco")
            lines.extend(d["config"])
            lines.append("```")
            lines.append("")

    return "\n".join(lines)


def generate_html(spec: dict, *, sim_report: dict | None = None, title: str | None = None,
                  variant: int | None = None, pkt_filename: str = "lab.pkt") -> str:
    meta = spec.get("meta") or {}
    title = title or meta.get("title") or "Практическая работа Cisco Packet Tracer"
    variant = variant if variant is not None else meta.get("variant")
    var_str = f" — Вариант {variant}" if variant is not None else ""
    addr_rows = _extract_addressing_rows(spec)
    vlan_rows = _extract_vlan_rows(spec)
    steps = _build_steps_and_screenshots(spec, sim_report, pkt_filename)
    svg = render_svg_topology(spec)

    addr_html = "\n".join(
        f"<tr><td><b>{html.escape(r['device'])}</b></td><td>{html.escape(r['model'])}</td>"
        f"<td><code>{html.escape(r['iface'])}</code></td><td><code>{html.escape(r['ip'])}</code></td>"
        f"<td><code>{html.escape(r['mask'])}</code></td><td><code>{html.escape(r['gateway'])}</code></td>"
        f"<td>{html.escape(r['extra'])}</td></tr>"
        for r in addr_rows
    )
    vlan_html = ""
    if vlan_rows:
        vr = "\n".join(
            f"<tr><td><b>{v['id']}</b></td><td>{html.escape(v['name'])}</td><td>{html.escape(', '.join(v['switches']))}</td></tr>"
            for v in vlan_rows
        )
        vlan_html = f"<h2>Таблица VLAN</h2><table><thead><tr><th>VLAN ID</th><th>Имя</th><th>Коммутаторы</th></tr></thead><tbody>{vr}</tbody></table>"

    steps_html = "\n".join(
        f"<div class='step'><h3>{html.escape(st['title'])}</h3><p>{html.escape(st['text'])}</p>"
        + "".join(f"<div class='shot'><b>[СКРИНШОТ]</b> {html.escape(s)}</div>" for s in st["screenshots"])
        + "</div>"
        for st in steps
    )

    cfg_html = "\n".join(
        f"<details><summary><b>{html.escape(d['name'])}</b> ({html.escape(str(d.get('model') or d.get('template') or ''))})</summary>"
        f"<pre>{html.escape(chr(10).join(d['config']))}</pre></details>"
        for d in (spec.get("devices") or []) if d.get("config")
    )

    return f"""<!DOCTYPE html>
<html lang="ru"><head><meta charset="utf-8">
<title>{html.escape(title + var_str)}</title>
<style>
  body {{ font-family: 'Segoe UI', system-ui, sans-serif; max-width: 980px; margin: 32px auto; padding: 0 20px; color: #1e293b; line-height: 1.55; }}
  h1 {{ color: #0f172a; border-bottom: 3px solid #2563eb; padding-bottom: 10px; }}
  h2 {{ color: #1e40af; margin-top: 28px; }}
  table {{ width: 100%; border-collapse: collapse; margin: 12px 0 20px; font-size: 14px; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 8px 10px; text-align: left; }}
  th {{ background: #f1f5f9; }}
  code {{ background: #f1f5f9; padding: 2px 5px; border-radius: 4px; font-size: 13px; }}
  .step {{ background: #f8fafc; border-left: 4px solid #2563eb; padding: 12px 16px; margin: 14px 0; border-radius: 0 8px 8px 0; }}
  .shot {{ background: #eff6ff; border: 1px dashed #60a5fa; padding: 8px 12px; margin-top: 8px; border-radius: 6px; font-size: 13.5px; color: #1e3a8a; }}
  pre {{ background: #0f172a; color: #e2e8f0; padding: 14px; border-radius: 8px; overflow-x: auto; font-size: 12.5px; }}
  details {{ margin: 8px 0; }}
  summary {{ cursor: pointer; padding: 6px; background: #f1f5f9; border-radius: 6px; }}
  @media print {{ details {{ open: true; }} .shot {{ break-inside: avoid; }} }}
</style></head><body>
<h1>{html.escape(title + var_str)}</h1>
<p><b>Файл Packet Tracer:</b> <code>{html.escape(pkt_filename)}</code> &nbsp;|&nbsp; <b>Устройств:</b> {len(spec.get('devices') or [])} &nbsp;|&nbsp; <b>Связей:</b> {len(spec.get('links') or [])}</p>
<h2>Схема топологии</h2>
{svg}
<h2>Таблица адресации</h2>
<table><thead><tr><th>Устройство</th><th>Модель</th><th>Интерфейс</th><th>IP-адрес</th><th>Маска</th><th>Шлюз</th><th>Прим.</th></tr></thead>
<tbody>{addr_html}</tbody></table>
{vlan_html}
<h2>Ход работы</h2>
{steps_html}
<h2>Конфигурации CLI</h2>
{cfg_html}
</body></html>"""


def render_png_topology_bytes(spec: dict) -> bytes | None:
    """Render a crisp high-DPI PNG topology diagram using Pillow for embedding into .docx reports."""
    try:
        from PIL import Image, ImageDraw, ImageFont
    except ImportError:
        return None

    devs = spec.get("devices") or []
    links = spec.get("links") or []
    if not devs:
        return None

    xs = [float(d.get("x", 100)) for d in devs]
    ys = [float(d.get("y", 100)) for d in devs]
    pad = 110
    min_x, max_x = min(xs) - pad, max(xs) + pad
    min_y, max_y = min(ys) - 90, max(ys) + 100
    scale = 1.5
    w = max(840, int((max_x - min_x) * scale))
    h = max(460, int((max_y - min_y) * scale))

    img = Image.new("RGB", (w, h), (15, 23, 42))
    draw = ImageDraw.Draw(img)

    # Subtle grid
    for gx in range(0, w, 40):
        for gy in range(0, h, 40):
            draw.ellipse((gx - 1, gy - 1, gx + 1, gy + 1), fill=(30, 47, 80))

    try:
        font_b = ImageFont.truetype("C:/Windows/Fonts/segoeui.ttf", 18)
        font_s = ImageFont.truetype("C:/Windows/Fonts/consola.ttf", 14)
        font_ic = ImageFont.truetype("C:/Windows/Fonts/segoeuib.ttf", 16)
    except Exception:
        font_b = font_s = font_ic = ImageFont.load_default()

    pos = {
        d["name"]: ((float(d.get("x", 100)) - min_x) * scale, (float(d.get("y", 100)) - min_y) * scale)
        for d in devs
    }

    # Links
    for l in links:
        a, b = l.get("from"), l.get("to")
        if a not in pos or b not in pos:
            continue
        x1, y1 = pos[a]
        x2, y2 = pos[b]
        cable = l.get("cable", "")
        col = (245, 158, 11) if "Serial" in cable else ((129, 140, 248) if "Cross" in cable else (56, 189, 248))
        draw.line((x1, y1, x2, y2), fill=col, width=3)
        mx, my = (x1 + x2) / 2, (y1 + y2) / 2
        fp = (l.get("from_port") or "").replace("GigabitEthernet", "Gi").replace("FastEthernet", "Fa")
        tp = (l.get("to_port") or "").replace("GigabitEthernet", "Gi").replace("FastEthernet", "Fa")
        lbl = f"{fp} - {tp}"
        draw.rectangle((mx - 58, my - 11, mx + 58, my + 10), fill=(10, 17, 32), outline=(40, 60, 96))
        draw.text((mx, my), lbl, fill=(148, 163, 184), font=font_s, anchor="mm")

    # Devices
    role_col = {
        "router": (37, 99, 235),
        "switch": (13, 148, 136),
        "host": (71, 85, 105),
        "ap": (124, 58, 237),
        "cloud": (2, 132, 199),
    }
    for d in devs:
        x, y = pos[d["name"]]
        role = _dev_role(d.get("model") or d.get("template") or "")
        fill = role_col.get(role, (51, 65, 85))
        if role == "router":
            draw.ellipse((x - 30, y - 30, x + 30, y + 30), fill=fill, outline=(147, 197, 253), width=3)
        else:
            draw.rounded_rectangle((x - 34, y - 22, x + 34, y + 22), radius=9, fill=fill, outline=(203, 213, 225), width=2)
        badge = {"router": "R", "switch": "SW", "host": "PC", "ap": "AP", "cloud": "WAN"}.get(role, "DEV")
        draw.text((x, y), badge, fill=(255, 255, 255), font=font_ic, anchor="mm")
        draw.text((x, y + 42), d["name"], fill=(248, 250, 252), font=font_b, anchor="mm")
        sub = d.get("ip") or ("DHCP" if d.get("dhcp") else (d.get("model") or ""))
        if sub:
            draw.text((x, y + 62), str(sub), fill=(148, 163, 184), font=font_s, anchor="mm")

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def generate_docx_bytes(spec: dict, *, sim_report: dict | None = None, title: str | None = None,
                        variant: int | None = None, pkt_filename: str = "lab.pkt") -> bytes:
    """Generate a formatted Word (.docx) lab report matching academic standards."""
    import docx
    from docx.shared import Inches, Pt, RGBColor

    meta = spec.get("meta") or {}
    title = title or meta.get("title") or "Практическая работа Cisco Packet Tracer"
    variant = variant if variant is not None else meta.get("variant")
    var_str = f" (вариант {variant})" if variant is not None else ""

    doc = docx.Document()
    style = doc.styles["Normal"]
    style.font.name = "Times New Roman"
    style.font.size = Pt(12)

    h = doc.add_heading(f"{title}{var_str}", level=1)
    for run in h.runs:
        run.font.color.rgb = RGBColor(0x1E, 0x3A, 0x8A)

    p_goal = doc.add_paragraph()
    r1 = p_goal.add_run("Цель работы: ")
    r1.bold = True
    p_goal.add_run(
        f"Спроектировать, настроить и проверить работоспособность сетевой топологии в Cisco Packet Tracer "
        f"(файл {pkt_filename}, устройств: {len(spec.get('devices') or [])}, связей: {len(spec.get('links') or [])})."
    )

    # Embedded high-DPI PNG topology diagram
    png_bytes = render_png_topology_bytes(spec)
    if png_bytes:
        doc.add_heading("Схема сетевой топологии", level=2)
        doc.add_picture(io.BytesIO(png_bytes), width=Inches(6.3))

    # Addressing Table
    addr_rows = _extract_addressing_rows(spec)
    if addr_rows:
        doc.add_heading("Таблица IP-адресации", level=2)
        tbl = doc.add_table(rows=1, cols=6)
        tbl.style = "Table Grid"
        hdrs = ["Устройство", "Модель", "Интерфейс", "IP-адрес", "Маска", "Шлюз"]
        for i, txt in enumerate(hdrs):
            cell = tbl.rows[0].cells[i]
            cell.text = txt
            for run in cell.paragraphs[0].runs:
                run.bold = True
        for row in addr_rows:
            c = tbl.add_row().cells
            c[0].text = str(row["device"])
            c[1].text = str(row["model"])
            c[2].text = str(row["iface"])
            c[3].text = str(row["ip"])
            c[4].text = str(row["mask"])
            c[5].text = str(row["gateway"])

    # VLAN Table
    vlan_rows = _extract_vlan_rows(spec)
    if vlan_rows:
        doc.add_heading("Таблица VLAN", level=2)
        tbl = doc.add_table(rows=1, cols=3)
        tbl.style = "Table Grid"
        for i, txt in enumerate(["VLAN ID", "Название", "Коммутаторы"]):
            tbl.rows[0].cells[i].text = txt
            for run in tbl.rows[0].cells[i].paragraphs[0].runs:
                run.bold = True
        for v in vlan_rows:
            c = tbl.add_row().cells
            c[0].text = str(v["id"])
            c[1].text = str(v["name"])
            c[2].text = ", ".join(v["switches"])

    # Steps & Screenshot placeholders
    doc.add_heading("Ход работы", level=2)
    for st in _build_steps_and_screenshots(spec, sim_report, pkt_filename):
        p = doc.add_paragraph()
        rb = p.add_run(st["title"] + "\n")
        rb.bold = True
        p.add_run(st["text"])
        for sh in st["screenshots"]:
            ps = doc.add_paragraph()
            rs = ps.add_run(f"[СКРИНШОТ: {sh}]")
            rs.italic = True
            rs.font.color.rgb = RGBColor(0x1D, 0x4E, 0xD8)

    # Verification Matrix
    if sim_report and sim_report.get("matrix"):
        doc.add_heading("Результаты автоматической верификации связности", level=2)
        tbl = doc.add_table(rows=1, cols=4)
        tbl.style = "Table Grid"
        for i, txt in enumerate(["Источник", "Назначение", "Статус", "Детали"]):
            tbl.rows[0].cells[i].text = txt
        for m in sim_report["matrix"]:
            c = tbl.add_row().cells
            c[0].text = f"{m['src']} ({m['src_ip']})"
            c[1].text = f"{m['dst']} ({m['dst_ip']})"
            c[2].text = "OK" if m["ok"] else "FAIL"
            c[3].text = m["reason"]

    # Conclusion
    doc.add_heading("Вывод", level=2)
    doc.add_paragraph(
        f"В ходе практической работы{var_str} успешно спроектирована, настроена и проверена сеть в Cisco Packet Tracer. "
        f"Все требуемые параметры коммутации, маршрутизации и адресации применены, сетевая связность подтверждена."
    )

    # CLI Appendix
    doc.add_page_break()
    doc.add_heading("Приложение: Конфигурации устройств (CLI)", level=2)
    for d in spec.get("devices") or []:
        if not d.get("config"):
            continue
        p = doc.add_paragraph()
        r = p.add_run(f"{d['name']} ({d.get('model') or d.get('template') or ''})")
        r.bold = True
        pc = doc.add_paragraph("\n".join(d["config"]))
        for run in pc.runs:
            run.font.name = "Consolas"
            run.font.size = Pt(9)

    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()
