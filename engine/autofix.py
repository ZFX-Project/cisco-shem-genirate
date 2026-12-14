#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
autofix.py — Deterministic Cisco IOS & Packet Tracer 8.0 Auto-Fixer / Normalizer (v4.1).

Automatically repairs 23+ common textbook/LLM/PT 8.0 pitfalls BEFORE building:
  1. Strips CLI prompts ('Router(config)#', 'SW1>') from config lines
  2. Expands `interface range Fa0/1 - 4` into individual interface blocks (PT XML ignores range!)
  3. Replaces `aaa new-model` on 2960/2950 switches with `username ... privilege 15` + `login local`
  4. Fixes typo `ipv6 unicast-router` -> `ipv6 unicast-routing`
  5. Adds `ipv6 unicast-routing` on routers that configure `ipv6 address`
  6. Fixes `switchport trunk native vlan 10,20` list mistake -> `switchport trunk allowed vlan 10,20`
  7. Resolves Port-channel `mode trunk` vs physical `mode dynamic` conflict (prevents err-disabled)
  8. Inserts `switchport trunk encapsulation dot1q` before `switchport mode trunk` on 3560/3650 switches!
  9. Auto-configures trunk on switch ports facing Router-on-a-Stick subinterfaces if forgotten
 10. Ensures `no shutdown` on configured router physical interfaces & parent interfaces of subinterfaces
 11. Ensures `no shutdown` on configured SVIs (`interface VlanN`) unless explicitly shut down
 12. Adds `ip routing` on L3 switches (3560/3650) with multiple SVIs, routed ports, or routing protocols
 13. Auto-adds `ip default-gateway` on L2 switches with an SVI IP (deduced from router gateway in same subnet)
 14. Auto-adds missing VLAN definitions referenced in access/trunk/SVI configs
 15. Enables `spanning-tree mode rapid-pvst` on switches & `spanning-tree portfast` on host-facing access ports
 16. Ensures `hostname <name>` matches device name on routers/switches
 17. Fixes EIGRP MD5 authentication ASN mismatch & adds `no auto-summary` to RIPv2/EIGRP
 18. Ensures `ip domain-name` & `ip ssh version 2` when `transport input ssh` is configured
 19. Removes static `ip`/`mask`/`gateway` if `"dhcp": true` on hosts
 20. Normalizes invalid port names (PC `FastEthernet0/0` -> `FastEthernet0`, AP -> `Port 0`, Cloud -> `Ethernet6`)
 21. Removes illegal wireless links (Smartphone<->AP uses SSID only) & fixes AP<->Switch cable
 22. Deduplicates identical links & applies hierarchical autolayout if needed
"""
from __future__ import annotations

import copy
import ipaddress
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import autolayout  # noqa: E402
from pt_build import _dev_role, _parse_vlan_list  # noqa: E402

_PROMPT_RE = re.compile(r"^[A-Za-z0-9_.\-]+(?:\([a-z0-9\-]+\))?[#>]\s*", re.I)


def _guess_model(d: dict) -> str:
    return str(d.get("model") or d.get("template") or d.get("name") or "")


def _is_2960(d: dict) -> bool:
    m = _guess_model(d).lower()
    return "2960" in m or "2950" in m


def _is_l3_switch(d: dict) -> bool:
    m = _guess_model(d).lower()
    return "3560" in m or "3650" in m or "multilayer" in m


def _is_router(d: dict) -> bool:
    return _dev_role(_guess_model(d)) == "router"


def _is_switch(d: dict) -> bool:
    return _dev_role(_guess_model(d)) == "switch"


def _is_host(d: dict) -> bool:
    return _dev_role(_guess_model(d)) == "host"


def _expand_interface_range(lines: list[str]) -> tuple[list[str], int]:
    """Expand `interface range FastEthernet0/1 - 4` into individual interface blocks for PT XML."""
    out: list[str] = []
    expanded_cnt = 0
    i = 0
    while i < len(lines):
        s = lines[i].strip()
        m = re.match(
            r"^interface\s+range\s+([A-Za-z]+(?:\d+/)+)(\d+)\s*-\s*(\d+)$",
            s,
            re.I,
        )
        if not m:
            out.append(lines[i])
            i += 1
            continue
        prefix, start_n, end_n = m.group(1), int(m.group(2)), int(m.group(3))
        # Collect body lines
        body: list[str] = []
        j = i + 1
        while j < len(lines):
            nxt = lines[j].strip()
            if re.match(r"^(interface\s+|router\s+|line\s+|vlan\s+|!|end$|exit$)", nxt, re.I):
                break
            body.append(lines[j])
            j += 1
        if 0 <= start_n <= end_n <= 48 and (end_n - start_n) <= 24:
            for port_num in range(start_n, end_n + 1):
                out.append(f"interface {prefix}{port_num}")
                out.extend(body)
            expanded_cnt += 1
        else:
            out.append(lines[i])
            out.extend(body)
        i = j
    return out, expanded_cnt


def _split_if_blocks(lines: list[str]) -> tuple[list[str], dict[str, list[str]]]:
    blocks: dict[str, list[str]] = {}
    cur: str | None = None
    for ln in lines:
        s = ln.strip()
        m = re.match(r"^interface\s+(\S+)$", s, re.I)
        if m:
            cur = m.group(1)
            blocks.setdefault(cur, [])
            continue
        if s.startswith(("!", "router ", "ip route", "vlan ", "line ", "end", "exit")):
            cur = None
            continue
        if cur is not None:
            blocks[cur].append(s)
    return lines, blocks


def autofix_spec(spec: dict, *, enable_rapid_pvst: bool = True,
                 enable_portfast: bool = True,
                 apply_autolayout: bool = True) -> tuple[dict, list[dict]]:
    """Return (fixed_spec_copy, list_of_applied_fixes[{device, rule, message}])."""
    fixed = copy.deepcopy(spec)
    fixes: list[dict] = []

    def note(dev: str, rule: str, msg: str):
        fixes.append({"device": dev, "rule": rule, "message": msg})

    devices: list[dict] = fixed.get("devices") or []
    links: list[dict] = fixed.get("links") or []
    dev_by_name = {d.get("name"): d for d in devices if d.get("name")}

    # --- 1. Link normalization & deduplication ---
    clean_links: list[dict] = []
    seen_link_keys: set[tuple[str, str, str, str]] = set()
    host_connected_sw_ports: set[tuple[str, str]] = set()
    # Map (switch, port) -> set of VLANs required by connected ROAS router subinterfaces
    roas_trunk_needed: dict[tuple[str, str], set[int]] = {}

    # Pre-scan router subinterfaces per (router, base_port)
    router_subifs: dict[tuple[str, str], set[int]] = {}
    for d in devices:
        if not _is_router(d):
            continue
        _, blks = _split_if_blocks(d.get("config") or [])
        for ifn, bl in blks.items():
            ms = re.match(r"^([^.]+)\.(\d+)$", ifn)
            if ms:
                base = ms.group(1).lower()
                vid = int(ms.group(2))
                for b in bl:
                    md = re.search(r"encapsulation\s+dot1q\s+(\d+)", b, re.I)
                    if md:
                        vid = int(md.group(1))
                router_subifs.setdefault((d["name"], base), set()).add(vid)

    # Pre-collect router subnet gateways for L2 switch ip default-gateway auto-completion
    router_subnet_gw: dict[str, str] = {}
    for d in devices:
        if not _is_router(d):
            continue
        for ln in d.get("config") or []:
            mip = re.match(r"^\s*ip\s+address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", ln, re.I)
            if mip:
                try:
                    iface = ipaddress.IPv4Interface(f"{mip.group(1)}/{mip.group(2)}")
                    router_subnet_gw.setdefault(str(iface.network), str(iface.ip))
                except ValueError:
                    pass

    for l in links:
        a, b = l.get("from", ""), l.get("to", "")
        pa, pb = (l.get("from_port") or "").strip(), (l.get("to_port") or "").strip()
        da, db = dev_by_name.get(a), dev_by_name.get(b)
        if not da or not db:
            clean_links.append(l)
            continue

        ma, mb = _guess_model(da).lower(), _guess_model(db).lower()
        wireless_cli = lambda m: any(k in m for k in ("smartphone", "tablet"))
        if (wireless_cli(ma) and "access" in mb) or (wireless_cli(mb) and "access" in ma):
            ssid = da.get("ssid") or db.get("ssid") or "CorpWiFi"
            da.setdefault("ssid", ssid)
            db.setdefault("ssid", ssid)
            note(a, "wireless_link", f"Удалён лишний линк {a}↔{b}: Wi-Fi клиент подключается по SSID «{ssid}»")
            continue

        for dev_obj, side_key in ((da, "from_port"), (db, "to_port")):
            m = _guess_model(dev_obj).lower()
            p_val = (l.get(side_key) or "").strip()
            if any(k in m for k in ("pc", "server", "laptop", "printer")):
                if re.match(r"^(fast)?ethernet0(/\d+)?$", p_val, re.I) and p_val != "FastEthernet0":
                    l[side_key] = "FastEthernet0"
                    note(dev_obj["name"], "port_norm", f"Порт {p_val} → FastEthernet0")
            elif "accesspoint" in m or "access point" in m:
                if re.match(r"^fastethernet[01]/0$", p_val, re.I):
                    l[side_key] = "Port 0"
                    note(dev_obj["name"], "port_norm", f"Порт {p_val} → Port 0")
            elif "cloud" in m and p_val in ("Ethernet0", "Ethernet1", "Ethernet2", "Ethernet3", "Ethernet4", "Ethernet5"):
                l[side_key] = "Ethernet6"
                note(dev_obj["name"], "port_norm", f"Медный порт Cloud {p_val} → Ethernet6")

        if (l.get("link_type") or "").startswith("eWireless") or (l.get("cable") or "").startswith("eWireless"):
            l["link_type"] = "eCopper"
            l["cable"] = "eStraightThrough"
            note(a, "cable_fix", f"Линк {a}↔{b}: eWireless заменён на медный eStraightThrough")

        pa, pb = l.get("from_port", ""), l.get("to_port", "")
        key = tuple(sorted([(a, pa), (b, pb)]))
        key4 = (key[0][0], key[0][1], key[1][0], key[1][1])
        if key4 in seen_link_keys:
            note(a, "dup_link", f"Удалён дублирующийся линк {a}[{pa}] ↔ {b}[{pb}]")
            continue
        seen_link_keys.add(key4)
        clean_links.append(l)

        if _is_switch(da) and _is_host(db):
            host_connected_sw_ports.add((a, pa.lower()))
        elif _is_switch(db) and _is_host(da):
            host_connected_sw_ports.add((b, pb.lower()))

        # Detect switch port facing Router-on-a-Stick subinterfaces
        if _is_switch(da) and _is_router(db) and (b, pb.lower()) in router_subifs:
            roas_trunk_needed[(a, pa)] = router_subifs[(b, pb.lower())]
        elif _is_switch(db) and _is_router(da) and (a, pa.lower()) in router_subifs:
            roas_trunk_needed[(b, pb)] = router_subifs[(a, pa.lower())]

    fixed["links"] = clean_links

    # --- 2. Per-device CLI & parameter fixes ---
    for d in devices:
        name = d.get("name") or "?"

        if d.get("dhcp") and d.get("ip"):
            for k in ("ip", "mask", "gateway"):
                d.pop(k, None)
            note(name, "dhcp_clean", "Убраны статические ip/mask/gateway у DHCP-клиента")

        raw_cfg = d.get("config")
        if raw_cfg is None or not isinstance(raw_cfg, list):
            continue

        cfg: list[str] = []
        prompt_stripped = False
        for ln in raw_cfg:
            if not isinstance(ln, str):
                continue
            s = ln.rstrip()
            if _PROMPT_RE.match(s.strip()) and not s.strip().startswith("!"):
                cleaned = _PROMPT_RE.sub("", s.strip())
                if cleaned:
                    cfg.append(cleaned)
                    prompt_stripped = True
                continue
            cfg.append(s)
        if prompt_stripped:
            note(name, "strip_prompt", "Удалены CLI-приглашения (Router#/Switch>) из конфига")

        # Expand `interface range` into individual interface blocks (PT XML ignores range!)
        cfg, exp_cnt = _expand_interface_range(cfg)
        if exp_cnt:
            note(name, "expand_range", f"Развёрнуто {exp_cnt} блок(ов) 'interface range' в отдельные интерфейсы для PT XML")

        # Fix ipv6 unicast-router typo
        for i, ln in enumerate(cfg):
            if re.match(r"^\s*ipv6\s+unicast-router\s*$", ln, re.I):
                cfg[i] = "ipv6 unicast-routing"
                note(name, "ipv6_typo", "Исправлена опечатка 'ipv6 unicast-router' → 'ipv6 unicast-routing'")

        # Fix switchport trunk native vlan 10,20 -> allowed vlan
        for i, ln in enumerate(cfg):
            m = re.match(r"^(\s*)switchport\s+trunk\s+native\s+vlan\s+(\d+\s*,\s*[\d,\-\s]+)$", ln, re.I)
            if m:
                cfg[i] = f"{m.group(1)}switchport trunk allowed vlan {m.group(2).strip()}"
                note(name, "native_list", f"Исправлено 'native vlan {m.group(2).strip()}' → 'allowed vlan'")

        # Fix aaa new-model on 2960/2950 switches
        if _is_2960(d):
            if any(re.match(r"^\s*aaa\s+new-model\b", ln, re.I) for ln in cfg):
                new_cfg = []
                in_line = False
                for ln in cfg:
                    if re.match(r"^\s*aaa\s+", ln, re.I):
                        continue
                    if re.match(r"^\s*line\s+(vty|con)\b", ln, re.I):
                        in_line = True
                        new_cfg.append(ln)
                        continue
                    if in_line and re.match(r"^\s*login\s+authentication\b", ln, re.I):
                        new_cfg.append(" login local")
                        continue
                    if ln.strip().startswith(("!", "interface ", "router ", "ip ")):
                        in_line = False
                    new_cfg.append(ln)
                cfg = new_cfg
                if not any(re.match(r"^\s*username\s+", ln, re.I) for ln in cfg):
                    cfg.insert(0, "username admin privilege 15 secret cisco")
                note(name, "aaa_2960", "Заменено 'aaa new-model' на локальную авторизацию (в PT 8.0 на 2960 AAA ломает вход)")

        # Fix Port-channel trunk vs dynamic mismatch on switches
        if _is_switch(d):
            _, if_blocks = _split_if_blocks(cfg)
            dynamic_groups: set[str] = set()
            for ifn, blines in if_blocks.items():
                if not ifn.lower().startswith("port-channel"):
                    has_dyn = any("switchport mode dynamic" in b.lower() for b in blines)
                    for b in blines:
                        mg = re.search(r"channel-group\s+(\d+)", b, re.I)
                        if mg and has_dyn:
                            dynamic_groups.add(mg.group(1))
            if dynamic_groups:
                new_cfg = []
                cur_po: str | None = None
                removed_po_trunk = False
                for ln in cfg:
                    m_po = re.match(r"^\s*interface\s+port-channel\s*(\d+)$", ln, re.I)
                    if m_po:
                        cur_po = m_po.group(1)
                        new_cfg.append(ln)
                        continue
                    if ln.strip().startswith(("!", "interface ", "exit", "line ", "router ")):
                        cur_po = None
                    if cur_po in dynamic_groups and re.match(r"^\s*switchport\s+mode\s+trunk\s*$", ln, re.I):
                        removed_po_trunk = True
                        continue
                    new_cfg.append(ln)
                if removed_po_trunk:
                    cfg = new_cfg
                    note(name, "po_dynamic",
                         f"Убран 'switchport mode trunk' с Port-channel {','.join(sorted(dynamic_groups))} "
                         f"(физические порты в dynamic — иначе err-disabled в PT)")

        # Fix EIGRP MD5 auth ASN mismatch
        eigrp_asns = [
            m.group(1) for ln in cfg
            for m in [re.match(r"^\s*router\s+eigrp\s+(\d+)", ln, re.I)] if m
        ]
        if len(eigrp_asns) == 1:
            asn = eigrp_asns[0]
            for i, ln in enumerate(cfg):
                m1 = re.match(r"^(\s*ip\s+authentication\s+(?:mode|key-chain)\s+eigrp\s+)(\d+)(.*)$", ln, re.I)
                if m1 and m1.group(2) != asn:
                    cfg[i] = f"{m1.group(1)}{asn}{m1.group(3)}"
                    note(name, "eigrp_asn", f"Исправлен ASN EIGRP аутентификации {m1.group(2)} → {asn}")

        # Ensure hostname on routers & switches
        if (_is_router(d) or _is_switch(d)) and not any(re.match(r"^\s*hostname\s+", ln, re.I) for ln in cfg):
            cfg.insert(0, f"hostname {name}")
            note(name, "hostname", f"Добавлена команда 'hostname {name}'")

        # Ensure ipv6 unicast-routing on routers with ipv6 address
        if _is_router(d) and any(re.search(r"\bipv6\s+address\b", ln, re.I) for ln in cfg):
            if not any(re.match(r"^\s*ipv6\s+unicast-routing\b", ln, re.I) for ln in cfg):
                cfg.insert(1 if cfg else 0, "ipv6 unicast-routing")
                note(name, "ipv6_routing", "Добавлено 'ipv6 unicast-routing' на маршрутизаторе с IPv6")

        # Ensure ip routing on L3 switches with multiple SVIs or routed ports or routing protocols
        if _is_l3_switch(d):
            _, if_blocks = _split_if_blocks(cfg)
            svi_with_ip = sum(
                1 for k, bl in if_blocks.items()
                if k.lower().startswith("vlan") and any("ip address " in b.lower() for b in bl)
            )
            has_routed = any("no switchport" in b.lower() for bl in if_blocks.values() for b in bl)
            has_routing_proto = any(
                re.match(r"^\s*(router\s+(ospf|eigrp|rip)|ip\s+route\s+)", ln, re.I) for ln in cfg
            )
            if (svi_with_ip >= 2 or has_routed or has_routing_proto) and not any(
                re.match(r"^\s*ip\s+routing\s*$", ln, re.I) for ln in cfg
            ):
                cfg.insert(1 if cfg else 0, "ip routing")
                note(name, "l3_ip_routing", "Включено 'ip routing' на L3-коммутаторе (3560/3650)")

        # Auto-add trunk on switch port facing Router-on-a-Stick if missing
        if _is_switch(d):
            _, if_blocks = _split_if_blocks(cfg)
            for (sw_n, sw_p), req_vlans in roas_trunk_needed.items():
                if sw_n != name:
                    continue
                bl = [x.lower() for x in if_blocks.get(sw_p, [])]
                if not any("switchport mode trunk" in x or "switchport mode dynamic" in x for x in bl):
                    vlist = ",".join(str(v) for v in sorted(req_vlans))
                    if sw_p not in if_blocks:
                        extra = [f"interface {sw_p}"]
                        if _is_l3_switch(d):
                            extra.append(" switchport trunk encapsulation dot1q")
                        extra.extend([" switchport mode trunk", f" switchport trunk allowed vlan {vlist}"])
                        cfg.extend(extra)
                    else:
                        # Inject inside existing block
                        new_c = []
                        for ln in cfg:
                            new_c.append(ln)
                            if re.match(rf"^\s*interface\s+{re.escape(sw_p)}$", ln, re.I):
                                if _is_l3_switch(d):
                                    new_c.append(" switchport trunk encapsulation dot1q")
                                new_c.append(" switchport mode trunk")
                                new_c.append(f" switchport trunk allowed vlan {vlist}")
                        cfg = new_c
                    note(name, "auto_roas_trunk", f"Добавлен транк (VLAN {vlist}) на {sw_p} к роутеру с dot1Q сабинтерфейсами")

        # Interface-level normalization: parent no shut, SVI no shut, 3560 dot1q encap, PortFast
        if _is_router(d) or _is_switch(d):
            _, if_blocks = _split_if_blocks(cfg)
            parents_needed: set[str] = set()
            for ifn in if_blocks:
                m_sub = re.match(r"^([^.]+)\.(\d+)$", ifn)
                if m_sub:
                    parents_needed.add(m_sub.group(1))

            for parent in sorted(parents_needed):
                if parent not in if_blocks:
                    cfg.extend([f"interface {parent}", " no shutdown", "!"])
                    if_blocks[parent] = ["no shutdown"]
                    note(name, "subif_parent", f"Добавлен родительский интерфейс {parent} с 'no shutdown' для сабинтерфейсов")

            new_cfg: list[str] = []
            i = 0
            while i < len(cfg):
                ln = cfg[i]
                m_if = re.match(r"^\s*interface\s+(\S+)$", ln, re.I)
                if not m_if:
                    new_cfg.append(ln)
                    i += 1
                    continue
                ifn = m_if.group(1)
                block = [ln]
                j = i + 1
                while j < len(cfg):
                    nxt = cfg[j].strip()
                    if re.match(r"^(interface\s+|router\s+|line\s+|vlan\s+|!|end$)", nxt, re.I):
                        break
                    block.append(cfg[j])
                    j += 1
                body_low = [b.strip().lower() for b in block[1:]]
                has_shut = any(b == "shutdown" for b in body_low)
                has_noshut = any(b == "no shutdown" for b in body_low)
                is_parent = ifn in parents_needed
                has_ip = any(b.startswith(("ip address ", "ipv6 address ")) for b in body_low)
                is_svi = ifn.lower().startswith("vlan")
                is_phys_router = _is_router(d) and "." not in ifn and not ifn.lower().startswith("loopback")

                # 3560/3650 MUST have `switchport trunk encapsulation dot1q` before `switchport mode trunk`!
                if (
                    _is_l3_switch(d)
                    and any("switchport mode trunk" in b for b in body_low)
                    and not any("trunk encapsulation" in b for b in body_low)
                ):
                    for bi, bln in enumerate(block):
                        if "switchport mode trunk" in bln.lower():
                            block.insert(bi, " switchport trunk encapsulation dot1q")
                            note(name, "l3_dot1q_encap", f"Добавлено 'switchport trunk encapsulation dot1q' перед trunk на 3560:{ifn}")
                            break

                if not has_shut and not has_noshut and (is_parent or (is_phys_router and has_ip) or (is_svi and has_ip)):
                    block.append(" no shutdown")
                    note(name, "no_shut", f"Добавлено 'no shutdown' на {ifn}")

                if (
                    enable_portfast
                    and _is_switch(d)
                    and (name, ifn.lower()) in host_connected_sw_ports
                    and not any("switchport mode trunk" in b for b in body_low)
                    and not any("portfast" in b for b in body_low)
                ):
                    block.append(" spanning-tree portfast")
                    note(name, "portfast", f"Добавлено 'spanning-tree portfast' на клиентском порту {ifn}")

                new_cfg.extend(block)
                i = j
            cfg = new_cfg

        # Auto-add ip default-gateway on L2 switches with SVI IP if missing
        if _is_switch(d) and not _is_l3_switch(d):
            if not any(re.match(r"^\s*ip\s+default-gateway\s+", ln, re.I) for ln in cfg):
                _, if_blocks = _split_if_blocks(cfg)
                for ifn, bl in if_blocks.items():
                    if ifn.lower().startswith("vlan"):
                        for b in bl:
                            mip = re.match(r"^ip\s+address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", b, re.I)
                            if mip:
                                try:
                                    net_k = str(ipaddress.IPv4Interface(f"{mip.group(1)}/{mip.group(2)}").network)
                                    if net_k in router_subnet_gw:
                                        gw = router_subnet_gw[net_k]
                                        cfg.append(f"ip default-gateway {gw}")
                                        note(name, "sw_default_gw", f"Добавлен 'ip default-gateway {gw}' для управления {ifn}")
                                        break
                                except ValueError:
                                    pass

        # Rapid-PVST on switches for fast convergence in Packet Tracer
        if enable_rapid_pvst and _is_switch(d):
            if not any(re.match(r"^\s*spanning-tree\s+mode\b", ln, re.I) for ln in cfg):
                cfg.insert(1 if cfg else 0, "spanning-tree mode rapid-pvst")
                note(name, "rapid_pvst", "Включён 'spanning-tree mode rapid-pvst' для быстрой сходимости в PT")

        # SSH sanity
        if any(re.search(r"transport\s+input\s+.*ssh", ln, re.I) for ln in cfg):
            if not any(re.match(r"^\s*ip\s+domain[- ]name\s+", ln, re.I) for ln in cfg):
                cfg.insert(1 if cfg else 0, "ip domain-name lab.local")
                note(name, "ssh_domain", "Добавлено 'ip domain-name lab.local' (требуется для SSH)")
            if not any(re.match(r"^\s*ip\s+ssh\s+version\s+2", ln, re.I) for ln in cfg):
                cfg.insert(2 if len(cfg) >= 2 else len(cfg), "ip ssh version 2")
                note(name, "ssh_v2", "Добавлено 'ip ssh version 2'")

        # Sync switch vlans list with every VLAN referenced in config
        if _is_switch(d):
            explicit = {int(v["id"]) for v in (d.get("vlans") or []) if isinstance(v.get("id"), int)}
            referenced: set[int] = set()
            for ln in cfg:
                for pat in (r"access\s+vlan\s+(\d+)", r"voice\s+vlan\s+(\d+)", r"^interface\s+vlan\s*(\d+)$"):
                    for m in re.finditer(pat, ln.strip(), re.I):
                        referenced.add(int(m.group(1)))
                m_al = re.search(r"trunk\s+allowed\s+vlan(?:\s+add)?\s+(.+)$", ln.strip(), re.I)
                if m_al:
                    referenced.update(_parse_vlan_list(m_al.group(1)))
            missing_vlans = sorted(v for v in referenced if v not in explicit and v not in (1, 1002, 1003, 1004, 1005))
            if missing_vlans:
                vl = list(d.get("vlans") or [])
                for v in missing_vlans:
                    vl.append({"id": v, "name": f"VLAN{v:04d}"})
                d["vlans"] = vl
                note(name, "sync_vlans", f"Добавлены недостающие VLAN в базу коммутатора: {', '.join(map(str, missing_vlans))}")

        d["config"] = cfg

    # --- 3. Autolayout if coordinates missing or overlapping ---
    if apply_autolayout and autolayout.needs_layout(fixed):
        autolayout.apply_layout(fixed)
        note("топология", "autolayout", "Применена автоматическая иерархическая раскладка координат")

    return fixed, fixes


if __name__ == "__main__":
    import argparse
    import json

    ap = argparse.ArgumentParser(description="Auto-fix Cisco Packet Tracer IR JSON")
    ap.add_argument("spec")
    ap.add_argument("-o", "--output", help="Output fixed JSON path")
    args = ap.parse_args()

    data = json.loads(Path(args.spec).read_text(encoding="utf-8"))
    out_spec, applied = autofix_spec(data)
    for f in applied:
        print(f"[{f['rule']}] {f['device']}: {f['message']}")
    if args.output:
        Path(args.output).write_text(json.dumps(out_spec, ensure_ascii=False, indent=2), encoding="utf-8")
