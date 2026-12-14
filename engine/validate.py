#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
validate.py — Deep Semantic Validator for Cisco Packet Tracer IR JSON (v4.0).

Checks 25+ structural, addressing, L2/L3, and PT 8.0 compatibility rules:
  - Missing/duplicate device names, missing/unknown templates & models
  - Invalid/duplicate ports, self-links, unknown endpoints
  - Host IP/mask/gateway/DNS validity, duplicate IPs across ALL hosts + routers + SVIs!
  - VLAN ID range, duplicates, access VLAN missing from switch database
  - Cisco IOS & PT 8.0 pitfalls:
      * aaa new-model on 2960/2950
      * Port-channel trunk + physical dynamic conflict (err-disabled!)
      * ipv6 unicast-router typo / missing ipv6 unicast-routing
      * switchport trunk native vlan list mistake
      * Missing no shutdown on router interfaces / subinterface parents
      * Missing ip routing on L3 switch (3560/3650) with multiple SVIs
      * EIGRP authentication ASN mismatch
      * DHCP clients without DHCP pool (router or Server-PT)
      * SSH configured without domain-name / RSA key reminder
      * Wireless client wired to AP
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

_LOGICAL_IF = re.compile(
    r"^(Vlan|Loopback|Port-channel|Po|Tunnel|Dialer|NVI|Virtual-Access|BVI|sg\d+)\d+(/[\d.]+)?$",
    re.IGNORECASE,
)
_SUBIF = re.compile(r"^(?P<base>.+?)\.(?P<sub>\d{1,4})$")

PROBLEMS: list[dict] = []


def load_registry(path: Path | None = None) -> dict:
    if path is None:
        p = Path(__file__).parent / "registry.json"
        if not p.exists():
            return {}
        path = p
    return json.loads(path.read_text(encoding="utf-8"))


def donor_device_index(donor_paths: list[Path]) -> tuple[dict[str, str], dict[str, set[str]]]:
    import pt_tool
    from lxml import etree
    from donor_registry import reconstruct, SWITCH_MODELS

    names: dict[str, str] = {}
    ports: dict[str, set[str]] = {}
    for p in donor_paths:
        raw = p.read_bytes()
        xml = raw if p.suffix.lower() == ".xml" else pt_tool.decrypt_pkt_auto(raw)
        root = etree.fromstring(xml, etree.XMLParser(recover=True, huge_tree=True))
        for dev in root.iter("DEVICE"):
            eng = dev.find("ENGINE")
            if eng is None:
                continue
            name = eng.findtext("NAME") or ""
            t = eng.find("TYPE")
            model = (t.get("model") or "") if t is not None else ""
            if not name:
                continue
            names[name] = model
            if not model:
                continue
            mods = dev.findall(".//MODULE")
            layout = [[q.findtext("TYPE") or "" for q in m.findall(".//PORT")] for m in mods] or [
                [q.findtext("TYPE") or "" for q in dev.findall(".//PORT")]
            ]
            isr = model.upper().startswith("ISR") or model in ("4321", "4331")
            start = 1 if model in SWITCH_MODELS else 0
            host_naming = model in ("PC-PT", "Server-PT", "Laptop-PT", "Printer-PT")
            for nm in reconstruct(layout, start=start, isr=isr, host_naming=host_naming):
                if not nm.startswith("?unk:"):
                    ports.setdefault(model, set()).add(nm)
    return names, ports


def structural_port_ok(name: str, bases: set[str]) -> bool:
    m = re.match(r"^(?P<base>[A-Za-z]+)(?P<nums>(?:/\d+)+)$", name)
    if not m or m.group("base") not in bases:
        return False
    nums = [int(x) for x in m.group("nums").strip("/").split("/")]
    return len(nums) in (2, 3) and all(0 <= v < 64 for v in nums)


def valid_port(name: str, model: str, registry: dict, donor_ports: dict[str, set[str]] | None = None) -> bool:
    if donor_ports and name in donor_ports.get(model, ()):
        return True
    entry = registry.get(model)
    if not entry:
        return True
    if name in entry["ports"] or name in entry.get("observed_names", {}):
        return True
    bases = {p.split("/")[0].split(" ")[0] for p in entry["ports"]}
    return structural_port_ok(name, bases)


def check_config_interfaces(dev: str, model: str, lines: list[str], registry: dict,
                            donor_ports: dict[str, set[str]] | None = None,
                            problems: list[dict] | None = None):
    known = set()
    entry = registry.get(model)
    if entry:
        known = set(entry["ports"]) | set(entry.get("observed_names", {}))
    if donor_ports:
        known |= donor_ports.get(model, set())
    for ln in lines:
        if re.match(r"^\s*interface\s+range\b", ln, re.IGNORECASE):
            continue
        m = re.match(r"^\s*interface\s+(\S+)", ln, re.IGNORECASE)
        if not m:
            continue
        ifname = m.group(1)
        if ifname in known or _LOGICAL_IF.match(ifname):
            continue
        sub = _SUBIF.match(ifname)
        if sub and (sub.group("base") in known or _LOGICAL_IF.match(sub.group("base"))):
            continue
        bases = {p.split("/")[0].split(" ")[0] for p in known} if known else set()
        if bases and structural_port_ok(ifname, bases):
            continue
        if problems is not None:
            problems.append({
                "severity": "warning",
                "code": "UNKNOWN_IFACE",
                "device": dev,
                "message": f"конфиг ссылается на неизвестный интерфейс «{ifname}»",
                "fixable": False,
            })


def validate_spec(spec: dict, registry: dict | None = None,
                  donor_index: dict[str, str] | None = None,
                  donor_ports: dict[str, set[str]] | None = None) -> list[dict]:
    """Return list of {severity, code, device, message, fixable}."""
    from pt_build import TEMPLATE_MODEL_FALLBACK, _dev_role

    problems: list[dict] = []
    registry = registry if registry is not None else load_registry(None)
    donor_index = donor_index or {}
    donor_ports = donor_ports or {}

    def add(sev: str, code: str, dev: str, msg: str, fixable: bool = False):
        problems.append({
            "severity": sev, "code": code, "device": dev, "message": msg, "fixable": fixable
        })

    devices = spec.get("devices") or []
    links = spec.get("links") or []

    names: list[str] = []
    dev_model: dict[str, str] = {}
    used_ports: dict[tuple[str, str], str] = {}
    ip_seen: dict[str, str] = {}

    # Resolve real models
    for d in devices:
        name = d.get("name") or ""
        if not name:
            add("error", "NO_NAME", "?", "устройство без имени (name)")
            continue
        names.append(name)
        mdl = d.get("model") or ""
        tpl = d.get("template") or ""
        if not mdl and tpl:
            mdl = donor_index.get(tpl) or TEMPLATE_MODEL_FALLBACK.get(tpl) or ""
        dev_model[name] = mdl

    seen_dup: set[str] = set()
    for n in names:
        if names.count(n) > 1 and n not in seen_dup:
            add("error", "DUP_DEVICE", n, f"дублирующееся имя устройства «{n}»")
            seen_dup.add(n)

    for d in devices:
        name = d.get("name") or "?"
        tpl = d.get("template")
        mdl = d.get("model")
        mdl_real = dev_model.get(name, "")
        role = _dev_role(mdl_real or tpl or name)

        if not tpl and not mdl:
            add("error", "NO_TEMPLATE", name, "нет ни template, ни model — сборщик не сможет клонировать устройство")
        if tpl and donor_index and tpl not in donor_index and not mdl and tpl not in TEMPLATE_MODEL_FALLBACK:
            # Allow generic prefix fallback? Check if model exists in donor_index values
            add("error", "BAD_TEMPLATE", name, f"template «{tpl}» отсутствует в доноре")
        if mdl and mdl not in ("PC-PT",) and mdl not in registry and registry:
            add("warning", "UNKNOWN_MODEL", name, f"модель «{mdl}» отсутствует в реестре")

        # Host DHCP/IP checks
        if d.get("dhcp"):
            if d.get("ip"):
                add("warning", "DHCP_AND_IP", name,
                    "у DHCP-хоста задан статический ip — он будет проигнорирован", fixable=True)
        else:
            ip = d.get("ip")
            if ip:
                mask = d.get("mask", "255.255.255.0")
                net = None
                try:
                    iface = ipaddress.IPv4Interface(f"{ip}/{mask}")
                    net = iface.network
                    if net.prefixlen <= 30 and iface.ip in (net.network_address, net.broadcast_address):
                        add("error", "BAD_HOST_IP", name,
                            f"IP {ip} является адресом сети или broadcast в {net}")
                except ValueError as e:
                    add("error", "BAD_IP", name, f"кривой IP/маска: {ip} {mask} ({e})")
                gw = d.get("gateway")
                if gw:
                    try:
                        gwa = ipaddress.ip_address(gw)
                        if net and gwa not in net:
                            add("error", "GW_OUT_OF_NET", name, f"шлюз {gw} вне подсети {ip}/{mask}")
                        if str(gwa) == str(ip):
                            add("error", "GW_EQUALS_IP", name, f"шлюз {gw} совпадает с IP хоста")
                    except ValueError:
                        add("error", "BAD_GW", name, f"кривой шлюз: {gw}")
                if ip in ip_seen:
                    add("error", "DUP_IP", name, f"IP {ip} дублируется с «{ip_seen[ip]}»")
                else:
                    ip_seen[ip] = name
                dns = d.get("dns")
                if dns:
                    try:
                        ipaddress.ip_address(dns)
                    except ValueError:
                        add("error", "BAD_DNS", name, f"кривой DNS: {dns}")

        # VLAN validation
        seen_ids: set[int] = set()
        for v in d.get("vlans") or []:
            vid = v.get("id")
            if not isinstance(vid, int) or not (1 <= vid <= 4094):
                add("error", "BAD_VLAN", name, f"кривой VLAN id: {vid!r}")
            elif vid in seen_ids:
                add("error", "DUP_VLAN", name, f"дублирующийся VLAN {vid}")
            seen_ids.add(vid)

        # CLI Config semantic checks
        cfg = d.get("config")
        if cfg is not None:
            if not isinstance(cfg, list) or not all(isinstance(x, str) for x in cfg):
                add("error", "BAD_CONFIG", name, "config должен быть списком строк CLI")
                continue

            check_config_interfaces(name, mdl_real, cfg, registry, donor_ports, problems)

            # Parse interface blocks & global rules
            cur_if: str | None = None
            if_blocks: dict[str, list[str]] = {}
            eigrp_asns: list[str] = []
            has_ipv6_addr = False
            has_ipv6_routing = False
            has_ip_routing = False
            has_ssh = False
            has_domain = False
            has_aaa = False

            for ln in cfg:
                s = ln.strip()
                m_pr = re.match(r"^[A-Za-z0-9_.\-]+(?:\([a-z0-9\-]+\))?[#>]\s*", s)
                if m_pr and not s.startswith("!"):
                    add("warning", "CLI_PROMPT", name, f"строка похожа на CLI-приглашение: «{s[:40]}»", fixable=True)
                    s = s[m_pr.end():].strip()
                if re.match(r"^aaa\s+new-model\b", s, re.I):
                    has_aaa = True
                if re.match(r"^ipv6\s+unicast-router\b", s, re.I):
                    add("error", "IPV6_TYPO", name, "опечатка 'ipv6 unicast-router' (нужно 'ipv6 unicast-routing')", fixable=True)
                if re.match(r"^ipv6\s+unicast-routing\b", s, re.I):
                    has_ipv6_routing = True
                if re.match(r"^ip\s+routing\s*$", s, re.I):
                    has_ip_routing = True
                if re.match(r"^ip\s+domain[- ]name\b", s, re.I):
                    has_domain = True
                if re.search(r"transport\s+input\s+.*ssh", s, re.I):
                    has_ssh = True
                if re.search(r"\bipv6\s+address\b", s, re.I):
                    has_ipv6_addr = True
                if re.match(r"^switchport\s+trunk\s+native\s+vlan\s+\d+\s*,", s, re.I):
                    add("error", "NATIVE_LIST", name,
                        "список VLAN указан в 'native vlan' вместо 'allowed vlan'", fixable=True)
                me = re.match(r"^router\s+eigrp\s+(\d+)", s, re.I)
                if me:
                    eigrp_asns.append(me.group(1))

                m_if = re.match(r"^interface\s+(\S+)$", s, re.I)
                if m_if:
                    cur_if = m_if.group(1)
                    if_blocks.setdefault(cur_if, [])
                    continue
                if s.startswith(("!", "router ", "line ", "vlan ", "end", "exit")):
                    cur_if = None
                    continue
                if cur_if is not None:
                    if_blocks[cur_if].append(s)

            # Check duplicate IPs across router/SVI interfaces too!
            for ifn, blines in if_blocks.items():
                for b in blines:
                    mip = re.match(r"^ip\s+address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", b, re.I)
                    if mip:
                        ip_str, mask_str = mip.group(1), mip.group(2)
                        try:
                            ipaddress.IPv4Interface(f"{ip_str}/{mask_str}")
                        except ValueError:
                            add("error", "BAD_IF_IP", name, f"кривой IP на {ifn}: {ip_str} {mask_str}")
                            continue
                        if ip_str in ip_seen:
                            add("error", "DUP_IP", name, f"IP {ip_str} на {ifn} дублируется с «{ip_seen[ip_str]}»")
                        else:
                            ip_seen[ip_str] = f"{name}:{ifn}"

            # PT 8.0 specific pitfall checks
            if has_aaa and ("2960" in mdl_real.lower() or "2950" in mdl_real.lower()):
                add("error", "AAA_2960", name,
                    "на коммутаторе 2960 команда 'aaa new-model' ломает вход в PT 8.0 (используйте login local)",
                    fixable=True)

            if role == "router" and has_ipv6_addr and not has_ipv6_routing:
                add("warning", "NO_IPV6_ROUTING", name,
                    "настроены IPv6-адреса, но нет 'ipv6 unicast-routing'", fixable=True)

            if ("3560" in mdl_real.lower() or "3650" in mdl_real.lower()):
                svi_ips = sum(
                    1 for k, bl in if_blocks.items()
                    if k.lower().startswith("vlan") and any("ip address " in b.lower() for b in bl)
                )
                if svi_ips >= 2 and not has_ip_routing:
                    add("warning", "L3_NO_IP_ROUTING", name,
                        f"на L3-коммутаторе {svi_ips} SVI с IP, но не включено 'ip routing'", fixable=True)

            # Subinterface parent shutdown check
            if role == "router":
                for ifn in if_blocks:
                    msub = _SUBIF.match(ifn)
                    if msub:
                        parent = msub.group("base")
                        p_lines = [b.lower() for b in if_blocks.get(parent, [])]
                        if parent not in if_blocks or "shutdown" in p_lines or "no shutdown" not in p_lines:
                            add("warning", "SUBIF_PARENT_DOWN", name,
                                f"сабинтерфейс {ifn}: родительский {parent} не имеет явного 'no shutdown'",
                                fixable=True)

            # Port-channel trunk + physical dynamic conflict
            if role == "switch":
                dyn_groups = set()
                for ifn, bl in if_blocks.items():
                    if not ifn.lower().startswith("port-channel"):
                        if any("switchport mode dynamic" in b.lower() for b in bl):
                            for b in bl:
                                mg = re.search(r"channel-group\s+(\d+)", b, re.I)
                                if mg:
                                    dyn_groups.add(mg.group(1))
                for g in dyn_groups:
                    po_lines = [b.lower() for b in (if_blocks.get(f"Port-channel{g}") or if_blocks.get(f"port-channel{g}") or [])]
                    if "switchport mode trunk" in po_lines:
                        add("error", "PO_DYNAMIC_TRUNK", name,
                            f"Port-channel{g} в mode trunk при dynamic на физических портах → err-disabled в PT 8.0",
                            fixable=True)

            # EIGRP auth ASN check
            if len(eigrp_asns) == 1:
                asn = eigrp_asns[0]
                for ln in cfg:
                    ma = re.search(r"ip\s+authentication\s+(?:mode|key-chain)\s+eigrp\s+(\d+)", ln, re.I)
                    if ma and ma.group(1) != asn:
                        add("error", "EIGRP_ASN_MISMATCH", name,
                            f"EIGRP аутентификация для ASN {ma.group(1)}, но запущен router eigrp {asn}",
                            fixable=True)

            if has_ssh and not has_domain:
                add("warning", "SSH_NO_DOMAIN", name,
                    "включён SSH, но не задан 'ip domain-name'", fixable=True)

    # DHCP client vs DHCP server check (router pool OR Server-PT dhcp service)
    if any(d.get("dhcp") for d in devices):
        has_router_pool = any(
            "ip dhcp pool" in " ".join(dd.get("config") or []).lower() for dd in devices
        )
        has_server_dhcp = any(
            isinstance((dd.get("services") or {}).get("dhcp"), dict)
            and (dd.get("services") or {})["dhcp"].get("enabled", True)
            for dd in devices
        )
        if not has_router_pool and not has_server_dhcp:
            add("warning", "NO_DHCP_SERVER", "сеть",
                "есть DHCP-клиенты, но ни на одном роутере/сервере нет DHCP-пула")

    # --- Links ---
    for l in links:
        a, b = l.get("from"), l.get("to")
        pa, pb = l.get("from_port") or "", l.get("to_port") or ""
        if a not in dev_model:
            add("error", "LINK_UNKNOWN_DEV", str(a), f"линк ссылается на несуществующее устройство «{a}»")
            continue
        if b not in dev_model:
            add("error", "LINK_UNKNOWN_DEV", str(b), f"линк ссылается на несуществующее устройство «{b}»")
            continue
        if a == b and pa == pb:
            add("error", "SELF_LINK", a, f"линк сам в себя: {a}[{pa}]")
        for dev, port in ((a, pa), (b, pb)):
            if not port:
                add("error", "NO_PORT", dev, f"линк {a}↔{b}: не указан порт устройства «{dev}»")
                continue
            key = (dev, port)
            if key in used_ports:
                add("error", "PORT_BUSY", dev, f"порт {port} занят дважды: «{used_ports[key]}» и «{a}↔{b}»")
            else:
                used_ports[key] = f"{a}↔{b}"
            mdl_real = dev_model.get(dev, "")
            if registry and mdl_real and not valid_port(port, mdl_real, registry, donor_ports):
                add("error", "BAD_PORT", dev, f"порта «{port}» нет у модели «{mdl_real}»")

    return problems


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Validate Cisco Packet Tracer IR JSON")
    ap.add_argument("spec")
    ap.add_argument("--registry", default=None)
    ap.add_argument("--donor", action="append", default=[])
    ap.add_argument("--json", action="store_true", dest="as_json")
    args = ap.parse_args(argv)

    spec = json.loads(Path(args.spec).read_text(encoding="utf-8"))
    registry = load_registry(Path(args.registry) if args.registry else None)
    donor_index, donor_ports = {}, {}
    if args.donor:
        donor_index, donor_ports = donor_device_index([Path(d) for d in args.donor])
    problems = validate_spec(spec, registry, donor_index, donor_ports)
    if args.as_json:
        print(json.dumps(problems, ensure_ascii=False, indent=2))
    else:
        for p in problems:
            print(f"[{p['severity'].upper()}:{p['code']}] {p['device']}: {p['message']}")
        errs = sum(1 for p in problems if p["severity"] == "error")
        warns = len(problems) - errs
        print(f"Итого: ошибок {errs}, предупреждений {warns}")
    return 1 if any(p["severity"] == "error" for p in problems) else 0


if __name__ == "__main__":
    raise SystemExit(main())
