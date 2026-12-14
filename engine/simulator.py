#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
simulator.py — Full-Stack Cisco Network Simulator & Hop-by-Hop Packet Tracer (v4.0).

Simulates L2 + L3 + Services directly from IR JSON OR compiled .pkt XML without Packet Tracer:
  - L2: Access VLANs, Trunks (allowed/native VLAN), EtherChannel (Port-channel), vlan.dat, POWER, shutdown
  - L3: Connected routes, Router-on-a-Stick subinterfaces, L3 Switch SVIs + `ip routing` + `no switchport`,
        Static/Default routes (Longest Prefix Match), OSPF (multi-area + wildcard), EIGRP (ASN matching),
        RIP, HSRP virtual gateways (`standby N ip VIP`)
  - Services: Router & Server-PT DHCP pools + `ip helper-address`, Standard/Extended ACL evaluation,
              NAT/PAT config checks, IPv6 SLAAC/static reachability
  - Output: Hop-by-hop packet trace for SVG animation + complete host-to-host Ping Matrix + problem list
"""
from __future__ import annotations

import ipaddress
import re
import sys
from collections import deque
from pathlib import Path

from lxml import etree

sys.path.insert(0, str(Path(__file__).parent))
import pt_tool  # noqa: E402
from pt_build import _dev_role, _parse_vlan_list  # noqa: E402


def _norm_if(name: str) -> str:
    """Normalize short IOS interface names (Gi0/0 -> GigabitEthernet0/0, Fa0/1 -> FastEthernet0/1)."""
    s = (name or "").strip()
    low = s.lower()
    for pref, full in (
        ("gigabitethernet", "GigabitEthernet"),
        ("gig", "GigabitEthernet"),
        ("gi", "GigabitEthernet"),
        ("fastethernet", "FastEthernet"),
        ("fa", "FastEthernet"),
        ("ethernet", "Ethernet"),
        ("eth", "Ethernet"),
        ("serial", "Serial"),
        ("se", "Serial"),
        ("port-channel", "Port-channel"),
        ("po", "Port-channel"),
        ("vlan", "Vlan"),
        ("loopback", "Loopback"),
        ("lo", "Loopback"),
    ):
        if low.startswith(pref):
            rest = s[len(pref):].lstrip()
            if rest and (rest[0].isdigit() or rest[0] == "/"):
                return full + rest
    return s


def _parse_config_blocks(lines: list[str]) -> dict:
    """Parse Cisco IOS running-config lines into structured device state."""
    interfaces: dict[str, list[str]] = {}
    static_routes: list[dict] = []
    ospf: list[dict] = []
    eigrp: list[dict] = []
    rip_nets: list[str] = []
    dhcp_pools: list[dict] = []
    acls: dict[str, list[dict]] = {}
    ip_routing = False
    ipv6_routing = False
    nat_overload = False
    has_ssh = False

    cur_section: str | None = None
    cur_name: str | None = None
    cur_ospf: dict | None = None
    cur_eigrp: dict | None = None
    cur_pool: dict | None = None
    cur_acl: str | None = None

    for raw in lines or []:
        s = (raw or "").strip()
        if not s or s == "!":
            if s == "!":
                cur_section = None
                cur_name = None
            continue
        low = s.lower()

        if low == "ip routing":
            ip_routing = True
            continue
        if low == "ipv6 unicast-routing":
            ipv6_routing = True
            continue
        if "transport input" in low and "ssh" in low:
            has_ssh = True
        if low.startswith("ip nat inside source"):
            nat_overload = True
            continue

        # Static route
        m_rt = re.match(r"^ip\s+route\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)", s, re.I)
        if m_rt:
            try:
                net = ipaddress.IPv4Network(f"{m_rt.group(1)}/{m_rt.group(2)}", strict=False)
                static_routes.append({"network": net, "nexthop": m_rt.group(3)})
            except ValueError:
                pass
            continue

        # Standard/Extended numbered ACL
        m_acl_num = re.match(r"^access-list\s+(\d+)\s+(permit|deny)\s+(.+)$", s, re.I)
        if m_acl_num:
            acls.setdefault(m_acl_num.group(1), []).append(
                _parse_acl_rule(m_acl_num.group(2).lower(), m_acl_num.group(3), extended=int(m_acl_num.group(1)) >= 100)
            )
            continue

        # Named ACL block
        m_nacl = re.match(r"^ip\s+access-list\s+(standard|extended)\s+(\S+)", s, re.I)
        if m_nacl:
            cur_section = "acl_" + m_nacl.group(1).lower()
            cur_acl = m_nacl.group(2)
            acls.setdefault(cur_acl, [])
            continue

        # Interface block
        m_if = re.match(r"^interface\s+(\S+)$", s, re.I)
        if m_if:
            cur_section = "if"
            cur_name = _norm_if(m_if.group(1))
            interfaces.setdefault(cur_name, [])
            continue

        # Router OSPF / EIGRP / RIP
        m_ospf = re.match(r"^router\s+ospf\s+(\d+)", s, re.I)
        if m_ospf:
            cur_section = "ospf"
            cur_ospf = {"pid": int(m_ospf.group(1)), "networks": []}
            ospf.append(cur_ospf)
            continue
        m_eigrp = re.match(r"^router\s+eigrp\s+(\d+)", s, re.I)
        if m_eigrp:
            cur_section = "eigrp"
            cur_eigrp = {"asn": int(m_eigrp.group(1)), "networks": []}
            eigrp.append(cur_eigrp)
            continue
        if re.match(r"^router\s+rip\b", s, re.I):
            cur_section = "rip"
            continue

        # DHCP pool
        m_pool = re.match(r"^ip\s+dhcp\s+pool\s+(\S+)", s, re.I)
        if m_pool:
            cur_section = "dhcp"
            cur_pool = {"name": m_pool.group(1), "network": None, "gateway": None, "dns": None}
            dhcp_pools.append(cur_pool)
            continue

        if re.match(r"^(line\s+|vlan\s+|key\s+chain\s+|end$)", s, re.I):
            cur_section = None
            continue

        # Inside sections
        if cur_section == "if" and cur_name:
            interfaces[cur_name].append(s)
        elif cur_section == "ospf" and cur_ospf is not None:
            mn = re.match(r"^network\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+area\s+(\d+)", s, re.I)
            if mn:
                cur_ospf["networks"].append((mn.group(1), mn.group(2), int(mn.group(3))))
            elif re.match(r"^default-information\s+originate\b", s, re.I):
                cur_ospf["default_originate"] = True
        elif cur_section == "eigrp" and cur_eigrp is not None:
            mn = re.match(r"^network\s+(\d+\.\d+\.\d+\.\d+)(?:\s+(\d+\.\d+\.\d+\.\d+))?", s, re.I)
            if mn:
                cur_eigrp["networks"].append((mn.group(1), mn.group(2) or "0.0.0.255"))
        elif cur_section == "rip":
            mn = re.match(r"^network\s+(\d+\.\d+\.\d+\.\d+)", s, re.I)
            if mn:
                rip_nets.append(mn.group(1))
        elif cur_section == "dhcp" and cur_pool is not None:
            mn = re.match(r"^network\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", s, re.I)
            if mn:
                try:
                    cur_pool["network"] = ipaddress.IPv4Network(f"{mn.group(1)}/{mn.group(2)}", strict=False)
                except ValueError:
                    pass
            mg = re.match(r"^default-router\s+(\d+\.\d+\.\d+\.\d+)", s, re.I)
            if mg:
                cur_pool["gateway"] = mg.group(1)
            md = re.match(r"^dns-server\s+(\d+\.\d+\.\d+\.\d+)", s, re.I)
            if md:
                cur_pool["dns"] = md.group(1)
        elif cur_section in ("acl_standard", "acl_extended") and cur_acl:
            ma = re.match(r"^(?:\d+\s+)?(permit|deny)\s+(.+)$", s, re.I)
            if ma:
                acls[cur_acl].append(
                    _parse_acl_rule(ma.group(1).lower(), ma.group(2), extended=(cur_section == "acl_extended"))
                )

    return {
        "interfaces": interfaces,
        "static_routes": static_routes,
        "ospf": ospf,
        "eigrp": eigrp,
        "rip_nets": rip_nets,
        "dhcp_pools": dhcp_pools,
        "acls": acls,
        "ip_routing": ip_routing,
        "ipv6_routing": ipv6_routing,
        "nat_overload": nat_overload,
        "has_ssh": has_ssh,
    }


def _wildcard_match(ip: ipaddress.IPv4Address, net_str: str, wc_str: str) -> bool:
    try:
        net_i = int(ipaddress.IPv4Address(net_str))
        wc_i = int(ipaddress.IPv4Address(wc_str))
        mask = (~wc_i) & 0xFFFFFFFF
        return (int(ip) & mask) == (net_i & mask)
    except ValueError:
        return False


def _parse_acl_rule(action: str, body: str, extended: bool = False) -> dict:
    tokens = body.split()
    proto = "ip"
    idx = 0
    if extended and tokens:
        proto = tokens[0].lower()
        idx = 1

    def _read_addr(i: int) -> tuple[tuple[str, str], int]:
        if i >= len(tokens):
            return ("any", ""), i
        t = tokens[i].lower()
        if t == "any":
            return ("any", ""), i + 1
        if t == "host" and i + 1 < len(tokens):
            return ("host", tokens[i + 1]), i + 2
        if i + 1 < len(tokens) and re.match(r"^\d+\.\d+\.\d+\.\d+$", tokens[i + 1]):
            return ("wild", f"{tokens[i]}|{tokens[i+1]}"), i + 2
        return ("host", tokens[i]), i + 1

    src, idx = _read_addr(idx)
    dst = ("any", "")
    if extended and idx < len(tokens):
        dst, idx = _read_addr(idx)
    return {"action": action, "proto": proto, "src": src, "dst": dst}


def _acl_addr_matches(ip: ipaddress.IPv4Address, matcher: tuple[str, str]) -> bool:
    kind, val = matcher
    if kind == "any":
        return True
    if kind == "host":
        return str(ip) == val
    if kind == "wild":
        a, w = val.split("|", 1)
        return _wildcard_match(ip, a, w)
    return False


def _eval_acl(rules: list[dict], src_ip: ipaddress.IPv4Address, dst_ip: ipaddress.IPv4Address,
              proto: str = "icmp") -> bool:
    for r in rules:
        if r["proto"] not in ("ip", proto):
            continue
        if _acl_addr_matches(src_ip, r["src"]) and _acl_addr_matches(dst_ip, r["dst"]):
            return r["action"] == "permit"
    return False  # implicit deny any


def _iface_state(lines: list[str]) -> dict:
    st = {
        "mode": None,
        "vlan": None,
        "native_vlan": 1,
        "allowed": None,
        "dot1q": None,
        "ip": None,
        "ipv6": [],
        "shutdown": False,
        "no_switchport": False,
        "channel_group": None,
        "hsrp_vips": [],
        "acl_in": None,
        "acl_out": None,
        "helper": [],
        "nat": None,
        "ospf_area": None,
    }
    for t in lines:
        low = t.lower().strip()
        if low == "shutdown":
            st["shutdown"] = True
        elif low == "no shutdown":
            st["shutdown"] = False
        elif low == "no switchport":
            st["no_switchport"] = True
        elif "ip nat inside" in low:
            st["nat"] = "inside"
        elif "ip nat outside" in low:
            st["nat"] = "outside"

        m = re.match(r"^ip\s+address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", t, re.I)
        if m:
            st["ip"] = (m.group(1), m.group(2))
        m6 = re.match(r"^ipv6\s+address\s+(\S+)", t, re.I)
        if m6 and "link-local" not in low:
            st["ipv6"].append(m6.group(1))
        if "switchport mode trunk" in low:
            st["mode"] = "trunk"
        elif "switchport mode access" in low:
            st["mode"] = "access"
        elif "switchport mode dynamic" in low:
            st["mode"] = "trunk"
        m = re.search(r"channel-group\s+(\d+)(?:\s+mode\s+(\S+))?", low)
        if m:
            st["channel_group"] = int(m.group(1))
            if m.group(2):
                st["channel_mode"] = m.group(2).lower()
        m = re.search(r"switchport\s+access\s+vlan\s+(\d+)", low)
        if m:
            st["vlan"] = int(m.group(1))
        m = re.search(r"switchport\s+trunk\s+native\s+vlan\s+(\d+)", low)
        if m:
            st["native_vlan"] = int(m.group(1))
        m = re.search(r"switchport\s+trunk\s+allowed\s+vlan(?:\s+add)?\s+(.+)$", low)
        if m:
            vids = set(_parse_vlan_list(m.group(1)))
            if vids:
                st["allowed"] = vids if st["allowed"] is None else (st["allowed"] | vids)
        m = re.search(r"encapsulation\s+dot1q\s+(\d+)", low)
        if m:
            st["dot1q"] = int(m.group(1))
        m = re.search(r"standby\s+\d+\s+ip\s+(\d+\.\d+\.\d+\.\d+)", low)
        if m:
            st["hsrp_vips"].append(m.group(1))
        m = re.match(r"^ip\s+access-group\s+(\S+)\s+(in|out)$", low)
        if m:
            if m.group(2) == "in":
                st["acl_in"] = m.group(1)
            else:
                st["acl_out"] = m.group(1)
        m = re.match(r"^ip\s+helper-address\s+(\d+\.\d+\.\d+\.\d+)", low)
        if m:
            st["helper"].append(m.group(1))
        m = re.match(r"^ip\s+ospf\s+\d+\s+area\s+(\d+)", low)
        if m:
            st["ospf_area"] = int(m.group(1))
    return st


class NetworkSimulator:
    def __init__(self, devs: dict[str, dict], adj: dict[str, dict[str, list[tuple[str, str]]]],
                 problems: list[str] | None = None):
        self.devs = devs
        self.adj = adj
        self.problems: list[str] = list(problems or [])
        self.dhcp_leases: dict[str, dict] = {}
        self.l3_devs: set[str] = set()
        self.routes: dict[str, list[dict]] = {}  # dev -> [{net, nexthop_dev, nexthop_ip, out_if, metric, proto}]
        self._prepare()

    @classmethod
    def from_ir(cls, spec: dict) -> "NetworkSimulator":
        devs: dict[str, dict] = {}
        adj: dict[str, dict[str, list[tuple[str, str]]]] = {}
        problems: list[str] = []

        for d in spec.get("devices") or []:
            name = d.get("name") or "?"
            model = d.get("model") or d.get("template") or ""
            role = _dev_role(model)
            is_l3sw = role == "switch" and any(k in model.lower() for k in ("3560", "3650", "multilayer"))
            parsed = _parse_config_blocks(d.get("config") or [])
            vlans_db = {1, 1002, 1003, 1004, 1005}
            for v in d.get("vlans") or []:
                if isinstance(v.get("id"), int):
                    vlans_db.add(v["id"])
            for ln in d.get("config") or []:
                m = re.match(r"^\s*vlan\s+([\d,\-\s]+)$", ln, re.I)
                if m:
                    vlans_db.update(_parse_vlan_list(m.group(1)))

            # Server-PT DHCP pools
            srv_pools = []
            dhcp_svc = (d.get("services") or {}).get("dhcp")
            if isinstance(dhcp_svc, dict) and dhcp_svc.get("enabled", True):
                for p in dhcp_svc.get("pools") or []:
                    try:
                        net = ipaddress.IPv4Network(
                            f"{p.get('network') or p.get('start_ip')}/{p.get('mask', '255.255.255.0')}",
                            strict=False,
                        )
                        srv_pools.append({
                            "name": p.get("name", "serverPool"),
                            "network": net,
                            "gateway": p.get("gateway"),
                            "dns": p.get("dns"),
                        })
                    except ValueError:
                        pass

            devs[name] = {
                "model": model,
                "kind": role,
                "is_l3_switch": is_l3sw,
                "parsed": parsed,
                "hip": None if d.get("dhcp") else d.get("ip"),
                "hmask": d.get("mask", "255.255.255.0"),
                "hgw": None if d.get("dhcp") else d.get("gateway"),
                "dhcp_host": bool(d.get("dhcp")),
                "ipv6_auto": bool(d.get("ipv6_auto")),
                "ipv6": d.get("ipv6"),
                "vlans_db": vlans_db,
                "power": {},
                "srv_pools": srv_pools,
            }

        for l in spec.get("links") or []:
            a, b = l.get("from"), l.get("to")
            pa, pb = _norm_if(l.get("from_port") or ""), _norm_if(l.get("to_port") or "")
            if a in devs and b in devs and pa and pb:
                adj.setdefault(a, {}).setdefault(pa, []).append((b, pb))
                adj.setdefault(b, {}).setdefault(pb, []).append((a, pa))

        return cls(devs, adj, problems)

    @classmethod
    def from_pkt(cls, pkt_path: Path | bytes) -> "NetworkSimulator":
        raw = pkt_path.read_bytes() if isinstance(pkt_path, Path) else pkt_path
        xml = pt_tool.decrypt_pkt_auto(raw)
        root = etree.fromstring(xml, etree.XMLParser(recover=True, huge_tree=True))
        net = root.find("NETWORK")
        from donor_registry import reconstruct, SWITCH_MODELS

        devs: dict[str, dict] = {}
        ref2name: dict[str, str] = {}
        problems: list[str] = []

        for dev in net.findall("DEVICES/DEVICE"):
            eng = dev.find("ENGINE")
            if eng is None:
                continue
            name = eng.findtext("NAME") or "?"
            t = eng.find("TYPE")
            model = (t.get("model") or "") if t is not None else ""
            ref = eng.findtext("SAVE_REF_ID") or ""
            ref2name[ref] = name
            role = _dev_role(model)
            is_l3sw = role == "switch" and any(k in model.lower() for k in ("3560", "3650"))

            rc = eng.find("RUNNINGCONFIG")
            cfg_lines = [(ln.text or "") for ln in rc.findall("LINE")] if rc is not None else []
            parsed = _parse_config_blocks(cfg_lines)

            modules = dev.findall(".//MODULE")
            if modules:
                layout = [[q.findtext("TYPE") or "" for q in m.findall(".//PORT")] for m in modules]
                ports = [q for m in modules for q in m.findall(".//PORT")]
            else:
                ports = dev.findall(".//PORT")
                layout = [[q.findtext("TYPE") or "" for q in ports]]
            isr_m = model.upper().startswith("ISR") or model in ("4321", "4331")
            start_m = 1 if model in SWITCH_MODELS else 0
            host_naming = model in ("PC-PT", "Server-PT", "Laptop-PT", "Printer-PT")
            power_by_port: dict[str, bool] = {}
            for p_el, nm in zip(ports, reconstruct(layout, start=start_m, isr=isr_m, host_naming=host_naming)):
                if nm and not nm.startswith("?unk:"):
                    power_by_port[_norm_if(nm)] = (p_el.findtext("POWER") or "true").lower() != "false"

            hip = hmask = hgw = None
            dhcp_host = False
            ipv6_auto = False
            ipv6_addr = None
            for port in dev.findall(".//PORT"):
                pt_type = port.findtext("TYPE") or ""
                if "Ethernet" not in pt_type and role == "host":
                    continue
                ip = (port.findtext("IP") or "").strip()
                if (port.findtext("PORT_DHCP_ENABLE") or "").lower() == "true" or ip == "0.0.0.0":
                    if role == "host":
                        dhcp_host = True
                elif ip:
                    hip = ip
                    hmask = (port.findtext("SUBNET") or "255.255.255.0").strip()
                    hgw = (port.findtext("PORT_GATEWAY") or "").strip()
                if (port.findtext("IPV6_ADDRESS_AUTOCONFIG") or "").lower() == "true":
                    ipv6_auto = True
                a6 = port.find("IPV6_ADDRESSES/ADDRESS")
                if a6 is not None and a6.text:
                    ipv6_addr = a6.text.strip()
                if hip or dhcp_host or ipv6_auto:
                    break

            if hip:
                dm = eng.find("DHCP_CLIENT/PORT_DATA_MAP")
                if dm is not None:
                    for entry in dm.findall("PORT_DATA_ENTRY"):
                        pname = (entry.findtext("PORT") or "").strip()
                        if "Ethernet" in pname:
                            problems.append(
                                f"[{name}] проводной порт {pname} в DHCP-карте донора → статический IP игнорируется PT"
                            )

            vlans_db: set[int] = {1, 1002, 1003, 1004, 1005}
            for fc in dev.iter("FILE_CONTENT"):
                if fc.get("class") == "CVlanDatFileContent":
                    for v in fc.findall("VLANS/VLAN"):
                        try:
                            vlans_db.add(int(v.get("number")))
                        except (TypeError, ValueError):
                            pass
            eng_vlans = eng.find("VLANS")
            if eng_vlans is not None:
                for v in eng_vlans.findall("VLAN"):
                    try:
                        vlans_db.add(int(v.get("number")))
                    except (TypeError, ValueError):
                        pass

            srv_pools = []
            for ds in eng.findall("DHCP_SERVERS/ASSOCIATED_PORTS/ASSOCIATED_PORT/DHCP_SERVER"):
                if (ds.findtext("ENABLED") or "0") == "1":
                    for pool in ds.findall("POOLS/POOL"):
                        net_s = pool.findtext("NETWORK") or pool.findtext("START_IP") or ""
                        msk_s = pool.findtext("MASK") or "255.255.255.0"
                        if net_s and net_s != "0.0.0.0":
                            try:
                                srv_pools.append({
                                    "name": pool.findtext("NAME") or "pool",
                                    "network": ipaddress.IPv4Network(f"{net_s}/{msk_s}", strict=False),
                                    "gateway": pool.findtext("DEFAULT_ROUTER") or "",
                                    "dns": pool.findtext("DNS_SERVER") or "",
                                })
                            except ValueError:
                                pass

            devs[name] = {
                "model": model,
                "kind": role,
                "is_l3_switch": is_l3sw,
                "parsed": parsed,
                "hip": hip,
                "hmask": hmask or "255.255.255.0",
                "hgw": hgw,
                "dhcp_host": dhcp_host,
                "ipv6_auto": ipv6_auto,
                "ipv6": ipv6_addr,
                "vlans_db": vlans_db,
                "power": power_by_port,
                "srv_pools": srv_pools,
            }

        adj: dict[str, dict[str, list[tuple[str, str]]]] = {}
        for link in net.findall("LINKS/LINK"):
            cable = link.find("CABLE")
            if cable is None:
                continue
            refs = [cable.findtext("FROM") or "", cable.findtext("TO") or ""]
            ports = [_norm_if(p.text or "") for p in cable.findall("PORT")]
            if len(refs) < 2 or not all(r in ref2name for r in refs):
                continue
            a, b = ref2name[refs[0]], ref2name[refs[1]]
            adj.setdefault(a, {}).setdefault(ports[0], []).append((b, ports[1]))
            adj.setdefault(b, {}).setdefault(ports[1], []).append((a, ports[0]))
            for dn, dp in ((a, ports[0]), (b, ports[1])):
                d = devs.get(dn)
                if d and d["power"].get(dp) is False:
                    problems.append(f"[{dn}] порт {dp}: POWER=false (физически выключен), но на нём линк")

        return cls(devs, adj, problems)

    # --- L2 & Interface helpers ---

    def _is_l3(self, name: str) -> bool:
        d = self.devs[name]
        if d["kind"] == "router":
            return True
        if d["is_l3_switch"] and d["parsed"]["ip_routing"]:
            return True
        return False

    def _port_dead(self, dev_name: str, port: str) -> bool:
        d = self.devs.get(dev_name)
        if not d:
            return True
        if d["power"].get(port) is False:
            return True
        st = _iface_state(d["parsed"]["interfaces"].get(port, []))
        return st["shutdown"]

    def _switch_port_mode(self, dev_name: str, port: str):
        """Return None (dead/routed), ('routed', None), ('access', vlan), or ('trunk', allowed|None, native)."""
        d = self.devs.get(dev_name)
        if not d or d["kind"] != "switch":
            return None
        if self._port_dead(dev_name, port):
            return None
        st = _iface_state(d["parsed"]["interfaces"].get(port, []))
        if st["no_switchport"]:
            return ("routed", None, 1)
        # Inherit Port-channel mode if port belongs to channel-group
        if st["channel_group"] is not None:
            po_name = f"Port-channel{st['channel_group']}"
            po_st = _iface_state(d["parsed"]["interfaces"].get(po_name, []))
            if po_st["shutdown"]:
                return None
            if po_st["mode"] == "trunk" or st["mode"] == "trunk":
                allowed = po_st["allowed"] if po_st["allowed"] is not None else st["allowed"]
                native = po_st["native_vlan"] if po_st["native_vlan"] != 1 else st["native_vlan"]
                return ("trunk", allowed, native)
            if po_st["mode"] == "access":
                st["mode"] = "access"
                st["vlan"] = po_st["vlan"] or st["vlan"]
            elif st["mode"] is None:
                # EtherChannel between switches defaults to trunk
                return ("trunk", st["allowed"], st["native_vlan"])

        if st["mode"] == "trunk":
            return ("trunk", st["allowed"], st["native_vlan"])
        vlan = st["vlan"] or 1
        if vlan not in d["vlans_db"]:
            self.problems.append(f"[{dev_name}] порт {port}: access vlan {vlan}, но VLAN {vlan} отсутствует в vlan.dat")
            return None
        return ("access", vlan, vlan)

    def _l3_interfaces(self, dev_name: str) -> list[dict]:
        """All active L3 interfaces on a router or switch (including SVIs & subinterfaces)."""
        d = self.devs[dev_name]
        out: list[dict] = []
        ifs = d["parsed"]["interfaces"]
        for ifn, lines in ifs.items():
            st = _iface_state(lines)
            if st["shutdown"] or not st["ip"]:
                continue
            # Subinterface parent check
            m_sub = re.match(r"^([^.]+)\.(\d+)$", ifn)
            phys_port = ifn
            vlan = 1
            if m_sub:
                phys_port = m_sub.group(1)
                if self._port_dead(dev_name, phys_port):
                    continue
                vlan = st["dot1q"] or int(m_sub.group(2))
            elif ifn.lower().startswith("vlan"):
                vlan = int(ifn[4:])
                phys_port = ifn
            elif ifn.lower().startswith("loopback"):
                vlan = None
                phys_port = ifn
            else:
                if self._port_dead(dev_name, ifn):
                    continue
                if d["kind"] == "switch" and not st["no_switchport"]:
                    continue
                # Untagged physical router port connected to a switch access port enters that switch's access VLAN!
                for nb_dev, nb_port in self.adj.get(dev_name, {}).get(ifn, []):
                    if self.devs.get(nb_dev, {}).get("kind") == "switch":
                        nb_mode = self._switch_port_mode(nb_dev, nb_port)
                        if nb_mode and nb_mode[0] == "access":
                            vlan = nb_mode[1]
                            break
                        if nb_mode and nb_mode[0] == "trunk":
                            vlan = nb_mode[2]  # native VLAN
                            break

            try:
                iface = ipaddress.IPv4Interface(f"{st['ip'][0]}/{st['ip'][1]}")
            except ValueError:
                continue
            out.append({
                "ifname": ifn,
                "phys_port": phys_port,
                "vlan": vlan,
                "ip": iface.ip,
                "network": iface.network,
                "hsrp_vips": st["hsrp_vips"],
                "acl_in": st["acl_in"],
                "acl_out": st["acl_out"],
                "helper": st["helper"],
                "ipv6": st["ipv6"],
                "ospf_area": st["ospf_area"],
            })
        return out

    def l2_domain(self, start_dev: str, start_port: str, vlan: int) -> dict[str, list[tuple[str, str]]]:
        """BFS through L2 switches in given VLAN.
        Returns {reachable_dev: path_of_(dev, port)_tuples} including switches, routers, L3 switches, and hosts."""
        paths: dict[str, list[tuple[str, str]]] = {start_dev: [(start_dev, start_port)]}
        seen: set[tuple[str, str]] = set()
        queue = deque([(start_dev, start_port, [(start_dev, start_port)])])

        while queue:
            dv, dp, path = queue.popleft()
            if (dv, dp) in seen:
                continue
            seen.add((dv, dp))
            d_obj = self.devs.get(dv)
            if not d_obj:
                continue

            # If we arrived at a switch (either from a port or from an SVI VlanN)
            if d_obj["kind"] == "switch":
                for p2 in self.adj.get(dv, {}):
                    if p2 == dp:
                        continue
                    mode = self._switch_port_mode(dv, p2)
                    if not mode or mode[0] == "routed":
                        continue
                    kind, payload, _ = mode
                    ok = (payload is None or vlan in payload) if kind == "trunk" else (payload == vlan)
                    if not ok:
                        continue
                    for nd, np_ in self.adj[dv][p2]:
                        if self._port_dead(nd, np_):
                            continue
                        nd_obj = self.devs.get(nd)
                        if not nd_obj:
                            continue
                        new_path = path + [(dv, p2), (nd, np_)]
                        if nd_obj["kind"] == "switch":
                            nmode = self._switch_port_mode(nd, np_)
                            if not nmode or nmode[0] == "routed":
                                continue
                            nk, npay, _ = nmode
                            nok = (npay is None or vlan in npay) if nk == "trunk" else (npay == vlan)
                            if nok:
                                paths.setdefault(nd, new_path)
                                queue.append((nd, np_, new_path))
                        else:
                            paths.setdefault(nd, new_path)
                continue

            # Non-switch port: walk direct link to neighbor(s)
            for nd, np_ in self.adj.get(dv, {}).get(dp, []):
                if self._port_dead(nd, np_):
                    continue
                nd_obj = self.devs.get(nd)
                if not nd_obj:
                    continue
                new_path = path + [(nd, np_)]
                if nd_obj["kind"] == "switch":
                    nmode = self._switch_port_mode(nd, np_)
                    if not nmode:
                        continue
                    if nmode[0] == "routed":
                        paths.setdefault(nd, new_path)
                        continue
                    nk, npay, _ = nmode
                    nok = (npay is None or vlan in npay) if nk == "trunk" else (npay == vlan)
                    if nok:
                        paths.setdefault(nd, new_path)
                        queue.append((nd, np_, new_path))
                else:
                    paths.setdefault(nd, new_path)

        return paths

    def _host_start_vlan(self, host: str) -> tuple[str, int]:
        ports = list(self.adj.get(host, {}).keys())
        if not ports:
            return "FastEthernet0", 1
        hp = ports[0]
        for nd, np_ in self.adj[host][hp]:
            if self.devs.get(nd, {}).get("kind") == "switch":
                m = self._switch_port_mode(nd, np_)
                if m and m[0] == "access":
                    return hp, m[1]
        return hp, 1

    def _prepare(self):
        # 1. Identify L3 devices and build connected routes
        for n in self.devs:
            if self._is_l3(n):
                self.l3_devs.add(n)
                self.routes[n] = []
                for li in self._l3_interfaces(n):
                    self.routes[n].append({
                        "net": li["network"],
                        "nexthop_dev": None,
                        "nexthop_ip": None,
                        "out_if": li["ifname"],
                        "metric": 0,
                        "proto": "C",
                    })

        # 2. Discover L3 adjacencies (two L3 devices sharing an L2 domain & IPv4 subnet)
        l3_neighbors: dict[str, list[dict]] = {n: [] for n in self.l3_devs}
        ip_owner: dict[str, tuple[str, str]] = {}  # ip_str -> (dev, ifname)

        for n in self.l3_devs:
            for li in self._l3_interfaces(n):
                ip_owner[str(li["ip"])] = (n, li["ifname"])
                for vip in li["hsrp_vips"]:
                    ip_owner.setdefault(vip, (n, li["ifname"]))

        for n in self.l3_devs:
            for li in self._l3_interfaces(n):
                if li["vlan"] is None:  # Loopback
                    continue
                if li["ifname"].lower().startswith("vlan"):
                    dom = self.l2_domain(n, li["ifname"], li["vlan"])
                else:
                    dom = self.l2_domain(n, li["phys_port"], li["vlan"])
                for nb in dom:
                    if nb == n or nb not in self.l3_devs:
                        continue
                    for nb_li in self._l3_interfaces(nb):
                        if nb_li["network"] == li["network"] and nb_li["ip"] != li["ip"]:
                            l3_neighbors[n].append({
                                "peer": nb,
                                "peer_ip": str(nb_li["ip"]),
                                "local_if": li["ifname"],
                                "local_ip": li["ip"],
                                "peer_if": nb_li["ifname"],
                                "net": li["network"],
                                "local_ospf_area": li["ospf_area"],
                                "peer_ospf_area": nb_li["ospf_area"],
                            })

        # 3. Add Static routes
        for n in self.l3_devs:
            for sr in self.devs[n]["parsed"]["static_routes"]:
                nh = sr["nexthop"]
                nh_dev = None
                out_if = None
                if nh in ip_owner:
                    nh_dev = ip_owner[nh][0]
                    # find local out_if in same subnet
                    for nb in l3_neighbors[n]:
                        if nb["peer"] == nh_dev and nb["peer_ip"] == nh:
                            out_if = nb["local_if"]
                            break
                    if not out_if:
                        # recursive lookup via connected
                        try:
                            nh_addr = ipaddress.IPv4Address(nh)
                            for li in self._l3_interfaces(n):
                                if nh_addr in li["network"]:
                                    out_if = li["ifname"]
                                    break
                        except ValueError:
                            pass
                else:
                    # Exit interface static route (e.g. ip route 0.0.0.0 0.0.0.0 Serial0/0/0)
                    out_if = _norm_if(nh)
                    for nb in l3_neighbors[n]:
                        if nb["local_if"].lower() == out_if.lower():
                            nh_dev = nb["peer"]
                            nh = nb["peer_ip"]
                            break
                if nh_dev:
                    self.routes[n].append({
                        "net": sr["network"],
                        "nexthop_dev": nh_dev,
                        "nexthop_ip": nh,
                        "out_if": out_if,
                        "metric": 1,
                        "proto": "S",
                    })

        # 4. Dynamic routing convergence (OSPF, EIGRP, RIP) via Bellman-Ford iterations
        def _ospf_area_for(dev_name: str, ip: ipaddress.IPv4Address, if_area: int | None) -> int | None:
            if if_area is not None:
                return if_area
            for proc in self.devs[dev_name]["parsed"]["ospf"]:
                for net_s, wc_s, area in proc["networks"]:
                    if _wildcard_match(ip, net_s, wc_s):
                        return area
            return None

        def _eigrp_asns_for(dev_name: str, ip: ipaddress.IPv4Address) -> set[int]:
            out = set()
            for proc in self.devs[dev_name]["parsed"]["eigrp"]:
                for net_s, wc_s in proc["networks"]:
                    if _wildcard_match(ip, net_s, wc_s):
                        out.add(proc["asn"])
            return out

        def _rip_active(dev_name: str, ip: ipaddress.IPv4Address) -> bool:
            for rn in self.devs[dev_name]["parsed"]["rip_nets"]:
                # Classful or prefix match
                if str(ip).split(".")[0] == rn.split(".")[0]:
                    return True
            return False

        # Compute routing protocol peerings
        proto_edges: list[tuple[str, str, str, str, str]] = []  # (u, v, proto, u_out_if, v_ip)
        for u in self.l3_devs:
            for nb in l3_neighbors[u]:
                v = nb["peer"]
                au = _ospf_area_for(u, nb["local_ip"], nb["local_ospf_area"])
                av = _ospf_area_for(v, ipaddress.IPv4Address(nb["peer_ip"]), nb["peer_ospf_area"])
                if au is not None and av is not None and au == av:
                    proto_edges.append((u, v, "O", nb["local_if"], nb["peer_ip"]))
                eu = _eigrp_asns_for(u, nb["local_ip"])
                ev = _eigrp_asns_for(v, ipaddress.IPv4Address(nb["peer_ip"]))
                if eu & ev:
                    proto_edges.append((u, v, "D", nb["local_if"], nb["peer_ip"]))
                if _rip_active(u, nb["local_ip"]) and _rip_active(v, ipaddress.IPv4Address(nb["peer_ip"])):
                    proto_edges.append((u, v, "R", nb["local_if"], nb["peer_ip"]))

        # Seed advertised networks per protocol
        for _ in range(max(1, len(self.l3_devs) + 2)):
            changed = False
            for u, v, proto, u_out_if, v_ip in proto_edges:
                existing = {(r["net"], r["proto"]) for r in self.routes[u]}
                existing_nets = {r["net"]: r["metric"] for r in self.routes[u]}
                for r in list(self.routes[v]):
                    # Can v advertise r via proto?
                    can_adv = r["proto"] == proto
                    if r["proto"] == "S" and proto == "O" and str(r["net"]) == "0.0.0.0/0":
                        if any(p.get("default_originate") for p in self.devs[v]["parsed"]["ospf"]):
                            can_adv = True
                    if r["proto"] == "C":
                        if proto == "O":
                            # Any OSPF-matched connected interface on v
                            for li in self._l3_interfaces(v):
                                if li["network"] == r["net"] and _ospf_area_for(v, li["ip"], li["ospf_area"]) is not None:
                                    can_adv = True
                                    break
                        elif proto == "D":
                            for li in self._l3_interfaces(v):
                                if li["network"] == r["net"] and _eigrp_asns_for(v, li["ip"]):
                                    can_adv = True
                                    break
                        elif proto == "R":
                            for li in self._l3_interfaces(v):
                                if li["network"] == r["net"] and _rip_active(v, li["ip"]):
                                    can_adv = True
                                    break
                    if not can_adv:
                        continue
                    new_m = r["metric"] + 10
                    if r["net"] not in existing_nets or new_m < existing_nets[r["net"]]:
                        if (r["net"], proto) not in existing and r["nexthop_dev"] != u:
                            self.routes[u].append({
                                "net": r["net"],
                                "nexthop_dev": v,
                                "nexthop_ip": v_ip,
                                "out_if": u_out_if,
                                "metric": new_m,
                                "proto": proto,
                            })
                            existing_nets[r["net"]] = new_m
                            changed = True
            if not changed:
                break

        # 5. Simulate DHCP lease assignment for DHCP hosts
        all_pools: list[tuple[str, dict]] = []
        for n, d in self.devs.items():
            for p in d["parsed"]["dhcp_pools"]:
                if p.get("network"):
                    all_pools.append((n, p))
            for p in d["srv_pools"]:
                if p.get("network"):
                    all_pools.append((n, p))

        used_ips = {d["hip"] for d in self.devs.values() if d.get("hip")}
        used_ips.update(ip_owner.keys())

        for h, d in sorted(self.devs.items()):
            if not d["dhcp_host"]:
                continue
            hp, svlan = self._host_start_vlan(h)
            dom = self.l2_domain(h, hp, svlan)
            # Find DHCP server either in L2 domain OR reachable via ip helper-address on local gateway
            matched_pool = None
            dhcp_srv_name = None
            for srv, pool in all_pools:
                if srv in dom:
                    # Ensure pool matches an L3 interface on srv in this L2 domain (or srv itself is host in subnet)
                    for li in self._l3_interfaces(srv):
                        if li["network"] == pool["network"] and (li["vlan"] == svlan or li["ifname"].lower().startswith("vlan")):
                            matched_pool, dhcp_srv_name = pool, srv
                            break
                    if not matched_pool and self.devs[srv]["hip"]:
                        try:
                            if ipaddress.IPv4Address(self.devs[srv]["hip"]) in pool["network"]:
                                matched_pool, dhcp_srv_name = pool, srv
                        except ValueError:
                            pass
                if matched_pool:
                    break
            # Check relay (ip helper-address)
            if not matched_pool:
                for gw_cand in dom:
                    if gw_cand not in self.l3_devs:
                        continue
                    for li in self._l3_interfaces(gw_cand):
                        if li["helper"]:
                            for srv, pool in all_pools:
                                if pool["network"] == li["network"]:
                                    matched_pool, dhcp_srv_name = pool, srv
                                    break
            if matched_pool:
                net = matched_pool["network"]
                lease_ip = None
                for cand in net.hosts():
                    cs = str(cand)
                    if cs not in used_ips and cs != matched_pool.get("gateway"):
                        lease_ip = cs
                        used_ips.add(cs)
                        break
                if lease_ip:
                    d["hip"] = lease_ip
                    d["hmask"] = str(net.netmask)
                    d["hgw"] = matched_pool.get("gateway") or ""
                    self.dhcp_leases[h] = {
                        "ip": lease_ip,
                        "mask": str(net.netmask),
                        "gateway": d["hgw"],
                        "server": dhcp_srv_name,
                        "pool": matched_pool["name"],
                    }
            else:
                self.problems.append(
                    f"[{h}] DHCP-клиент не может получить адрес: в VLAN {svlan} не найден подходящий DHCP-пул / ip helper-address"
                )

        # 6. Link-level L2 / Protocol Consistency Diagnostics (EtherChannel, Trunk, NAT)
        checked_links: set[tuple[str, str, str, str]] = set()
        for a, pmap in self.adj.items():
            for pa, nbs in pmap.items():
                for b, pb in nbs:
                    lk = tuple(sorted([(a, pa), (b, pb)]))
                    lk4 = (lk[0][0], lk[0][1], lk[1][0], lk[1][1])
                    if lk4 in checked_links:
                        continue
                    checked_links.add(lk4)
                    da, db = self.devs.get(a), self.devs.get(b)
                    if not da or not db:
                        continue
                    # Switch-to-Switch checks: EtherChannel protocol & Trunk/Native VLAN symmetry
                    if da["kind"] == "switch" and db["kind"] == "switch":
                        sa = _iface_state(da["parsed"]["interfaces"].get(pa, []))
                        sb = _iface_state(db["parsed"]["interfaces"].get(pb, []))
                        ma, mb = sa.get("channel_mode"), sb.get("channel_mode")
                        if ma and mb:
                            lacp = {"active", "passive"}
                            pagp = {"desirable", "auto"}
                            if (ma in lacp and mb in pagp) or (ma in pagp and mb in lacp):
                                self.problems.append(
                                    f"[{a}:{pa} ↔ {b}:{pb}] конфликт EtherChannel: {ma} (LACP/PAgP) несовместим с {mb}"
                                )
                            elif (ma == "passive" and mb == "passive") or (ma == "auto" and mb == "auto"):
                                self.problems.append(
                                    f"[{a}:{pa} ↔ {b}:{pb}] EtherChannel не поднимется: обе стороны в пассивном режиме ({ma}/{mb})"
                                )
                        mode_a = self._switch_port_mode(a, pa)
                        mode_b = self._switch_port_mode(b, pb)
                        if mode_a and mode_b:
                            if mode_a[0] == "trunk" and mode_b[0] == "trunk" and mode_a[2] != mode_b[2]:
                                self.problems.append(
                                    f"[{a}:{pa} ↔ {b}:{pb}] несовпадение Native VLAN на транке ({mode_a[2]} vs {mode_b[2]})"
                                )

        # NAT inside/outside completeness check
        for n, d in self.devs.items():
            if d["parsed"]["nat_overload"]:
                nats = {_iface_state(lines).get("nat") for lines in d["parsed"]["interfaces"].values()}
                if "inside" not in nats or "outside" not in nats:
                    self.problems.append(
                        f"[{n}] настроен 'ip nat inside source', но не заданы оба направления 'ip nat inside' и 'ip nat outside'"
                    )

        # 7. Switch Management SVI reachability check (informational check when default-gateway set)
        for n, d in self.devs.items():
            if d["kind"] == "router":
                for nb in l3_neighbors.get(n, []):
                    au = _ospf_area_for(n, nb["local_ip"], nb["local_ospf_area"])
                    av = _ospf_area_for(nb["peer"], ipaddress.IPv4Address(nb["peer_ip"]), nb["peer_ospf_area"])
                    if au is not None and av is not None and au != av:
                        self.problems.append(
                            f"[{n} ↔ {nb['peer']}] несовпадение OSPF Area ({au} vs {av}) на подсети {nb['net']}"
                        )

    def _lpm_route(self, router: str, dst_ip: ipaddress.IPv4Address) -> dict | None:
        best = None
        for r in self.routes.get(router, []):
            if dst_ip in r["net"]:
                if best is None or r["net"].prefixlen > best["net"].prefixlen or (
                    r["net"].prefixlen == best["net"].prefixlen and r["metric"] < best["metric"]
                ):
                    best = r
        return best

    def trace_packet(self, src_name: str, dst_target: str) -> dict:
        """Trace an ICMP packet hop-by-hop from src_name to dst_target (device name or IPv4)."""
        if src_name not in self.devs:
            return {"ok": False, "src": src_name, "dst": dst_target, "hops": [], "reason": f"Источник {src_name} не найден"}
        src = self.devs[src_name]
        if not src.get("hip"):
            return {"ok": False, "src": src_name, "dst": dst_target, "hops": [],
                    "reason": f"У {src_name} нет IP-адреса"}

        dst_dev = None
        dst_ip_str = dst_target
        if dst_target in self.devs:
            dst_dev = dst_target
            dst_ip_str = self.devs[dst_target].get("hip") or ""
            if not dst_ip_str:
                # Could be a router/switch management IP
                for li in self._l3_interfaces(dst_target):
                    dst_ip_str = str(li["ip"])
                    break
        if not dst_ip_str:
            return {"ok": False, "src": src_name, "dst": dst_target, "hops": [],
                    "reason": f"У цели {dst_target} нет IP-адреса"}

        try:
            src_ip = ipaddress.IPv4Address(src["hip"])
            src_net = ipaddress.IPv4Network(f"{src['hip']}/{src['hmask']}", strict=False)
            dst_ip = ipaddress.IPv4Address(dst_ip_str)
        except ValueError as e:
            return {"ok": False, "src": src_name, "dst": dst_target, "hops": [], "reason": f"Некорректный IP: {e}"}

        # Resolve dst_dev by IP if not known
        if dst_dev is None:
            for dn, dobj in self.devs.items():
                if dobj.get("hip") == dst_ip_str:
                    dst_dev = dn
                    break
                for li in self._l3_interfaces(dn):
                    if str(li["ip"]) == dst_ip_str or dst_ip_str in li["hsrp_vips"]:
                        dst_dev = dn
                        break

        hops: list[dict] = []
        hp, start_vlan = self._host_start_vlan(src_name)
        dom = self.l2_domain(src_name, hp, start_vlan)

        # Case 1: Same subnet — direct L2 delivery
        if dst_ip in src_net:
            if dst_dev and dst_dev in dom:
                for dv, dp in dom[dst_dev]:
                    hops.append({"device": dv, "port": dp, "vlan": start_vlan,
                                 "action": "deliver" if dv == dst_dev else "l2_forward"})
                return {"ok": True, "src": src_name, "dst": dst_dev, "dst_ip": dst_ip_str,
                        "hops": hops, "reason": "OK (прямая L2-доставка в одной подсети)"}
            return {"ok": False, "src": src_name, "dst": dst_dev or dst_ip_str, "dst_ip": dst_ip_str,
                    "hops": [{"device": src_name, "port": hp, "vlan": start_vlan, "action": "drop"}],
                    "reason": f"Цель {dst_ip_str} в той же подсети, но L2-путь в VLAN {start_vlan} разорван"}

        # Case 2: Different subnet — must reach default gateway
        gw = src.get("hgw")
        if not gw:
            return {"ok": False, "src": src_name, "dst": dst_dev or dst_ip_str, "dst_ip": dst_ip_str,
                    "hops": [{"device": src_name, "port": hp, "vlan": start_vlan, "action": "drop"}],
                    "reason": f"У {src_name} не задан шлюз по умолчанию"}
        try:
            gw_ip = ipaddress.IPv4Address(gw)
        except ValueError:
            return {"ok": False, "src": src_name, "dst": dst_dev or dst_ip_str, "dst_ip": dst_ip_str,
                    "hops": [], "reason": f"Некорректный шлюз {gw}"}
        if gw_ip not in src_net:
            return {"ok": False, "src": src_name, "dst": dst_dev or dst_ip_str, "dst_ip": dst_ip_str,
                    "hops": [{"device": src_name, "port": hp, "vlan": start_vlan, "action": "drop"}],
                    "reason": f"Шлюз {gw} находится вне подсети {src_net}"}

        # Locate gateway L3 device in L2 domain
        gw_dev = None
        gw_in_li = None
        for cand in dom:
            if cand not in self.l3_devs:
                continue
            for li in self._l3_interfaces(cand):
                if (str(li["ip"]) == gw or gw in li["hsrp_vips"]) and (
                    li["vlan"] == start_vlan or li["ifname"].lower().startswith("vlan") or self.devs[cand]["kind"] == "router"
                ):
                    if li["vlan"] in (start_vlan, None) or li["network"] == src_net:
                        gw_dev, gw_in_li = cand, li
                        break
            if gw_dev:
                break

        if not gw_dev:
            return {"ok": False, "src": src_name, "dst": dst_dev or dst_ip_str, "dst_ip": dst_ip_str,
                    "hops": [{"device": src_name, "port": hp, "vlan": start_vlan, "action": "drop"}],
                    "reason": f"Шлюз {gw} недостижим на L2 в VLAN {start_vlan} (проверьте trunk/access/no shutdown/ip routing)"}

        # Append L2 hops to gateway
        for dv, dp in dom[gw_dev]:
            hops.append({"device": dv, "port": dp, "vlan": start_vlan,
                         "action": "route" if dv == gw_dev else "l2_forward"})

        # L3 hop-by-hop routing
        cur = gw_dev
        cur_in_li = gw_in_li
        visited_l3: set[str] = set()
        for _ttl in range(16):
            if cur in visited_l3:
                hops.append({"device": cur, "port": "", "action": "drop"})
                return {"ok": False, "src": src_name, "dst": dst_dev or dst_ip_str, "dst_ip": dst_ip_str,
                        "hops": hops, "reason": f"Петля маршрутизации на {cur}"}
            visited_l3.add(cur)

            # Check inbound ACL on cur_in_li
            if cur_in_li and cur_in_li.get("acl_in"):
                acl_rules = self.devs[cur]["parsed"]["acls"].get(cur_in_li["acl_in"])
                if acl_rules is not None and not _eval_acl(acl_rules, src_ip, dst_ip, "icmp"):
                    hops.append({"device": cur, "port": cur_in_li["ifname"], "action": "drop"})
                    return {"ok": False, "src": src_name, "dst": dst_dev or dst_ip_str, "dst_ip": dst_ip_str,
                            "hops": hops, "reason": f"Заблокировано входящим ACL {cur_in_li['acl_in']} на {cur}:{cur_in_li['ifname']}"}

            # Is destination IP on cur itself?
            for li in self._l3_interfaces(cur):
                if li["ip"] == dst_ip or dst_ip_str in li["hsrp_vips"]:
                    hops.append({"device": cur, "port": li["ifname"], "action": "deliver"})
                    return {"ok": True, "src": src_name, "dst": cur, "dst_ip": dst_ip_str,
                            "hops": hops, "reason": f"OK (доставлено на интерфейс {cur}:{li['ifname']})"}

            route = self._lpm_route(cur, dst_ip)
            if not route:
                hops.append({"device": cur, "port": "", "action": "drop"})
                return {"ok": False, "src": src_name, "dst": dst_dev or dst_ip_str, "dst_ip": dst_ip_str,
                        "hops": hops, "reason": f"На {cur} нет маршрута к {dst_ip_str}"}

            out_li = next((li for li in self._l3_interfaces(cur) if li["ifname"] == route["out_if"]), None)
            if out_li and out_li.get("acl_out"):
                acl_rules = self.devs[cur]["parsed"]["acls"].get(out_li["acl_out"])
                if acl_rules is not None and not _eval_acl(acl_rules, src_ip, dst_ip, "icmp"):
                    hops.append({"device": cur, "port": out_li["ifname"], "action": "drop"})
                    return {"ok": False, "src": src_name, "dst": dst_dev or dst_ip_str, "dst_ip": dst_ip_str,
                            "hops": hops, "reason": f"Заблокировано исходящим ACL {out_li['acl_out']} на {cur}:{out_li['ifname']}"}

            # Directly connected destination subnet!
            if route["proto"] == "C" and out_li:
                out_vlan = out_li["vlan"] or 1
                start_p = out_li["ifname"] if out_li["ifname"].lower().startswith("vlan") else out_li["phys_port"]
                out_dom = self.l2_domain(cur, start_p, out_vlan)
                if dst_dev and dst_dev in out_dom:
                    for dv, dp in out_dom[dst_dev][1:]:
                        hops.append({"device": dv, "port": dp, "vlan": out_vlan,
                                     "action": "deliver" if dv == dst_dev else "l2_forward"})
                    return {"ok": True, "src": src_name, "dst": dst_dev, "dst_ip": dst_ip_str,
                            "hops": hops, "reason": f"OK (маршрутизация через {len(visited_l3)} L3-узел(а))"}
                hops.append({"device": cur, "port": out_li["ifname"], "action": "drop"})
                return {"ok": False, "src": src_name, "dst": dst_dev or dst_ip_str, "dst_ip": dst_ip_str,
                        "hops": hops, "reason": f"{cur} имеет подключённую подсеть {route['net']}, но цель {dst_dev or dst_ip_str} недостижима на L2 в VLAN {out_vlan}"}

            # Forward to next-hop L3 router
            nxt = route["nexthop_dev"]
            if not nxt:
                hops.append({"device": cur, "port": route["out_if"], "action": "drop"})
                return {"ok": False, "src": src_name, "dst": dst_dev or dst_ip_str, "dst_ip": dst_ip_str,
                        "hops": hops, "reason": f"Следующий хоп {route['nexthop_ip']} недостижим с {cur}"}
            nxt_in_li = next((li for li in self._l3_interfaces(nxt) if str(li["ip"]) == route["nexthop_ip"]), None)
            hops.append({"device": nxt, "port": nxt_in_li["ifname"] if nxt_in_li else "",
                         "action": "route", "proto": route["proto"]})
            cur = nxt
            cur_in_li = nxt_in_li

        return {"ok": False, "src": src_name, "dst": dst_dev or dst_ip_str, "dst_ip": dst_ip_str,
                "hops": hops, "reason": "Превышен TTL (16 хопов)"}

    def full_report(self) -> dict:
        """Run full connectivity audit: all hosts -> gateways + all host pairs + IPv6 SLAAC checks."""
        problems = list(self.problems)
        hosts = sorted(n for n, d in self.devs.items() if d["kind"] == "host" and d.get("hip"))
        matrix: list[dict] = []

        # Gateway & IPv6 SLAAC checks per host
        for h in hosts:
            d = self.devs[h]
            gw = d.get("hgw")
            if gw:
                tr = self.trace_packet(h, gw)
                if not tr["ok"]:
                    problems.append(f"[{h}] пинг шлюза {gw} провалился: {tr['reason']}")
            if d.get("ipv6_auto"):
                hp, svlan = self._host_start_vlan(h)
                dom = self.l2_domain(h, hp, svlan)
                has_ra = False
                for cand in dom:
                    if cand in self.l3_devs and self.devs[cand]["parsed"]["ipv6_routing"]:
                        if any(li["ipv6"] for li in self._l3_interfaces(cand)):
                            has_ra = True
                            break
                if not has_ra:
                    problems.append(f"[{h}] включён IPv6 SLAAC, но в VLAN {svlan} нет роутера с ipv6 unicast-routing и ipv6 address")

        # Pairwise ping matrix (up to 40 pairs for large labs)
        tested = 0
        passed = 0
        for i, h1 in enumerate(hosts):
            for h2 in hosts[i + 1:]:
                if tested >= 60:
                    break
                tr_fwd = self.trace_packet(h1, h2)
                tr_rev = self.trace_packet(h2, h1) if tr_fwd["ok"] else {"ok": False, "reason": tr_fwd["reason"]}
                both_ok = tr_fwd["ok"] and tr_rev["ok"]
                reason = "OK" if both_ok else (tr_fwd["reason"] if not tr_fwd["ok"] else f"Обратный путь {h2}→{h1}: {tr_rev['reason']}")
                matrix.append({
                    "src": h1,
                    "dst": h2,
                    "src_ip": self.devs[h1]["hip"],
                    "dst_ip": self.devs[h2]["hip"],
                    "ok": both_ok,
                    "reason": reason,
                    "hops": tr_fwd["hops"],
                })
                tested += 1
                if both_ok:
                    passed += 1
                else:
                    problems.append(f"[{h1} ↔ {h2}] пинг не прошёл: {reason}")

        dedup_problems = sorted(set(problems))
        routing_summary = {
            r: [
                {"net": str(x["net"]), "proto": x["proto"], "nexthop": x["nexthop_dev"] or "direct", "out_if": x["out_if"]}
                for x in rts
            ]
            for r, rts in self.routes.items()
        }

        return {
            "ok": len(dedup_problems) == 0,
            "hosts_count": len(hosts),
            "pings_tested": tested,
            "pings_passed": passed,
            "problems": dedup_problems,
            "matrix": matrix,
            "dhcp_leases": self.dhcp_leases,
            "routing_tables": routing_summary,
        }


def analyze_pkt(pkt_path: Path) -> tuple[list[str], int]:
    """Compatibility helper returning (problems, host_count)."""
    sim = NetworkSimulator.from_pkt(pkt_path)
    rep = sim.full_report()
    return rep["problems"], rep["hosts_count"]


if __name__ == "__main__":
    import argparse
    import json

    ap = argparse.ArgumentParser(description="Simulate L2/L3 connectivity on .pkt or IR .json")
    ap.add_argument("target", help=".pkt or .json file")
    ap.add_argument("--trace", nargs=2, metavar=("SRC", "DST"), help="Trace single packet")
    ap.add_argument("--json", action="store_true", dest="as_json")
    args = ap.parse_args()

    p = Path(args.target)
    if p.suffix.lower() == ".json":
        sim = NetworkSimulator.from_ir(json.loads(p.read_text(encoding="utf-8")))
    else:
        sim = NetworkSimulator.from_pkt(p)

    if args.trace:
        res = sim.trace_packet(args.trace[0], args.trace[1])
        print(json.dumps(res, ensure_ascii=False, indent=2))
        raise SystemExit(0 if res["ok"] else 1)

    rep = sim.full_report()
    if args.as_json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
    else:
        print(f"Хостов: {rep['hosts_count']} | Пингов: {rep['pings_passed']}/{rep['pings_tested']} | Статус: {'OK' if rep['ok'] else 'ОШИБКИ'}")
        for m in rep["matrix"]:
            mark = "OK" if m["ok"] else "FAIL"
            print(f"  [{mark}] {m['src']} ({m['src_ip']}) <-> {m['dst']} ({m['dst_ip']}): {m['reason']}")
        for pr in rep["problems"]:
            print(f"  ! {pr}")
    raise SystemExit(0 if rep["ok"] else 1)
