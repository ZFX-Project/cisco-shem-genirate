#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pt_build.py — Unified Cisco Packet Tracer 8.x .pkt Builder (v4.0).

Merges all verified fixes from PacketTracer-Skill & pkt-ai-pro:
  - 78-device mega-donor support (assets/donor.pkt) + fallback to any .pkt/.xml
  - Unique MACADDRESS, BIA, BUILD_IN_ADDR, SAVE_REF_ID, SERIALNUMBER, MEM_ADDR
  - Critical ENGINE/DHCP_CLIENT/PORT_DATA_MAP handling (static IP vs real DHCP)
  - Full IPv6 host support (SLAAC ipv6_auto, DHCPv6, static ipv6/gateway/dns)
  - Server-PT services (HTTP, DNS A-records, DHCP pools)
  - Complete VLAN database sync (vlan.dat + ENGINE/VLANS) including multi-VLAN ranges
  - Role-accurate cable detection (eCrossOver vs eStraightThrough, Serial, Fiber)
  - Port POWER normalization (prevents dead donor ports)
  - Visual colored VLAN blocks (RECTANGLES) & canvas annotations (NOTES)
"""
from __future__ import annotations

import argparse
import copy
import ipaddress
import json
import random
import re
import sys
import uuid as uuidlib
from pathlib import Path

from lxml import etree

sys.path.insert(0, str(Path(__file__).parent))
import pt_tool  # noqa: E402

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DONOR_PKT = PROJECT_ROOT / "assets" / "donor.pkt"
FALLBACK_DONOR_XML = PROJECT_ROOT / "assets" / "a.xml"

# Friendly template aliases when specs written for a.xml meet donor.pkt (or vice versa)
TEMPLATE_MODEL_FALLBACK = {
    "Router0": "ISR4331",
    "Router1": "ISR4321",
    "Router2": "1941",
    "Router3": "2901",
    "Router4": "2911",
    "Switch0": "2960-24TT",
    "Switch1": "2960-24TT",
    "Switch2": "2960-24TT",
    "Switch3": "2960-24TT",
    "Switch4": "2960-24TT",
    "Multilayer Switch0": "3560-24PS",
    "Multilayer Switch1": "3650-24PS",
    "PC0": "PC-PT",
    "Laptop0": "Laptop-PT",
    "Server0": "Server-PT",
    "Printer0": "Printer-PT",
    "AccessPoint0": "AccessPoint-PT",
    "Access Point0": "AccessPoint-PT",
    "Smartphone0": "SMARTPHONE-PT",
    "Cloud0": "Cloud-PT",
    "ASA0": "5506-X",
    "ASA1": "5505",
}

_used_serials: set[str] = set()
_used_macs: set[str] = set()
_used_refs: set[str] = set()
_mem_counter = [2524000000000]


def _next_mem() -> int:
    _mem_counter[0] += 128
    return _mem_counter[0]


def _rand_digits(n: int) -> str:
    return "".join(random.choice("0123456789") for _ in range(n))


def _new_ref() -> str:
    while True:
        ref = "save-ref-id:" + _rand_digits(19)
        if ref not in _used_refs:
            _used_refs.add(ref)
            return ref


def _new_serial() -> str:
    while True:
        s = (
            "PTT"
            + _rand_digits(4)
            + random.choice("ABCDEFGHJKLMNPQRSTUVWXYZ")
            + random.choice("ABCDEFGHJKLMNPQRSTUVWXYZ")
            + _rand_digits(1)
            + "-"
        )
        if s not in _used_serials:
            _used_serials.add(s)
            return s


def _new_mac() -> str:
    while True:
        mac = "000C.%04X.%04X" % (random.randint(0, 0xFFFF), random.randint(0, 0xFFFF))
        if mac not in _used_macs:
            _used_macs.add(mac)
            return mac


def parse_xml(data: bytes):
    parser = etree.XMLParser(recover=True, huge_tree=True)
    return etree.fromstring(data, parser)


def load_donor_xml(donor_path: Path | None = None) -> bytes:
    """Load donor XML from .pkt or .xml path, defaulting to mega-donor assets/donor.pkt."""
    if donor_path is None:
        donor_path = DEFAULT_DONOR_PKT if DEFAULT_DONOR_PKT.exists() else FALLBACK_DONOR_XML
    raw = donor_path.read_bytes()
    if donor_path.suffix.lower() in (".pkt", ".pka"):
        return pt_tool.decrypt_pkt_auto(raw)
    return raw


def _parse_vlan_list(expr: str) -> list[int]:
    """Parse '10,20,30-35' into [10, 20, 30, 31, 32, 33, 34, 35]."""
    out: list[int] = []
    cleaned = re.sub(r"\b(add|remove|except|all|none)\b", "", expr, flags=re.I)
    for part in cleaned.split(","):
        part = part.strip()
        if "-" in part:
            bits = part.split("-", 1)
            if bits[0].strip().isdigit() and bits[1].strip().isdigit():
                a, b = int(bits[0]), int(bits[1])
                if 1 <= a <= b <= 4094 and (b - a) <= 200:
                    out.extend(range(a, b + 1))
        elif part.isdigit():
            v = int(part)
            if 1 <= v <= 4094:
                out.append(v)
    return out


def _dev_role(model: str) -> str:
    m = (model or "").lower()
    if any(k in m for k in ("2960", "3560", "3650", "2950", "ie-2000", "switch", "bridge", "hub")):
        return "switch"
    if any(k in m for k in ("isr", "4331", "4321", "1941", "2901", "2911", "1841", "2811",
                            "2620", "2621", "819", "829", "cgr", "router", "5505", "5506")):
        return "router"
    if any(k in m for k in ("pc-pt", "laptop-pt", "server-pt", "printer-pt", "wired")):
        return "host"
    if any(k in m for k in ("accesspoint", "lap-pt", "3702", "wlc")):
        return "ap"
    if any(k in m for k in ("cloud",)):
        return "cloud"
    return "other"


def _extract_vlans_from_config(config: list[str], explicit_vlans: list[dict] | None) -> list[dict]:
    """Combine explicit vlans list with every VLAN defined or referenced in CLI config."""
    by_id: dict[int, str] = {}
    for entry in explicit_vlans or []:
        vid = int(entry["id"])
        by_id[vid] = entry.get("name") or f"VLAN{vid:04d}"

    cur_vlan: int | None = None
    for ln in config or []:
        s = ln.strip()
        m = re.match(r"^vlan\s+([\d,\-\s]+)$", s, re.I)
        if m:
            vids = _parse_vlan_list(m.group(1))
            for v in vids:
                by_id.setdefault(v, f"VLAN{v:04d}")
            cur_vlan = vids[0] if len(vids) == 1 else None
            continue
        if cur_vlan is not None:
            nm = re.match(r"^name\s+(\S.*)$", s, re.I)
            if nm:
                by_id[cur_vlan] = nm.group(1).strip()
                cur_vlan = None
                continue
            if s.startswith(("!", "interface ", "exit", "vlan ", "spanning-tree", "ip ")):
                cur_vlan = None

        # Referenced VLANs in interface configs
        for pat in (
            r"switchport\s+access\s+vlan\s+(\d+)",
            r"switchport\s+voice\s+vlan\s+(\d+)",
            r"switchport\s+trunk\s+native\s+vlan\s+(\d+)",
        ):
            for hit in re.finditer(pat, s, re.I):
                v = int(hit.group(1))
                if 1 <= v <= 4094:
                    by_id.setdefault(v, f"VLAN{v:04d}")

        m_allow = re.search(r"switchport\s+trunk\s+allowed\s+vlan(?:\s+add)?\s+(.+)$", s, re.I)
        if m_allow:
            for v in _parse_vlan_list(m_allow.group(1)):
                by_id.setdefault(v, f"VLAN{v:04d}")

        m_svi = re.match(r"^interface\s+vlan\s*(\d+)$", s, re.I)
        if m_svi:
            v = int(m_svi.group(1))
            if 1 <= v <= 4094:
                by_id.setdefault(v, f"VLAN{v:04d}")

    return [{"id": vid, "name": name} for vid, name in sorted(by_id.items())]


class Builder:
    def __init__(self, template_xml: bytes):
        self.root = parse_xml(template_xml)
        self.network = self.root.find("NETWORK")
        if self.network is None:
            raise ValueError("donor file has no <NETWORK>")

        self.donor_devices: dict[str, etree._Element] = {}
        for dev in self.network.findall("DEVICES/DEVICE"):
            name = dev.findtext("ENGINE/NAME") or ""
            t = dev.find("ENGINE/TYPE")
            model = (t.get("model") or "") if t is not None else ""
            if name:
                self.donor_devices.setdefault(name, dev)
            if model:
                self.donor_devices.setdefault("model:" + model, dev)
                self.donor_devices.setdefault("model_ci:" + model.lower(), dev)

        links = self.network.findall("LINKS/LINK")
        self.link_templates: dict = {}
        for link in links:
            key = (link.findtext("TYPE") or "", link.findtext("CABLE/TYPE") or "")
            self.link_templates.setdefault(key, link)
        self.link_templates.setdefault("default", links[0] if links else None)
        if not links:
            raise ValueError("donor file has no links to clone")

        self.devices_by_name: dict[str, dict] = {}
        self.out_devices = self.network.find("DEVICES")
        self.out_links = self.network.find("LINKS")
        if self.out_devices is None or self.out_links is None:
            raise ValueError("donor file has no DEVICES/LINKS section")

        for dev in list(self.out_devices):
            self.out_devices.remove(dev)
        for link in list(self.out_links):
            self.out_links.remove(link)

        self._rack = self._find_node_by_type("4")
        self.physical_nodes = [
            node for node in list(self.root.iter("NODE")) if node.findtext("TYPE") == "6"
        ]
        self._physical_template = self.physical_nodes[0] if self.physical_nodes else None
        for node in self.physical_nodes:
            parent = node.getparent()
            if parent is not None:
                parent.remove(node)
        self.physical_nodes = []

        # Strip donor annotations so the built topology starts completely clean
        for tag in ("RECTANGLES", "ELLIPSES", "POLYGONS", "LINES", "NOTES"):
            for parent in (self.root, self.network):
                el = parent.find(tag)
                if el is not None:
                    for child in list(el):
                        el.remove(child)
        desc = self.network.find("DESCRIPTION")
        if desc is not None:
            desc.text = None
            for child in list(desc):
                desc.remove(child)
        notes = self.root.find("PHYSICALWORKSPACE/NOTES")
        if notes is not None:
            notes.text = None
            for child in list(notes):
                notes.remove(child)

    def _find_node_by_type(self, t: str):
        for node in self.root.iter("NODE"):
            if node.findtext("TYPE") == t:
                return node
        return None

    def _make_physical_node(self, name: str, x: str):
        if self._physical_template is None:
            return None
        node = copy.deepcopy(self._physical_template)
        uid = "{" + str(uuidlib.uuid4()) + "}"
        for el in node.iter():
            if el.tag == "UUID_STR":
                el.text = uid
        n = node.find("NAME")
        if n is not None:
            n.text = name
        xel = node.find("X")
        if xel is not None:
            xel.text = x
        parent = self._rack if self._rack is not None else self.root.find("PHYSICALWORKSPACE")
        if parent is not None:
            parent.append(node)
        return uid

    def _resolve_donor(self, spec: dict) -> etree._Element:
        name = spec.get("name", "?")
        tpl = spec.get("template")
        mdl = spec.get("model")

        donor = None
        # Prefer explicit model if specified and available (avoids Router0=2911 vs ISR4331 mismatch)
        if mdl:
            donor = self.donor_devices.get("model:" + mdl)
            if donor is None:
                donor = self.donor_devices.get("model_ci:" + mdl.lower())
        if donor is None and tpl:
            donor = self.donor_devices.get(tpl)
        if donor is None and tpl and tpl in TEMPLATE_MODEL_FALLBACK:
            fb = TEMPLATE_MODEL_FALLBACK[tpl]
            donor = self.donor_devices.get("model:" + fb)
            if donor is None:
                donor = self.donor_devices.get("model_ci:" + fb.lower())
        if donor is None and tpl:
            # Handle PC1..PC99 -> PC-PT, Switch1..9 -> 2960-24TT, etc.
            low = tpl.lower()
            if low.startswith("pc"):
                donor = self.donor_devices.get("model:PC-PT")
            elif low.startswith("switch"):
                donor = self.donor_devices.get("model:2960-24TT")
            elif low.startswith("router"):
                donor = self.donor_devices.get("model:2911")
                if donor is None:
                    donor = self.donor_devices.get("model:ISR4331")
            elif low.startswith("server"):
                donor = self.donor_devices.get("model:Server-PT")
            elif low.startswith("laptop"):
                donor = self.donor_devices.get("model:Laptop-PT")
            elif low.startswith("printer"):
                donor = self.donor_devices.get("model:Printer-PT")
            elif "access" in low:
                donor = self.donor_devices.get("model:AccessPoint-PT")
        if donor is None:
            raise KeyError(
                f"no donor device for {name!r} (template={tpl!r}, model={mdl!r})"
            )
        return donor

    def add_device(self, spec: dict) -> etree._Element:
        name = spec["name"]
        donor = self._resolve_donor(spec)
        dev = copy.deepcopy(donor)

        nm = dev.find("ENGINE/NAME")
        if nm is not None:
            nm.text = name

        ref = _new_ref()
        sr = dev.find("ENGINE/SAVE_REF_ID")
        if sr is not None:
            sr.text = ref
        sn = dev.find("ENGINE/SERIALNUMBER")
        if sn is not None:
            sn.text = _new_serial()

        # Unique MAC addresses everywhere including BUILD_IN_ADDR (crucial for STP/L2!)
        for tag in ("MACADDRESS", "BIA", "BUILD_IN_ADDR"):
            for el in dev.iter(tag):
                el.text = _new_mac()

        x = str(spec.get("x", 0))
        y = str(spec.get("y", 0))
        cx = dev.find("ENGINE/COORD_SETTINGS/X_COORD")
        cy = dev.find("ENGINE/COORD_SETTINGS/Y_COORD")
        if cx is not None:
            cx.text = x
        if cy is not None:
            cy.text = y
        lx = dev.find("WORKSPACE/LOGICAL/X")
        ly = dev.find("WORKSPACE/LOGICAL/Y")
        if lx is not None:
            lx.text = str(int(float(x)))
        if ly is not None:
            ly.text = str(int(float(y)))

        dev_addr = _next_mem()
        for tag in ("MEM_ADDR", "DEV_ADDR"):
            el = dev.find("WORKSPACE/LOGICAL/" + tag)
            if el is not None:
                el.text = str(dev_addr)

        phys_uuid = "{" + str(uuidlib.uuid4()) + "}"
        ph = dev.find("WORKSPACE/PHYSICAL")
        if ph is not None and ph.text:
            parts = [p for p in ph.text.split(",") if p.strip()]
            parts[-1] = phys_uuid
            ph.text = ",".join(parts)
        self._make_physical_node(name, str(spec.get("rack_x", len(self.out_devices) * 4)))

        # Host IPv4 configuration (DHCP vs static)
        if spec.get("dhcp"):
            self._set_host_dhcp(dev)
        else:
            ip = spec.get("ip")
            if ip:
                self._set_host_ip(
                    dev,
                    ip,
                    spec.get("mask", "255.255.255.0"),
                    spec.get("gateway", ""),
                    spec.get("dns", ""),
                )

        # Host IPv6 configuration (SLAAC / DHCPv6 / Static)
        if spec.get("ipv6_auto") or spec.get("ipv6_dhcp") or spec.get("ipv6"):
            self._set_host_ipv6(
                dev,
                ipv6=spec.get("ipv6"),
                gateway=spec.get("ipv6_gateway", ""),
                dns=spec.get("ipv6_dns", ""),
                auto=bool(spec.get("ipv6_auto")),
                dhcp=bool(spec.get("ipv6_dhcp")),
            )

        # Server-PT services (HTTP, DNS, DHCP server pools)
        if spec.get("services"):
            self._set_server_services(dev, spec["services"])

        # Clean running/startup config (never leak donor config!)
        config = spec.get("config") or []
        self._set_config(dev, config)

        # Complete VLAN database sync (both vlan.dat and ENGINE/VLANS)
        t_el = dev.find("ENGINE/TYPE")
        model = (t_el.get("model") or "") if t_el is not None else ""
        if _dev_role(model) == "switch":
            vlans = _extract_vlans_from_config(config, spec.get("vlans"))
            self._set_vlans(dev, vlans)

        # Wireless SSID
        if spec.get("ssid"):
            for el in dev.iter("SSID"):
                el.text = spec["ssid"]

        self.out_devices.append(dev)
        self.devices_by_name[name] = {"el": dev, "ref": ref, "mem": dev_addr, "model": model}

        # Normalize port POWER states
        self._set_port_power(dev, config)
        return dev

    @staticmethod
    def _set_port_power(dev, config: list[str]):
        from donor_registry import reconstruct, SWITCH_MODELS

        shutdown_set: set[str] = set()
        cur = None
        for ln in config:
            s = ln.strip()
            m = re.match(r"^interface\s+(\S+)", s, re.I)
            if m:
                cur = m.group(1)
                continue
            if cur and re.match(r"^shutdown$", s, re.I):
                shutdown_set.add(cur)
                cur = None
            elif cur and re.match(r"^no\s+shutdown$", s, re.I):
                shutdown_set.discard(cur)

        t = dev.find("ENGINE/TYPE")
        model = (t.get("model") or "") if t is not None else ""
        modules = dev.findall(".//MODULE")
        if modules:
            layout = [[q.findtext("TYPE") or "" for q in m.findall(".//PORT")] for m in modules]
            ports = [q for m in modules for q in m.findall(".//PORT")]
        else:
            ports = dev.findall(".//PORT")
            layout = [[q.findtext("TYPE") or "" for q in ports]]
        if not ports:
            return
        isr = model.upper().startswith("ISR") or model in ("4321", "4331")
        start = 1 if model in SWITCH_MODELS else 0
        host_naming = model in ("PC-PT", "Server-PT", "Laptop-PT", "Printer-PT")
        names = reconstruct(layout, start=start, isr=isr, host_naming=host_naming)
        for port_el, nm in zip(ports, names):
            if not nm or nm.startswith("?unk:"):
                continue
            pel = port_el.find("POWER")
            if pel is None:
                pel = etree.SubElement(port_el, "POWER")
            pel.text = "false" if nm in shutdown_set else "true"

    @staticmethod
    def _host_copper_port(dev):
        for port in dev.iter("PORT"):
            t = port.findtext("TYPE") or ""
            if "Ethernet" in t:
                return port
        return dev.find(".//PORT")

    @staticmethod
    def _set_host_dhcp(dev):
        target = Builder._host_copper_port(dev)
        if target is None:
            return
        for tag in ("IP", "SUBNET", "PORT_GATEWAY"):
            el = target.find(tag)
            if el is not None:
                el.text = "0.0.0.0"
        dhcp = target.find("PORT_DHCP_ENABLE")
        if dhcp is not None:
            dhcp.text = "true"
        srv = target.find("DHCP_SERVER_IP")
        if srv is not None:
            srv.text = "0.0.0.0"
        d = target.find("PORT_DNS")
        if d is not None:
            d.text = ""
        dc = dev.find("ENGINE/DNS_CLIENT/SERVER_IP")
        if dc is not None:
            dc.text = ""
        gw = dev.find("ENGINE/GATEWAY")
        if gw is not None:
            gw.text = "0.0.0.0"
        for en in dev.findall("ENGINE/DHCP_ENABLED"):
            en.text = "1"
        port_name = "FastEthernet0"
        t = dev.find("ENGINE/TYPE")
        model = (t.get("model") or "") if t is not None else ""
        if model == "AccessPoint-PT":
            port_name = "Port 0"
        dhcp_map = dev.find("ENGINE/DHCP_CLIENT/PORT_DATA_MAP")
        if dhcp_map is None:
            client = dev.find("ENGINE/DHCP_CLIENT")
            if client is None:
                client = etree.SubElement(dev.find("ENGINE"), "DHCP_CLIENT")
            dhcp_map = etree.SubElement(client, "PORT_DATA_MAP")
        entries = dhcp_map.findall("PORT_DATA_ENTRY")
        names = [(e.findtext("PORT") or "").strip() for e in entries]
        if port_name not in names:
            entry = etree.SubElement(dhcp_map, "PORT_DATA_ENTRY")
            etree.SubElement(entry, "PORT").text = port_name

    @staticmethod
    def _set_host_ip(dev, ip: str, mask: str, gateway: str, dns: str = ""):
        target = Builder._host_copper_port(dev)
        if target is None:
            return
        for tag, val in (("IP", ip), ("SUBNET", mask), ("PORT_GATEWAY", gateway)):
            el = target.find(tag)
            if el is not None:
                el.text = val
        dhcp = target.find("PORT_DHCP_ENABLE")
        if dhcp is not None:
            dhcp.text = "false"
        srv = target.find("DHCP_SERVER_IP")
        if srv is not None:
            srv.text = "0.0.0.0"
        d = target.find("PORT_DNS")
        if d is not None:
            d.text = dns or ""
        dc = dev.find("ENGINE/DNS_CLIENT/SERVER_IP")
        if dc is not None:
            dc.text = dns or ""
        # CRITICAL PT 8.0 FIX: clear wired Ethernet entries in ENGINE/DHCP_CLIENT/PORT_DATA_MAP
        dhcp_map = dev.find("ENGINE/DHCP_CLIENT/PORT_DATA_MAP")
        if dhcp_map is not None:
            for entry in list(dhcp_map.findall("PORT_DATA_ENTRY")):
                pe = entry.find("PORT")
                pname = (pe.text or "").strip() if pe is not None else ""
                if "Ethernet" in pname:
                    dhcp_map.remove(entry)
        gw = dev.find("ENGINE/GATEWAY")
        if gw is not None:
            gw.text = gateway or "0.0.0.0"

    @staticmethod
    def _set_host_ipv6(dev, ipv6: str | None = None, gateway: str = "",
                       dns: str = "", auto: bool = False, dhcp: bool = False):
        target = Builder._host_copper_port(dev)
        if target is None:
            return
        en = target.find("IPV6_ENABLED")
        if en is not None:
            en.text = "true"
        ac = target.find("IPV6_ADDRESS_AUTOCONFIG")
        if ac is not None:
            ac.text = "true" if auto else "false"
        dh = target.find("IPV6_PORT_DHCP_ENABLED")
        if dh is not None:
            dh.text = "true" if dhcp else "false"
        if ipv6 and not auto and not dhcp:
            addrs = target.find("IPV6_ADDRESSES")
            if addrs is None:
                addrs = etree.SubElement(target, "IPV6_ADDRESSES")
            for c in list(addrs):
                addrs.remove(c)
            addr_el = etree.SubElement(addrs, "ADDRESS")
            if "/" in ipv6:
                a, p = ipv6.split("/", 1)
                addr_el.text = f"{a.strip()}/{p.strip()}"
            else:
                addr_el.text = f"{ipv6.strip()}/64"
        if gateway:
            gw = target.find("IPV6_PORT_GATEWAY")
            if gw is not None:
                gw.text = gateway
            egw = dev.find("ENGINE/GATEWAYV6")
            if egw is not None:
                egw.text = gateway
        if dns:
            dn = target.find("IPV6_PORT_DNS")
            if dn is not None:
                dn.text = dns

    @staticmethod
    def _set_server_services(dev, services: dict):
        eng = dev.find("ENGINE")
        if eng is None:
            return
        # HTTP
        if "http" in services:
            hs = eng.find("HTTP_SERVER/ENABLED")
            if hs is not None:
                hs.text = "1" if services["http"] else "0"
        # DNS
        dns_cfg = services.get("dns")
        if isinstance(dns_cfg, dict):
            ds = eng.find("DNS_SERVER")
            if ds is not None:
                en = ds.find("ENABLED")
                if en is not None:
                    en.text = "1" if dns_cfg.get("enabled", True) else "0"
                db = ds.find("NAMESERVER-DATABASE")
                if db is not None and dns_cfg.get("records"):
                    for c in list(db):
                        db.remove(c)
                    for rec in dns_cfg["records"]:
                        r = etree.SubElement(db, "RR")
                        r.set("type", rec.get("type", "A"))
                        etree.SubElement(r, "NAME").text = str(rec.get("name", ""))
                        etree.SubElement(r, "IP").text = str(rec.get("ip", ""))
        # DHCP Server pools on Server-PT
        dhcp_cfg = services.get("dhcp")
        if isinstance(dhcp_cfg, dict):
            srv = eng.find("DHCP_SERVERS/ASSOCIATED_PORTS/ASSOCIATED_PORT/DHCP_SERVER")
            if srv is not None:
                en = srv.find("ENABLED")
                if en is not None:
                    en.text = "1" if dhcp_cfg.get("enabled", True) else "0"
                pools_el = srv.find("POOLS")
                if pools_el is not None and dhcp_cfg.get("pools"):
                    for c in list(pools_el):
                        pools_el.remove(c)
                    for pool in dhcp_cfg["pools"]:
                        p = etree.SubElement(pools_el, "POOL")
                        etree.SubElement(p, "NAME").text = str(pool.get("name", "serverPool"))
                        etree.SubElement(p, "NETWORK").text = str(pool.get("network", "0.0.0.0"))
                        etree.SubElement(p, "MASK").text = str(pool.get("mask", "255.255.255.0"))
                        etree.SubElement(p, "DEFAULT_ROUTER").text = str(pool.get("gateway", "0.0.0.0"))
                        etree.SubElement(p, "TFTP_ADDRESS").text = str(pool.get("tftp", "0.0.0.0"))
                        etree.SubElement(p, "START_IP").text = str(pool.get("start_ip", "0.0.0.0"))
                        etree.SubElement(p, "END_IP").text = str(pool.get("end_ip", "0.0.0.0"))
                        etree.SubElement(p, "DNS_SERVER").text = str(pool.get("dns", "0.0.0.0"))
                        etree.SubElement(p, "MAX_USER").text = str(pool.get("max_users", 254))

    @staticmethod
    def _set_config(dev, lines: list[str]):
        containers = []
        for tag in ("RUNNINGCONFIG", "STARTUPCONFIG", "CONFIG"):
            for conf in dev.iter(tag):
                containers.append(conf)
        for conf in containers:
            for line in list(conf):
                if line.tag == "LINE":
                    conf.remove(line)
            for text in lines:
                line = etree.SubElement(conf, "LINE")
                line.text = text

    @staticmethod
    def _set_vlans(dev, vlans: list[dict]):
        base = {
            1: "default",
            1002: "fddi-default",
            1003: "token-ring-default",
            1004: "fddinet-default",
            1005: "trnet-default",
        }
        table = dict(base)
        for entry in vlans:
            vid = int(entry["id"])
            if vid not in base or entry.get("name"):
                table[vid] = entry.get("name", f"VLAN{vid:04d}")
        full = sorted(table.items())

        for fc in dev.iter("FILE_CONTENT"):
            if fc.get("class") != "CVlanDatFileContent":
                continue
            vlans_el = fc.find("VLANS")
            if vlans_el is None:
                continue
            for v in list(vlans_el):
                vlans_el.remove(v)
            for vid, vname in full:
                el = etree.SubElement(vlans_el, "VLAN")
                el.set("rspan", "0")
                el.set("number", str(vid))
                el.set("name", vname)
            count = fc.find("VLAN_COUNT")
            if count is not None:
                count.text = str(len(full))

        eng = dev.find("ENGINE")
        if eng is None:
            return
        el = eng.find("VLANS")
        if el is None:
            el = etree.SubElement(eng, "VLANS")
        for v in list(el):
            el.remove(v)
        for vid, vname in full:
            e = etree.SubElement(el, "VLAN")
            e.set("number", str(vid))
            e.set("name", vname)
            e.set("rspan", "0")

    def add_link(self, spec: dict):
        a = self.devices_by_name.get(spec["from"])
        b = self.devices_by_name.get(spec["to"])
        if not a or not b:
            raise KeyError(f"link refers to unknown device: {spec['from']} -> {spec['to']}")

        from_port = spec.get("from_port", "")
        to_port = spec.get("to_port", "")
        cable = spec.get("cable")
        link_type = spec.get("link_type")
        if cable is None or link_type is None:
            auto_cable, auto_type = self._guess_cable(a["el"], from_port, b["el"], to_port)
            cable = cable or auto_cable
            link_type = link_type or auto_type

        if (link_type or "").startswith("eWireless"):
            def _wireless_client(el):
                te = el.find("ENGINE/TYPE")
                m = (te.get("model") or "").lower() if te is not None else ""
                return any(k in m for k in ("smartphone", "laptop", "tablet"))
            if not (_wireless_client(a["el"]) or _wireless_client(b["el"])):
                link_type, cable = "eCopper", "eStraightThrough"

        template = self.link_templates.get((link_type, cable))
        if template is None:
            template = self.link_templates["default"]
        link = copy.deepcopy(template)
        tel = link.find("TYPE")
        if tel is not None:
            tel.text = link_type
        cable_el = link.find("CABLE")
        if cable_el is None:
            raise ValueError("donor link has no <CABLE>")
        cable_el.find("FROM").text = a["ref"]
        cable_el.find("TO").text = b["ref"]
        ports = cable_el.findall("PORT")
        if len(ports) < 2:
            raise ValueError("donor link has fewer than two <PORT> elements")
        ports[0].text = from_port
        ports[1].text = to_port
        t = cable_el.find("TYPE")
        if t is not None:
            t.text = cable
        for tag, val in (("FROM_DEVICE_MEM_ADDR", a["mem"]), ("TO_DEVICE_MEM_ADDR", b["mem"])):
            el = cable_el.find(tag)
            if el is not None:
                el.text = str(val)
        for tag in ("FROM_PORT_MEM_ADDR", "TO_PORT_MEM_ADDR"):
            el = cable_el.find(tag)
            if el is not None:
                el.text = str(_next_mem())

        # Normalize host/AP/Cloud port names that cause PT "Invalid File"
        for dev_el, port_el in ((a["el"], ports[0]), (b["el"], ports[1])):
            te = dev_el.find("ENGINE/TYPE")
            model = (te.get("model") or "") if te is not None else ""
            if model in ("PC-PT", "Server-PT", "Laptop-PT", "Printer-PT") and port_el.text:
                if re.match(r"^(Fast)?[Ee]thernet0(/\d+)?$", port_el.text.strip()):
                    port_el.text = "FastEthernet0"
            if model == "AccessPoint-PT" and port_el.text:
                if re.match(r"^Fast[Ee]thernet[01]/0$", port_el.text.strip()):
                    port_el.text = "Port 0"
            if model == "Cloud-PT" and port_el.text and port_el.text.strip() in (
                "Ethernet0", "Ethernet1", "Ethernet2", "Ethernet3", "Ethernet4", "Ethernet5"
            ):
                port_el.text = "Ethernet6"
        self.out_links.append(link)

    @staticmethod
    def _guess_cable(dev_a, port_a: str, dev_b, port_b: str) -> tuple[str, str]:
        ta = dev_a.find("ENGINE/TYPE")
        tb = dev_b.find("ENGINE/TYPE")
        model_a = (ta.get("model") or "") if ta is not None else ""
        model_b = (tb.get("model") or "") if tb is not None else ""
        pa = (port_a or "").lower()
        pb = (port_b or "").lower()
        if "serial" in pa or "serial" in pb:
            return "eSerial", "eSerial"
        if "fiber" in pa or "fiber" in pb:
            return "eFiber", "eFiber"
        ra, rb = _dev_role(model_a), _dev_role(model_b)
        if (ra == "switch" and rb == "switch") or (ra == "router" and rb == "router") or (
            {ra, rb} == {"router", "host"}
        ):
            return "eCrossOver", "eCopper"
        return "eStraightThrough", "eCopper"

    def to_xml(self) -> bytes:
        return etree.tostring(self.root, xml_declaration=False, encoding="utf-8")


# --- Visual blocks & annotations (RECTANGLES + NOTES) ---

VLAN_BLOCK_COLORS = {
    10: (14, 124, 123),
    20: (0, 129, 166),
    30: (180, 83, 9),
    40: (109, 40, 217),
    50: (27, 127, 77),
    60: (179, 38, 30),
    100: (30, 110, 200),
    200: (130, 60, 190),
    300: (20, 145, 110),
}


def _next_block_color(vlan: int) -> tuple[int, int, int]:
    if vlan in VLAN_BLOCK_COLORS:
        return VLAN_BLOCK_COLORS[vlan]
    extra = [(124, 58, 237), (14, 116, 144), (194, 65, 12), (77, 124, 15), (190, 24, 93)]
    return extra[(vlan - 1) % len(extra)]


def _auto_vlan_visuals(spec: dict):
    blocks, notes = [], []
    nets: dict[str, list[dict]] = {}
    for d in spec.get("devices", []):
        label = " ".join(str(d.get(k, "")) for k in ("model", "template", "name")).lower()
        if not any(k in label for k in ("pc", "server", "printer", "smartphone", "laptop", "tablet")):
            continue
        if not d.get("ip") and not d.get("dhcp"):
            continue
        if d.get("ip"):
            try:
                net = ipaddress.ip_network(f"{d['ip']}/{d.get('mask', '255.255.255.0')}", strict=False)
                nets.setdefault(str(net), []).append(d)
            except ValueError:
                continue
        else:
            nets.setdefault(f"gw:{d.get('gateway')}:{d['name']}", []).append(d)

    if len(nets) < 2:
        return blocks, notes

    vlan_names: dict[int, str] = {}
    for d in spec.get("devices", []):
        for v in d.get("vlans") or []:
            if isinstance(v.get("id"), int) and v.get("name"):
                vlan_names[v["id"]] = v["name"]
        cur = None
        for line in d.get("config") or []:
            s = line.strip()
            m = re.match(r"^vlan\s+(\d+)$", s, re.I)
            if m:
                cur = int(m.group(1))
                continue
            nm = re.match(r"^name\s+(\S+)", s, re.I)
            if nm and cur is not None:
                vlan_names[cur] = nm.group(1)
                cur = None

    port_vlan: dict[str, int] = {}
    for d in spec.get("devices", []):
        cur = None
        for line in d.get("config") or []:
            s = line.strip()
            m = re.match(r"^interface\s+(\S+)", s, re.I)
            if m:
                cur = (d["name"] + "|" + m.group(1)).lower()
                continue
            av = re.match(r"^switchport\s+access\s+vlan\s+(\d+)", s, re.I)
            if av and cur:
                port_vlan[cur] = int(av.group(1))

    subnet_vlan: dict[str, int] = {}
    for d in spec.get("devices", []):
        cur = None
        vid = None
        for line in d.get("config") or []:
            s = line.strip()
            m = re.match(r"^interface\s+(?:(\S+)\.(\d+)|[Vv]lan(\d+))$", s, re.I)
            if m:
                if m.group(3):
                    cur = "svi"
                    vid = int(m.group(3))
                else:
                    cur = m.group(1).lower()
                    vid = int(m.group(2))
                continue
            dm = re.match(r"^encapsulation\s+dot1Q\s+(\d+)", s, re.I)
            if dm and cur:
                vid = int(dm.group(1))
                continue
            im = re.match(r"^ip\s+address\s+(\S+)\s+(\S+)", s, re.I)
            if im and vid:
                try:
                    subnet_vlan[str(ipaddress.ip_network(f"{im.group(1)}/{im.group(2)}", strict=False))] = vid
                except ValueError:
                    pass

    link_host_vlan: dict[str, int] = {}
    for l in spec.get("links", []):
        for side, other in (("from", "to"), ("to", "from")):
            dev = l.get(side)
            od, oport = l.get(other), l.get(other + "_port", "")
            key = (str(od) + "|" + str(oport)).lower()
            if key in port_vlan and dev:
                link_host_vlan[dev] = port_vlan[key]

    groups: dict[str, dict] = {}
    for d in [m for ms in nets.values() for m in ms]:
        net_str = None
        try:
            if d.get("ip"):
                net_str = str(ipaddress.ip_network(f"{d['ip']}/{d.get('mask', '255.255.255.0')}", strict=False))
        except ValueError:
            pass
        vlan = subnet_vlan.get(net_str or "") or link_host_vlan.get(d["name"])
        key = f"V{vlan}" if vlan is not None else f"S{net_str or d['name']}"
        g = groups.setdefault(key, {"vlan": vlan, "net": net_str, "members": []})
        g["members"].append(d)

    for g in groups.values():
        members = g["members"]
        vlan = g["vlan"]
        net_str = g["net"]
        xs = [int(float(m.get("x", 0))) for m in members]
        ys = [int(float(m.get("y", 0))) for m in members]
        x1, y1 = min(xs) - 75, min(ys) - 65
        x2, y2 = max(xs) + 85, max(ys) + 65
        color = _next_block_color(vlan or (len(blocks) + 1) * 10)
        blocks.append({"x1": x1, "y1": y1, "x2": x2, "y2": y2, "color": list(color)})
        label = f"VLAN {vlan}" if vlan is not None else (f"Subnet {net_str}" if net_str else "DHCP Segment")
        if vlan is not None and vlan in vlan_names:
            label += f" ({vlan_names[vlan]})"
        if net_str:
            label += f"\n{net_str}"
        notes.append({"x": x1 + 8, "y": y1 + 6, "text": label})
    return blocks, notes


def add_visuals(xml: bytes, spec: dict) -> bytes:
    root = etree.fromstring(xml, etree.XMLParser(recover=True, huge_tree=True))
    # Strip any donor/default colored rectangles so canvas stays clean unless explicitly requested
    for old in root.findall("RECTANGLES"):
        root.remove(old)

    visual = spec.get("visual") or {}
    blocks = visual.get("blocks")
    notes = visual.get("notes")
    if blocks is None and notes is None:
        if visual.get("vlan_blocks") is True:
            blocks, notes = _auto_vlan_visuals(spec)
        else:
            return etree.tostring(root, xml_declaration=False, encoding="utf-8")
    if not blocks and not notes:
        return etree.tostring(root, xml_declaration=False, encoding="utf-8")
    if blocks:
        rects = etree.SubElement(root, "RECTANGLES")
        for blk in blocks:
            r = etree.SubElement(rects, "RECTANGLE")
            r.set("uuid", "{" + str(uuidlib.uuid4()) + "}")
            for tag, val in (
                ("TopLeftX", int(blk["x1"])),
                ("TopLeftY", int(blk["y1"])),
                ("BottomRightX", int(blk["x2"])),
                ("BottomRightY", int(blk["y2"])),
            ):
                etree.SubElement(r, tag).text = str(val)
            col = etree.SubElement(r, "Color")
            rgb = blk.get("color") or (200, 220, 255)
            for tag, val in zip(("Red", "Green", "Blue"), rgb):
                etree.SubElement(col, tag).text = str(int(val))
            filled = etree.SubElement(r, "Filled")
            filled.text = "1" if blk.get("filled", True) else "0"
            filled.set("OUTLINED", "true")
            filled.set("OUTLINECOLOR", "#%02X%02X%02X" % tuple(max(0, min(255, int(c) // 2)) for c in rgb))
            etree.SubElement(r, "RECTCLUSTERID").text = "1-1"
            etree.SubElement(r, "MEM_ADDR").text = str(_next_mem())

    if notes:
        net = root.find("NETWORK")
        if net is not None:
            for old in net.findall("NOTES"):
                net.remove(old)
            notes_el = etree.SubElement(net, "NOTES")
            for n in notes:
                note = etree.SubElement(notes_el, "NOTE")
                note.set("uuid", "{" + str(uuidlib.uuid4()) + "}")
                etree.SubElement(note, "X").text = str(int(n.get("x", 50)))
                etree.SubElement(note, "Y").text = str(int(n.get("y", 50)))
                t = etree.SubElement(note, "TEXT")
                t.set("translate", "true")
                t.text = str(n.get("text", ""))
                etree.SubElement(note, "NOTECLUSTERID").text = "1-1"
                etree.SubElement(note, "MEM_ADDR").text = str(_next_mem())

    return etree.tostring(root, xml_declaration=False, encoding="utf-8")


def build(spec: dict, template_xml: bytes | None = None) -> bytes:
    if template_xml is None:
        template_xml = load_donor_xml()
    b = Builder(template_xml)
    auto = not any("x" in d and "y" in d for d in spec.get("devices", []))
    for i, d in enumerate(spec.get("devices", [])):
        if auto:
            col, row = i % 5, i // 5
            d.setdefault("x", 150 + col * 220)
            d.setdefault("y", 150 + row * 220)
        b.add_device(d)
    for link in spec.get("links", []):
        b.add_link(link)
    return add_visuals(b.to_xml(), spec)


def build_pkt_bytes(spec: dict, donor_path: Path | None = None) -> bytes:
    xml = build(spec, load_donor_xml(donor_path))
    return pt_tool.encrypt_pkt(xml)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Build a Cisco Packet Tracer .pkt from JSON IR")
    ap.add_argument("spec", help="Path to IR JSON file")
    ap.add_argument("-o", "--output", required=True, help="Output .pkt (or .xml with --xml-only)")
    ap.add_argument("--template", default=None, help="Optional custom donor .pkt/.xml")
    ap.add_argument("--xml-only", action="store_true", help="Write plain XML instead of .pkt")
    ap.add_argument("--autofix", action="store_true", help="Run autofix before building")
    ap.add_argument("--no-validate", action="store_true", help="Skip semantic validation")
    args = ap.parse_args(argv)

    spec = json.loads(Path(args.spec).read_text(encoding="utf-8"))
    donor_path = Path(args.template) if args.template else None

    if args.autofix:
        import autofix as _af
        spec, fixes = _af.autofix_spec(spec)
        for f in fixes:
            print(f"[autofix] {f['device']}: {f['message']}")

    if not args.no_validate:
        import validate as _v
        dp_path = donor_path or (DEFAULT_DONOR_PKT if DEFAULT_DONOR_PKT.exists() else FALLBACK_DONOR_XML)
        registry = _v.load_registry(None)
        di, dp = _v.donor_device_index([dp_path])
        problems = _v.validate_spec(spec, registry, di, dp)
        errors = [p for p in problems if p["severity"] == "error"]
        for p in problems:
            print(f"[{p['severity'].upper()}] {p['device']}: {p['message']}")
        if errors:
            print(f"\nСборка отменена: {len(errors)} ошибок (используйте --autofix или --no-validate)")
            return 1

    import autolayout as _al
    if _al.needs_layout(spec):
        _al.apply_layout(spec)

    xml = build(spec, load_donor_xml(donor_path))
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    if args.xml_only:
        out.write_bytes(xml)
        print(f"wrote {out} ({len(xml)} bytes XML)")
    else:
        blob = pt_tool.encrypt_pkt(xml)
        out.write_bytes(blob)
        print(f"wrote {out} ({len(blob)} bytes .pkt)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
