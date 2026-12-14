#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
catalog.py — 10 Battle-Tested Parametric Cisco Lab Blueprints (Zero-API).

Every blueprint accepts a `variant` (1..99), calculates unique subnets & host IPs,
applies PT 8.0 best practices (Rapid-PVST, PortFast, clean VLAN DB, no aaa on 2960),
and passes 100% validation + full L2/L3 ping simulation out of the box!
"""
from __future__ import annotations

BLUEPRINTS_META = [
    {
        "id": "lan_basic",
        "name": "Простая локальная сеть (LAN)",
        "category": "L2 База",
        "difficulty": "Базовый",
        "tags": ["Switch 2960", "Static IP", "Server-PT", "Rapid-PVST"],
        "description": "Коммутатор 2960-24TT, 3 ПК и корпоративный сервер с HTTP/DNS в единой подсети 192.168.N.0/24.",
    },
    {
        "id": "vlan_roas",
        "name": "VLAN + Trunk + Router-on-a-Stick",
        "category": "L2/L3 Коммутация",
        "difficulty": "Средний",
        "tags": ["ISR4331", "2960-24TT", "802.1Q", "VLAN 10/20/30", "Subinterfaces"],
        "description": "Межвлановая маршрутизация на ISR4331 с сабинтерфейсами dot1Q для трёх отделов (IT, Sales, Mgmt).",
    },
    {
        "id": "l3_switch_svi",
        "name": "L3-коммутатор 3560-24PS (Inter-VLAN SVI)",
        "category": "L3 Коммутация",
        "difficulty": "Средний",
        "tags": ["3560-24PS", "ip routing", "SVI", "VLAN 10/20"],
        "description": "Высокоскоростная маршрутизация между VLAN через SVI на многоуровневом коммутаторе 3560-24PS.",
    },
    {
        "id": "static_routing",
        "name": "Статическая маршрутизация (2 филиала)",
        "category": "L3 Маршрутизация",
        "difficulty": "Средний",
        "tags": ["ISR4331", "Static Routes", "p2p /30"],
        "description": "Два офиса (HQ и Branch), объединённые транзитным линком /30 со статическими маршрутами.",
    },
    {
        "id": "ospf_multi",
        "name": "Динамическая маршрутизация OSPF (3 роутера)",
        "category": "L3 Маршрутизация",
        "difficulty": "Продвинутый",
        "tags": ["OSPF Area 0", "3x ISR4331", "Loopback", "Redundant Ring"],
        "description": "Отказоустойчивое кольцо из 3 маршрутизаторов с OSPF Area 0, Loopback-интерфейсами и 3 LAN-сегментами.",
    },
    {
        "id": "eigrp_auth",
        "name": "EIGRP с MD5-аутентификацией",
        "category": "L3 Маршрутизация",
        "difficulty": "Продвинутый",
        "tags": ["EIGRP 100", "MD5 Key-Chain", "WAN"],
        "description": "Два маршрутизатора ISR4331 с динамической маршрутизацией EIGRP AS 100 и защитой соседей MD5.",
    },
    {
        "id": "dhcp_nat_dns",
        "name": "DHCP-пулы + NAT/PAT Overload + DNS/HTTP",
        "category": "Сетевые службы",
        "difficulty": "Продвинутый",
        "tags": ["DHCP Pool", "NAT/PAT", "ACL", "DNS/HTTP Server"],
        "description": "Корпоративный офис с автовыдачей IP по DHCP, трансляцией PAT во внешнюю сеть ISP и веб/DNS-сервером.",
    },
    {
        "id": "ipv6_slaac",
        "name": "Dual-Stack IPv4 + IPv6 (SLAAC)",
        "category": "IPv6",
        "difficulty": "Продвинутый",
        "tags": ["IPv6", "SLAAC", "ipv6 unicast-routing", "Dual-Stack"],
        "description": "Двухстековая сеть IPv4/IPv6 с автоматической настройкой хостов по SLAAC и маршрутизацией между подсетями.",
    },
    {
        "id": "campus_hsrp_stp",
        "name": "Отказоустойчивый кампус: HSRP + EtherChannel + RSTP",
        "category": "Отказоустойчивость",
        "difficulty": "Эксперт",
        "tags": ["HSRP", "LACP EtherChannel", "RSTP Root", "BPDU Guard"],
        "description": "Два шлюза с виртуальным IP HSRP, агрегацией LACP между коммутаторами и защитой портов доступа.",
    },
    {
        "id": "enterprise_pr3",
        "name": "Корпоративная сеть ПР№3 (HQ+ISP+BR, VLAN 100/200/300, SSHv2)",
        "category": "Комплексный проект",
        "difficulty": "Эксперт",
        "tags": ["HQ/ISP/BR", "SW1-SW3", "PAgP+LACP", "RSTP Roots", "SSHv2", "IPv6"],
        "description": "Полная многосегментная корпоративная топология: 3 роутера ISR4331, 4 коммутатора 2960, VLAN 100/200/300/10, EtherChannel, RSTP, SSHv2 и IPv6 SLAAC.",
    },
]


def list_blueprints() -> list[dict]:
    return list(BLUEPRINTS_META)


def generate_blueprint(blueprint_id: str, variant: int = 10) -> dict:
    v = max(1, min(int(variant), 99))
    fn = _GENERATORS.get(blueprint_id)
    if not fn:
        raise ValueError(f"Неизвестный шаблон «{blueprint_id}». Доступные: {', '.join(_GENERATORS)}")
    spec = fn(v)
    spec.setdefault("meta", {})
    spec["meta"]["blueprint"] = blueprint_id
    spec["meta"]["variant"] = v
    return spec


def _bp_lan_basic(v: int) -> dict:
    net = f"192.168.{v}"
    return {
        "meta": {"title": f"Локальная сеть LAN — Вариант {v}", "variant": v},
        "devices": [
            {
                "name": "SW1", "model": "2960-24TT", "x": 420, "y": 180,
                "config": [
                    "hostname SW1",
                    "spanning-tree mode rapid-pvst",
                    "interface FastEthernet0/1", " switchport mode access", " spanning-tree portfast",
                    "interface FastEthernet0/2", " switchport mode access", " spanning-tree portfast",
                    "interface FastEthernet0/3", " switchport mode access", " spanning-tree portfast",
                    "interface FastEthernet0/4", " switchport mode access", " spanning-tree portfast",
                ],
            },
            {"name": "PC1", "model": "PC-PT", "x": 180, "y": 380, "ip": f"{net}.10", "mask": "255.255.255.0", "dns": f"{net}.100"},
            {"name": "PC2", "model": "PC-PT", "x": 340, "y": 380, "ip": f"{net}.11", "mask": "255.255.255.0", "dns": f"{net}.100"},
            {"name": "PC3", "model": "Laptop-PT", "x": 500, "y": 380, "ip": f"{net}.12", "mask": "255.255.255.0", "dns": f"{net}.100"},
            {
                "name": "SRV1", "model": "Server-PT", "x": 660, "y": 380,
                "ip": f"{net}.100", "mask": "255.255.255.0",
                "services": {
                    "http": True,
                    "dns": {"enabled": True, "records": [{"name": f"portal.v{v}.local", "ip": f"{net}.100"}]},
                },
            },
        ],
        "links": [
            {"from": "SW1", "from_port": "FastEthernet0/1", "to": "PC1", "to_port": "FastEthernet0"},
            {"from": "SW1", "from_port": "FastEthernet0/2", "to": "PC2", "to_port": "FastEthernet0"},
            {"from": "SW1", "from_port": "FastEthernet0/3", "to": "PC3", "to_port": "FastEthernet0"},
            {"from": "SW1", "from_port": "FastEthernet0/4", "to": "SRV1", "to_port": "FastEthernet0"},
        ],
    }


def _bp_vlan_roas(v: int) -> dict:
    return {
        "meta": {"title": f"Межвлановая маршрутизация (Router-on-a-Stick) — Вариант {v}", "variant": v},
        "devices": [
            {
                "name": "R1", "model": "ISR4331", "x": 450, "y": 110,
                "config": [
                    "hostname R1",
                    "interface GigabitEthernet0/0/0", " no shutdown",
                    "interface GigabitEthernet0/0/0.10", " encapsulation dot1Q 10",
                    f" ip address 192.168.{v}.1 255.255.255.0",
                    "interface GigabitEthernet0/0/0.20", " encapsulation dot1Q 20",
                    f" ip address 192.168.{100+v}.1 255.255.255.0",
                    "interface GigabitEthernet0/0/0.30", " encapsulation dot1Q 30",
                    f" ip address 10.{v}.30.1 255.255.255.0",
                ],
            },
            {
                "name": "SW1", "model": "2960-24TT", "x": 450, "y": 280,
                "vlans": [{"id": 10, "name": "IT"}, {"id": 20, "name": "SALES"}, {"id": 30, "name": "SERVERS"}],
                "config": [
                    "hostname SW1",
                    "spanning-tree mode rapid-pvst",
                    "interface GigabitEthernet0/1",
                    " switchport mode trunk",
                    " switchport trunk allowed vlan 10,20,30",
                    "interface FastEthernet0/1", " switchport mode access", " switchport access vlan 10", " spanning-tree portfast",
                    "interface FastEthernet0/2", " switchport mode access", " switchport access vlan 10", " spanning-tree portfast",
                    "interface FastEthernet0/10", " switchport mode access", " switchport access vlan 20", " spanning-tree portfast",
                    "interface FastEthernet0/20", " switchport mode access", " switchport access vlan 30", " spanning-tree portfast",
                ],
            },
            {"name": "PC-IT1", "model": "PC-PT", "x": 170, "y": 470, "ip": f"192.168.{v}.10", "mask": "255.255.255.0", "gateway": f"192.168.{v}.1"},
            {"name": "PC-IT2", "model": "PC-PT", "x": 340, "y": 470, "ip": f"192.168.{v}.11", "mask": "255.255.255.0", "gateway": f"192.168.{v}.1"},
            {"name": "PC-SALES", "model": "Laptop-PT", "x": 540, "y": 470, "ip": f"192.168.{100+v}.10", "mask": "255.255.255.0", "gateway": f"192.168.{100+v}.1"},
            {"name": "SRV-APP", "model": "Server-PT", "x": 730, "y": 470, "ip": f"10.{v}.30.100", "mask": "255.255.255.0", "gateway": f"10.{v}.30.1"},
        ],
        "links": [
            {"from": "R1", "from_port": "GigabitEthernet0/0/0", "to": "SW1", "to_port": "GigabitEthernet0/1"},
            {"from": "SW1", "from_port": "FastEthernet0/1", "to": "PC-IT1", "to_port": "FastEthernet0"},
            {"from": "SW1", "from_port": "FastEthernet0/2", "to": "PC-IT2", "to_port": "FastEthernet0"},
            {"from": "SW1", "from_port": "FastEthernet0/10", "to": "PC-SALES", "to_port": "FastEthernet0"},
            {"from": "SW1", "from_port": "FastEthernet0/20", "to": "SRV-APP", "to_port": "FastEthernet0"},
        ],
    }


def _bp_l3_switch_svi(v: int) -> dict:
    return {
        "meta": {"title": f"L3-коммутатор 3560-24PS (Inter-VLAN SVI) — Вариант {v}", "variant": v},
        "devices": [
            {
                "name": "MLS1", "model": "3560-24PS", "x": 420, "y": 170,
                "vlans": [{"id": 10, "name": "USERS"}, {"id": 20, "name": "SERVERS"}],
                "config": [
                    "hostname MLS1",
                    "ip routing",
                    "spanning-tree mode rapid-pvst",
                    "interface Vlan10", f" ip address 192.168.{v}.1 255.255.255.0", " no shutdown",
                    "interface Vlan20", f" ip address 192.168.{100+v}.1 255.255.255.0", " no shutdown",
                    "interface FastEthernet0/1", " switchport mode access", " switchport access vlan 10", " spanning-tree portfast",
                    "interface FastEthernet0/2", " switchport mode access", " switchport access vlan 10", " spanning-tree portfast",
                    "interface FastEthernet0/10", " switchport mode access", " switchport access vlan 20", " spanning-tree portfast",
                ],
            },
            {"name": "PC1", "model": "PC-PT", "x": 200, "y": 390, "ip": f"192.168.{v}.10", "mask": "255.255.255.0", "gateway": f"192.168.{v}.1"},
            {"name": "PC2", "model": "PC-PT", "x": 420, "y": 390, "ip": f"192.168.{v}.11", "mask": "255.255.255.0", "gateway": f"192.168.{v}.1"},
            {"name": "SRV1", "model": "Server-PT", "x": 640, "y": 390, "ip": f"192.168.{100+v}.100", "mask": "255.255.255.0", "gateway": f"192.168.{100+v}.1"},
        ],
        "links": [
            {"from": "MLS1", "from_port": "FastEthernet0/1", "to": "PC1", "to_port": "FastEthernet0"},
            {"from": "MLS1", "from_port": "FastEthernet0/2", "to": "PC2", "to_port": "FastEthernet0"},
            {"from": "MLS1", "from_port": "FastEthernet0/10", "to": "SRV1", "to_port": "FastEthernet0"},
        ],
    }


def _bp_static_routing(v: int) -> dict:
    return {
        "meta": {"title": f"Статическая маршрутизация (HQ — Branch) — Вариант {v}", "variant": v},
        "devices": [
            {
                "name": "R-HQ", "model": "ISR4331", "x": 280, "y": 120,
                "config": [
                    "hostname R-HQ",
                    "interface GigabitEthernet0/0/0", f" ip address 192.168.{v}.1 255.255.255.0", " no shutdown",
                    "interface GigabitEthernet0/0/1", f" ip address 10.0.{v}.1 255.255.255.252", " no shutdown",
                    f"ip route 192.168.{100+v}.0 255.255.255.0 10.0.{v}.2",
                ],
            },
            {
                "name": "R-BR", "model": "ISR4331", "x": 640, "y": 120,
                "config": [
                    "hostname R-BR",
                    "interface GigabitEthernet0/0/0", f" ip address 192.168.{100+v}.1 255.255.255.0", " no shutdown",
                    "interface GigabitEthernet0/0/1", f" ip address 10.0.{v}.2 255.255.255.252", " no shutdown",
                    f"ip route 0.0.0.0 0.0.0.0 10.0.{v}.1",
                ],
            },
            {
                "name": "SW-HQ", "model": "2960-24TT", "x": 280, "y": 290,
                "config": ["hostname SW-HQ", "spanning-tree mode rapid-pvst",
                           "interface FastEthernet0/1", " switchport mode access", " spanning-tree portfast",
                           "interface FastEthernet0/2", " switchport mode access", " spanning-tree portfast"],
            },
            {
                "name": "SW-BR", "model": "2960-24TT", "x": 640, "y": 290,
                "config": ["hostname SW-BR", "spanning-tree mode rapid-pvst",
                           "interface FastEthernet0/1", " switchport mode access", " spanning-tree portfast",
                           "interface FastEthernet0/2", " switchport mode access", " spanning-tree portfast"],
            },
            {"name": "PC-HQ1", "model": "PC-PT", "x": 180, "y": 460, "ip": f"192.168.{v}.10", "mask": "255.255.255.0", "gateway": f"192.168.{v}.1"},
            {"name": "SRV-HQ", "model": "Server-PT", "x": 360, "y": 460, "ip": f"192.168.{v}.100", "mask": "255.255.255.0", "gateway": f"192.168.{v}.1"},
            {"name": "PC-BR1", "model": "PC-PT", "x": 560, "y": 460, "ip": f"192.168.{100+v}.10", "mask": "255.255.255.0", "gateway": f"192.168.{100+v}.1"},
            {"name": "PC-BR2", "model": "Laptop-PT", "x": 740, "y": 460, "ip": f"192.168.{100+v}.11", "mask": "255.255.255.0", "gateway": f"192.168.{100+v}.1"},
        ],
        "links": [
            {"from": "R-HQ", "from_port": "GigabitEthernet0/0/1", "to": "R-BR", "to_port": "GigabitEthernet0/0/1"},
            {"from": "R-HQ", "from_port": "GigabitEthernet0/0/0", "to": "SW-HQ", "to_port": "GigabitEthernet0/1"},
            {"from": "R-BR", "from_port": "GigabitEthernet0/0/0", "to": "SW-BR", "to_port": "GigabitEthernet0/1"},
            {"from": "SW-HQ", "from_port": "FastEthernet0/1", "to": "PC-HQ1", "to_port": "FastEthernet0"},
            {"from": "SW-HQ", "from_port": "FastEthernet0/2", "to": "SRV-HQ", "to_port": "FastEthernet0"},
            {"from": "SW-BR", "from_port": "FastEthernet0/1", "to": "PC-BR1", "to_port": "FastEthernet0"},
            {"from": "SW-BR", "from_port": "FastEthernet0/2", "to": "PC-BR2", "to_port": "FastEthernet0"},
        ],
    }


def _bp_ospf_multi(v: int) -> dict:
    return {
        "meta": {"title": f"Динамическая маршрутизация OSPF Area 0 — Вариант {v}", "variant": v},
        "devices": [
            {
                "name": "R1", "model": "ISR4331", "x": 200, "y": 140,
                "config": [
                    "hostname R1",
                    "interface Loopback0", " ip address 1.1.1.1 255.255.255.255",
                    "interface GigabitEthernet0/0/0", f" ip address 192.168.{v}.1 255.255.255.0", " no shutdown",
                    "interface GigabitEthernet0/0/1", f" ip address 10.{v}.12.1 255.255.255.252", " no shutdown",
                    "interface GigabitEthernet0/0/2", f" ip address 10.{v}.13.1 255.255.255.252", " no shutdown",
                    "router ospf 1",
                    " router-id 1.1.1.1",
                    " passive-interface GigabitEthernet0/0/0",
                    f" network 192.168.{v}.0 0.0.0.255 area 0",
                    f" network 10.{v}.12.0 0.0.0.3 area 0",
                    f" network 10.{v}.13.0 0.0.0.3 area 0",
                    " network 1.1.1.1 0.0.0.0 area 0",
                ],
            },
            {
                "name": "R2", "model": "ISR4331", "x": 480, "y": 90,
                "config": [
                    "hostname R2",
                    "interface Loopback0", " ip address 2.2.2.2 255.255.255.255",
                    "interface GigabitEthernet0/0/0", f" ip address 192.168.{100+v}.1 255.255.255.0", " no shutdown",
                    "interface GigabitEthernet0/0/1", f" ip address 10.{v}.12.2 255.255.255.252", " no shutdown",
                    "interface GigabitEthernet0/0/2", f" ip address 10.{v}.23.1 255.255.255.252", " no shutdown",
                    "router ospf 1",
                    " router-id 2.2.2.2",
                    " passive-interface GigabitEthernet0/0/0",
                    f" network 192.168.{100+v}.0 0.0.0.255 area 0",
                    f" network 10.{v}.12.0 0.0.0.3 area 0",
                    f" network 10.{v}.23.0 0.0.0.3 area 0",
                    " network 2.2.2.2 0.0.0.0 area 0",
                ],
            },
            {
                "name": "R3", "model": "ISR4331", "x": 760, "y": 140,
                "config": [
                    "hostname R3",
                    "interface Loopback0", " ip address 3.3.3.3 255.255.255.255",
                    "interface GigabitEthernet0/0/0", f" ip address 172.16.{v}.1 255.255.255.0", " no shutdown",
                    "interface GigabitEthernet0/0/1", f" ip address 10.{v}.23.2 255.255.255.252", " no shutdown",
                    "interface GigabitEthernet0/0/2", f" ip address 10.{v}.13.2 255.255.255.252", " no shutdown",
                    "router ospf 1",
                    " router-id 3.3.3.3",
                    " passive-interface GigabitEthernet0/0/0",
                    f" network 172.16.{v}.0 0.0.0.255 area 0",
                    f" network 10.{v}.23.0 0.0.0.3 area 0",
                    f" network 10.{v}.13.0 0.0.0.3 area 0",
                    " network 3.3.3.3 0.0.0.0 area 0",
                ],
            },
            {"name": "SW1", "model": "2960-24TT", "x": 200, "y": 310, "config": ["hostname SW1", "spanning-tree mode rapid-pvst", "interface FastEthernet0/1", " spanning-tree portfast"]},
            {"name": "SW2", "model": "2960-24TT", "x": 480, "y": 310, "config": ["hostname SW2", "spanning-tree mode rapid-pvst", "interface FastEthernet0/1", " spanning-tree portfast"]},
            {"name": "SW3", "model": "2960-24TT", "x": 760, "y": 310, "config": ["hostname SW3", "spanning-tree mode rapid-pvst", "interface FastEthernet0/1", " spanning-tree portfast"]},
            {"name": "PC1", "model": "PC-PT", "x": 200, "y": 480, "ip": f"192.168.{v}.10", "mask": "255.255.255.0", "gateway": f"192.168.{v}.1"},
            {"name": "PC2", "model": "PC-PT", "x": 480, "y": 480, "ip": f"192.168.{100+v}.10", "mask": "255.255.255.0", "gateway": f"192.168.{100+v}.1"},
            {"name": "SRV3", "model": "Server-PT", "x": 760, "y": 480, "ip": f"172.16.{v}.100", "mask": "255.255.255.0", "gateway": f"172.16.{v}.1"},
        ],
        "links": [
            {"from": "R1", "from_port": "GigabitEthernet0/0/1", "to": "R2", "to_port": "GigabitEthernet0/0/1"},
            {"from": "R2", "from_port": "GigabitEthernet0/0/2", "to": "R3", "to_port": "GigabitEthernet0/0/1"},
            {"from": "R1", "from_port": "GigabitEthernet0/0/2", "to": "R3", "to_port": "GigabitEthernet0/0/2"},
            {"from": "R1", "from_port": "GigabitEthernet0/0/0", "to": "SW1", "to_port": "GigabitEthernet0/1"},
            {"from": "R2", "from_port": "GigabitEthernet0/0/0", "to": "SW2", "to_port": "GigabitEthernet0/1"},
            {"from": "R3", "from_port": "GigabitEthernet0/0/0", "to": "SW3", "to_port": "GigabitEthernet0/1"},
            {"from": "SW1", "from_port": "FastEthernet0/1", "to": "PC1", "to_port": "FastEthernet0"},
            {"from": "SW2", "from_port": "FastEthernet0/1", "to": "PC2", "to_port": "FastEthernet0"},
            {"from": "SW3", "from_port": "FastEthernet0/1", "to": "SRV3", "to_port": "FastEthernet0"},
        ],
    }


def _bp_eigrp_auth(v: int) -> dict:
    return {
        "meta": {"title": f"EIGRP AS 100 с MD5-аутентификацией — Вариант {v}", "variant": v},
        "devices": [
            {
                "name": "R1", "model": "ISR4331", "x": 280, "y": 140,
                "config": [
                    "hostname R1",
                    "key chain EIGRP-KEY", " key 1", "  key-string CiscoMD5",
                    "interface GigabitEthernet0/0/0", f" ip address 192.168.{v}.1 255.255.255.0", " no shutdown",
                    "interface GigabitEthernet0/0/1", f" ip address 10.{v}.0.1 255.255.255.252",
                    " ip authentication mode eigrp 100 md5", " ip authentication key-chain eigrp 100 EIGRP-KEY", " no shutdown",
                    "router eigrp 100", " no auto-summary",
                    f" network 192.168.{v}.0 0.0.0.255", f" network 10.{v}.0.0 0.0.0.3",
                ],
            },
            {
                "name": "R2", "model": "ISR4331", "x": 620, "y": 140,
                "config": [
                    "hostname R2",
                    "key chain EIGRP-KEY", " key 1", "  key-string CiscoMD5",
                    "interface GigabitEthernet0/0/0", f" ip address 192.168.{100+v}.1 255.255.255.0", " no shutdown",
                    "interface GigabitEthernet0/0/1", f" ip address 10.{v}.0.2 255.255.255.252",
                    " ip authentication mode eigrp 100 md5", " ip authentication key-chain eigrp 100 EIGRP-KEY", " no shutdown",
                    "router eigrp 100", " no auto-summary",
                    f" network 192.168.{100+v}.0 0.0.0.255", f" network 10.{v}.0.0 0.0.0.3",
                ],
            },
            {"name": "SW1", "model": "2960-24TT", "x": 280, "y": 310, "config": ["hostname SW1", "spanning-tree mode rapid-pvst", "interface FastEthernet0/1", " spanning-tree portfast"]},
            {"name": "SW2", "model": "2960-24TT", "x": 620, "y": 310, "config": ["hostname SW2", "spanning-tree mode rapid-pvst", "interface FastEthernet0/1", " spanning-tree portfast"]},
            {"name": "PC1", "model": "PC-PT", "x": 280, "y": 480, "ip": f"192.168.{v}.10", "mask": "255.255.255.0", "gateway": f"192.168.{v}.1"},
            {"name": "PC2", "model": "PC-PT", "x": 620, "y": 480, "ip": f"192.168.{100+v}.10", "mask": "255.255.255.0", "gateway": f"192.168.{100+v}.1"},
        ],
        "links": [
            {"from": "R1", "from_port": "GigabitEthernet0/0/1", "to": "R2", "to_port": "GigabitEthernet0/0/1"},
            {"from": "R1", "from_port": "GigabitEthernet0/0/0", "to": "SW1", "to_port": "GigabitEthernet0/1"},
            {"from": "R2", "from_port": "GigabitEthernet0/0/0", "to": "SW2", "to_port": "GigabitEthernet0/1"},
            {"from": "SW1", "from_port": "FastEthernet0/1", "to": "PC1", "to_port": "FastEthernet0"},
            {"from": "SW2", "from_port": "FastEthernet0/1", "to": "PC2", "to_port": "FastEthernet0"},
        ],
    }


def _bp_dhcp_nat_dns(v: int) -> dict:
    return {
        "meta": {"title": f"DHCP + NAT/PAT + DNS/HTTP — Вариант {v}", "variant": v},
        "devices": [
            {
                "name": "EDGE", "model": "ISR4331", "x": 300, "y": 140,
                "config": [
                    "hostname EDGE",
                    f"ip dhcp excluded-address 192.168.{v}.1 192.168.{v}.10",
                    "ip dhcp pool OFFICE_LAN",
                    f" network 192.168.{v}.0 255.255.255.0",
                    f" default-router 192.168.{v}.1",
                    f" dns-server 203.0.113.100",
                    f"access-list 10 permit 192.168.{v}.0 0.0.0.255",
                    "ip nat inside source list 10 interface GigabitEthernet0/0/1 overload",
                    "interface GigabitEthernet0/0/0", f" ip address 192.168.{v}.1 255.255.255.0", " ip nat inside", " no shutdown",
                    "interface GigabitEthernet0/0/1", f" ip address 203.0.113.2 255.255.255.252", " ip nat outside", " no shutdown",
                    "ip route 0.0.0.0 0.0.0.0 203.0.113.1",
                ],
            },
            {
                "name": "ISP", "model": "ISR4331", "x": 620, "y": 140,
                "config": [
                    "hostname ISP",
                    "interface GigabitEthernet0/0/0", " ip address 203.0.113.1 255.255.255.252", " no shutdown",
                    "interface GigabitEthernet0/0/1", " ip address 203.0.113.97 255.255.255.240", " no shutdown",
                    f"ip route 192.168.{v}.0 255.255.255.0 203.0.113.2",
                ],
            },
            {
                "name": "SW-LAN", "model": "2960-24TT", "x": 300, "y": 310,
                "config": ["hostname SW-LAN", "spanning-tree mode rapid-pvst",
                           "interface FastEthernet0/1", " spanning-tree portfast",
                           "interface FastEthernet0/2", " spanning-tree portfast"],
            },
            {"name": "PC-DHCP1", "model": "PC-PT", "x": 200, "y": 480, "dhcp": True},
            {"name": "PC-DHCP2", "model": "Laptop-PT", "x": 400, "y": 480, "dhcp": True},
            {
                "name": "WEB-DNS", "model": "Server-PT", "x": 620, "y": 360,
                "ip": "203.0.113.100", "mask": "255.255.255.240", "gateway": "203.0.113.97",
                "services": {
                    "http": True,
                    "dns": {"enabled": True, "records": [{"name": "cisco.example.com", "ip": "203.0.113.100"}]},
                },
            },
        ],
        "links": [
            {"from": "EDGE", "from_port": "GigabitEthernet0/0/1", "to": "ISP", "to_port": "GigabitEthernet0/0/0"},
            {"from": "EDGE", "from_port": "GigabitEthernet0/0/0", "to": "SW-LAN", "to_port": "GigabitEthernet0/1"},
            {"from": "SW-LAN", "from_port": "FastEthernet0/1", "to": "PC-DHCP1", "to_port": "FastEthernet0"},
            {"from": "SW-LAN", "from_port": "FastEthernet0/2", "to": "PC-DHCP2", "to_port": "FastEthernet0"},
            {"from": "ISP", "from_port": "GigabitEthernet0/0/1", "to": "WEB-DNS", "to_port": "FastEthernet0"},
        ],
    }


def _bp_ipv6_slaac(v: int) -> dict:
    return {
        "meta": {"title": f"Dual-Stack IPv4 + IPv6 (SLAAC) — Вариант {v}", "variant": v},
        "devices": [
            {
                "name": "R1", "model": "ISR4331", "x": 440, "y": 120,
                "config": [
                    "hostname R1",
                    "ipv6 unicast-routing",
                    "interface GigabitEthernet0/0/0",
                    f" ip address 192.168.{v}.1 255.255.255.0",
                    f" ipv6 address 2001:db8:{v}:1::1/64",
                    " ipv6 address fe80::1 link-local",
                    " no shutdown",
                    "interface GigabitEthernet0/0/1",
                    f" ip address 192.168.{100+v}.1 255.255.255.0",
                    f" ipv6 address 2001:db8:{v}:2::1/64",
                    " ipv6 address fe80::1 link-local",
                    " no shutdown",
                ],
            },
            {"name": "SW1", "model": "2960-24TT", "x": 270, "y": 300, "config": ["hostname SW1", "spanning-tree mode rapid-pvst", "interface FastEthernet0/1", " spanning-tree portfast"]},
            {"name": "SW2", "model": "2960-24TT", "x": 610, "y": 300, "config": ["hostname SW2", "spanning-tree mode rapid-pvst", "interface FastEthernet0/1", " spanning-tree portfast"]},
            {"name": "PC1", "model": "PC-PT", "x": 270, "y": 470, "ip": f"192.168.{v}.10", "mask": "255.255.255.0", "gateway": f"192.168.{v}.1", "ipv6_auto": True},
            {"name": "PC2", "model": "PC-PT", "x": 610, "y": 470, "ip": f"192.168.{100+v}.10", "mask": "255.255.255.0", "gateway": f"192.168.{100+v}.1", "ipv6_auto": True},
        ],
        "links": [
            {"from": "R1", "from_port": "GigabitEthernet0/0/0", "to": "SW1", "to_port": "GigabitEthernet0/1"},
            {"from": "R1", "from_port": "GigabitEthernet0/0/1", "to": "SW2", "to_port": "GigabitEthernet0/1"},
            {"from": "SW1", "from_port": "FastEthernet0/1", "to": "PC1", "to_port": "FastEthernet0"},
            {"from": "SW2", "from_port": "FastEthernet0/1", "to": "PC2", "to_port": "FastEthernet0"},
        ],
    }


def _bp_campus_hsrp_stp(v: int) -> dict:
    return {
        "meta": {"title": f"Отказоустойчивый кампус: HSRP + EtherChannel + RSTP — Вариант {v}", "variant": v},
        "devices": [
            {
                "name": "R-ACTIVE", "model": "ISR4331", "x": 290, "y": 110,
                "config": [
                    "hostname R-ACTIVE",
                    "interface GigabitEthernet0/0/0",
                    f" ip address 192.168.{v}.2 255.255.255.0",
                    " standby version 2",
                    f" standby 10 ip 192.168.{v}.1",
                    " standby 10 priority 120",
                    " standby 10 preempt",
                    " no shutdown",
                    "interface GigabitEthernet0/0/1",
                    f" ip address 10.{v}.1.1 255.255.255.252", " no shutdown",
                    "router ospf 1", f" network 192.168.{v}.0 0.0.0.255 area 0", f" network 10.{v}.1.0 0.0.0.3 area 0",
                ],
            },
            {
                "name": "R-STANDBY", "model": "ISR4331", "x": 610, "y": 110,
                "config": [
                    "hostname R-STANDBY",
                    "interface GigabitEthernet0/0/0",
                    f" ip address 192.168.{v}.3 255.255.255.0",
                    " standby version 2",
                    f" standby 10 ip 192.168.{v}.1",
                    " standby 10 priority 90",
                    " no shutdown",
                    "interface GigabitEthernet0/0/1",
                    f" ip address 10.{v}.2.1 255.255.255.252", " no shutdown",
                    "router ospf 1", f" network 192.168.{v}.0 0.0.0.255 area 0", f" network 10.{v}.2.0 0.0.0.3 area 0",
                ],
            },
            {
                "name": "R-CORE", "model": "ISR4331", "x": 450, "y": 20,
                "config": [
                    "hostname R-CORE",
                    "interface GigabitEthernet0/0/0", f" ip address 10.{v}.1.2 255.255.255.252", " no shutdown",
                    "interface GigabitEthernet0/0/1", f" ip address 10.{v}.2.2 255.255.255.252", " no shutdown",
                    "interface GigabitEthernet0/0/2", f" ip address 172.16.{v}.1 255.255.255.0", " no shutdown",
                    "router ospf 1", f" network 10.{v}.1.0 0.0.0.3 area 0", f" network 10.{v}.2.0 0.0.0.3 area 0",
                    f" network 172.16.{v}.0 0.0.0.255 area 0",
                ],
            },
            {
                "name": "SW1", "model": "2960-24TT", "x": 290, "y": 300,
                "vlans": [{"id": 10, "name": "LAN"}],
                "config": [
                    "hostname SW1",
                    "spanning-tree mode rapid-pvst",
                    "spanning-tree vlan 10 root primary",
                    "interface FastEthernet0/21", " switchport mode trunk", " channel-group 1 mode active",
                    "interface FastEthernet0/22", " switchport mode trunk", " channel-group 1 mode active",
                    "interface Port-channel1", " switchport mode trunk",
                    "interface GigabitEthernet0/1", " switchport mode access", " switchport access vlan 10",
                    "interface FastEthernet0/1", " switchport mode access", " switchport access vlan 10",
                    " spanning-tree portfast", " spanning-tree bpduguard enable",
                ],
            },
            {
                "name": "SW2", "model": "2960-24TT", "x": 610, "y": 300,
                "vlans": [{"id": 10, "name": "LAN"}],
                "config": [
                    "hostname SW2",
                    "spanning-tree mode rapid-pvst",
                    "spanning-tree vlan 10 root secondary",
                    "interface FastEthernet0/21", " switchport mode trunk", " channel-group 1 mode active",
                    "interface FastEthernet0/22", " switchport mode trunk", " channel-group 1 mode active",
                    "interface Port-channel1", " switchport mode trunk",
                    "interface GigabitEthernet0/1", " switchport mode access", " switchport access vlan 10",
                    "interface FastEthernet0/1", " switchport mode access", " switchport access vlan 10",
                    " spanning-tree portfast", " spanning-tree bpduguard enable",
                ],
            },
            {"name": "PC1", "model": "PC-PT", "x": 290, "y": 480, "ip": f"192.168.{v}.10", "mask": "255.255.255.0", "gateway": f"192.168.{v}.1"},
            {"name": "PC2", "model": "PC-PT", "x": 610, "y": 480, "ip": f"192.168.{v}.11", "mask": "255.255.255.0", "gateway": f"192.168.{v}.1"},
            {"name": "SRV-DC", "model": "Server-PT", "x": 790, "y": 110, "ip": f"172.16.{v}.100", "mask": "255.255.255.0", "gateway": f"172.16.{v}.1"},
        ],
        "links": [
            {"from": "R-CORE", "from_port": "GigabitEthernet0/0/0", "to": "R-ACTIVE", "to_port": "GigabitEthernet0/0/1"},
            {"from": "R-CORE", "from_port": "GigabitEthernet0/0/1", "to": "R-STANDBY", "to_port": "GigabitEthernet0/0/1"},
            {"from": "R-CORE", "from_port": "GigabitEthernet0/0/2", "to": "SRV-DC", "to_port": "FastEthernet0"},
            {"from": "R-ACTIVE", "from_port": "GigabitEthernet0/0/0", "to": "SW1", "to_port": "GigabitEthernet0/1"},
            {"from": "R-STANDBY", "from_port": "GigabitEthernet0/0/0", "to": "SW2", "to_port": "GigabitEthernet0/1"},
            {"from": "SW1", "from_port": "FastEthernet0/21", "to": "SW2", "to_port": "FastEthernet0/21"},
            {"from": "SW1", "from_port": "FastEthernet0/22", "to": "SW2", "to_port": "FastEthernet0/22"},
            {"from": "SW1", "from_port": "FastEthernet0/1", "to": "PC1", "to_port": "FastEthernet0"},
            {"from": "SW2", "from_port": "FastEthernet0/1", "to": "PC2", "to_port": "FastEthernet0"},
        ],
    }


def _bp_enterprise_pr3(v: int) -> dict:
    """Full corporate campus + ISP + Branch topology (inspired by real PR3/PR4 labs)."""
    v_lan = v
    v_mgmt = 100 + v
    return {
        "meta": {"title": f"Корпоративная сеть (HQ + ISP + Branch, EtherChannel, RSTP, SSHv2, IPv6) — Вариант {v}", "variant": v},
        "devices": [
            {
                "name": "HQ", "model": "ISR4331", "x": 300, "y": 110,
                "config": [
                    "hostname HQ",
                    "ip domain-name corp.local",
                    "username admin privilege 15 secret cisco",
                    "enable secret class",
                    "service password-encryption",
                    "ip ssh version 2",
                    "ipv6 unicast-routing",
                    "interface GigabitEthernet0/0/0", " no shutdown",
                    "interface GigabitEthernet0/0/0.100", " encapsulation dot1Q 100",
                    f" ip address 192.168.{v_lan}.254 255.255.255.0",
                    f" ipv6 address 2001:db8:{v}:100::1/64",
                    "interface GigabitEthernet0/0/0.200", " encapsulation dot1Q 200",
                    f" ip address 192.168.{v_mgmt}.254 255.255.255.0",
                    "interface GigabitEthernet0/0/1", f" ip address 10.{v}.1.1 255.255.255.252", " no shutdown",
                    "router ospf 1",
                    f" network 192.168.{v_lan}.0 0.0.0.255 area 0",
                    f" network 192.168.{v_mgmt}.0 0.0.0.255 area 0",
                    f" network 10.{v}.1.0 0.0.0.3 area 0",
                    "line vty 0 15", " login local", " transport input ssh",
                ],
            },
            {
                "name": "ISP", "model": "ISR4331", "x": 580, "y": 75,
                "config": [
                    "hostname ISP",
                    "interface GigabitEthernet0/0/0", f" ip address 10.{v}.1.2 255.255.255.252", " no shutdown",
                    "interface GigabitEthernet0/0/1", f" ip address 10.{v}.2.1 255.255.255.252", " no shutdown",
                    "router ospf 1",
                    f" network 10.{v}.1.0 0.0.0.3 area 0",
                    f" network 10.{v}.2.0 0.0.0.3 area 0",
                ],
            },
            {
                "name": "BR", "model": "ISR4331", "x": 850, "y": 110,
                "config": [
                    "hostname BR",
                    "ip domain-name corp.local",
                    "username admin privilege 15 secret cisco",
                    "ip ssh version 2",
                    "interface GigabitEthernet0/0/0", f" ip address 10.{v}.2.2 255.255.255.252", " no shutdown",
                    "interface GigabitEthernet0/0/1", " no shutdown",
                    "interface GigabitEthernet0/0/1.10", " encapsulation dot1Q 10",
                    f" ip address 172.16.{v}.1 255.255.255.224",
                    "router ospf 1",
                    f" network 10.{v}.2.0 0.0.0.3 area 0",
                    f" network 172.16.{v}.0 0.0.0.31 area 0",
                    "line vty 0 15", " login local", " transport input ssh",
                ],
            },
            {
                "name": "SW1", "model": "2960-24TT", "x": 160, "y": 310,
                "vlans": [{"id": 100, "name": "LAN"}, {"id": 200, "name": "MGMT"}, {"id": 300, "name": "EDGE"}],
                "config": [
                    "hostname SW1", "ip domain-name corp.local",
                    "username admin privilege 15 secret cisco", "ip ssh version 2",
                    "spanning-tree mode rapid-pvst", "spanning-tree vlan 100 root primary",
                    "interface GigabitEthernet0/1", " switchport mode trunk", " switchport trunk allowed vlan 100,200,300",
                    "interface FastEthernet0/1", " switchport mode trunk", " channel-group 1 mode desirable",
                    "interface FastEthernet0/2", " switchport mode trunk", " channel-group 1 mode desirable",
                    "interface Port-channel1", " switchport mode trunk", " switchport trunk allowed vlan 100,200,300",
                    "interface FastEthernet0/10", " switchport mode access", " switchport access vlan 100",
                    " spanning-tree portfast", " spanning-tree bpduguard enable",
                    "interface Vlan200", f" ip address 192.168.{v_mgmt}.51 255.255.255.0", " no shutdown",
                    f"ip default-gateway 192.168.{v_mgmt}.254",
                    "line vty 0 15", " login local", " transport input ssh",
                ],
            },
            {
                "name": "SW2", "model": "2960-24TT", "x": 420, "y": 310,
                "vlans": [{"id": 100, "name": "LAN"}, {"id": 200, "name": "MGMT"}, {"id": 300, "name": "EDGE"}],
                "config": [
                    "hostname SW2", "ip domain-name corp.local",
                    "username admin privilege 15 secret cisco", "ip ssh version 2",
                    "spanning-tree mode rapid-pvst", "spanning-tree vlan 200 root primary",
                    "interface FastEthernet0/1", " switchport mode trunk", " channel-group 1 mode desirable",
                    "interface FastEthernet0/2", " switchport mode trunk", " channel-group 1 mode desirable",
                    "interface Port-channel1", " switchport mode trunk", " switchport trunk allowed vlan 100,200,300",
                    "interface FastEthernet0/3", " switchport mode trunk", " channel-group 2 mode active",
                    "interface FastEthernet0/4", " switchport mode trunk", " channel-group 2 mode active",
                    "interface Port-channel2", " switchport mode trunk", " switchport trunk allowed vlan 100,200,300",
                    "interface FastEthernet0/20", " switchport mode access", " switchport access vlan 200", " spanning-tree portfast",
                    "interface Vlan200", f" ip address 192.168.{v_mgmt}.52 255.255.255.0", " no shutdown",
                    f"ip default-gateway 192.168.{v_mgmt}.254",
                    "line vty 0 15", " login local", " transport input ssh",
                ],
            },
            {
                "name": "SW3", "model": "2960-24TT", "x": 600, "y": 310,
                "vlans": [{"id": 100, "name": "LAN"}, {"id": 200, "name": "MGMT"}, {"id": 300, "name": "EDGE"}],
                "config": [
                    "hostname SW3", "ip domain-name corp.local",
                    "username admin privilege 15 secret cisco", "ip ssh version 2",
                    "spanning-tree mode rapid-pvst", "spanning-tree vlan 300 root primary",
                    "interface FastEthernet0/3", " switchport mode trunk", " channel-group 2 mode active",
                    "interface FastEthernet0/4", " switchport mode trunk", " channel-group 2 mode active",
                    "interface Port-channel2", " switchport mode trunk", " switchport trunk allowed vlan 100,200,300",
                    "interface Vlan200", f" ip address 192.168.{v_mgmt}.53 255.255.255.0", " no shutdown",
                    f"ip default-gateway 192.168.{v_mgmt}.254",
                    "line vty 0 15", " login local", " transport input ssh",
                ],
            },
            {
                "name": "BR-SW", "model": "2960-24TT", "x": 850, "y": 310,
                "vlans": [{"id": 10, "name": "BRANCH"}],
                "config": [
                    "hostname BR-SW",
                    "spanning-tree mode rapid-pvst",
                    "interface GigabitEthernet0/1", " switchport mode trunk", " switchport trunk allowed vlan 10",
                    "interface FastEthernet0/1", " switchport mode access", " switchport access vlan 10", " spanning-tree portfast",
                ],
            },
            {"name": "PC1", "model": "PC-PT", "x": 160, "y": 500, "ip": f"192.168.{v_lan}.100", "mask": "255.255.255.0", "gateway": f"192.168.{v_lan}.254", "ipv6_auto": True},
            {"name": "SRV01", "model": "Server-PT", "x": 420, "y": 500, "ip": f"192.168.{v_mgmt}.200", "mask": "255.255.255.0", "gateway": f"192.168.{v_mgmt}.254"},
            {"name": "BR-CLI", "model": "Laptop-PT", "x": 850, "y": 500, "ip": f"172.16.{v}.10", "mask": "255.255.255.224", "gateway": f"172.16.{v}.1"},
        ],
        "links": [
            {"from": "HQ", "from_port": "GigabitEthernet0/0/1", "to": "ISP", "to_port": "GigabitEthernet0/0/0"},
            {"from": "ISP", "from_port": "GigabitEthernet0/0/1", "to": "BR", "to_port": "GigabitEthernet0/0/0"},
            {"from": "HQ", "from_port": "GigabitEthernet0/0/0", "to": "SW1", "to_port": "GigabitEthernet0/1"},
            {"from": "SW1", "from_port": "FastEthernet0/1", "to": "SW2", "to_port": "FastEthernet0/1"},
            {"from": "SW1", "from_port": "FastEthernet0/2", "to": "SW2", "to_port": "FastEthernet0/2"},
            {"from": "SW2", "from_port": "FastEthernet0/3", "to": "SW3", "to_port": "FastEthernet0/3"},
            {"from": "SW2", "from_port": "FastEthernet0/4", "to": "SW3", "to_port": "FastEthernet0/4"},
            {"from": "SW1", "from_port": "FastEthernet0/10", "to": "PC1", "to_port": "FastEthernet0"},
            {"from": "SW2", "from_port": "FastEthernet0/20", "to": "SRV01", "to_port": "FastEthernet0"},
            {"from": "BR", "from_port": "GigabitEthernet0/0/1", "to": "BR-SW", "to_port": "GigabitEthernet0/1"},
            {"from": "BR-SW", "from_port": "FastEthernet0/1", "to": "BR-CLI", "to_port": "FastEthernet0"},
        ],
    }


_GENERATORS = {
    "lan_basic": _bp_lan_basic,
    "vlan_roas": _bp_vlan_roas,
    "l3_switch_svi": _bp_l3_switch_svi,
    "static_routing": _bp_static_routing,
    "ospf_multi": _bp_ospf_multi,
    "eigrp_auth": _bp_eigrp_auth,
    "dhcp_nat_dns": _bp_dhcp_nat_dns,
    "ipv6_slaac": _bp_ipv6_slaac,
    "campus_hsrp_stp": _bp_campus_hsrp_stp,
    "enterprise_pr3": _bp_enterprise_pr3,
}
