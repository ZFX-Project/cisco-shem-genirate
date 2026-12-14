#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pt_screenshotter.py — Automated Live Cisco Packet Tracer 8.0 Screenshot Engine (Windows).

Capabilities:
  1. Extract logical canvas coordinates, device roles, and console/enable credentials from .pkt / IR spec.
  2. Plan ordered verification shots (`plan_shots`) with clear Russian captions aligned to lab features.
  3. Launch real Cisco Packet Tracer 8.0, fast-forward simulation time, open device windows,
     run CLI / Command Prompt / IP Configuration checks using layout-independent Unicode SendInput,
     capture crisp PNG screenshots, and save `manifest.json`.
"""
from __future__ import annotations

import ctypes
import json
import os
import random
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from ctypes import wintypes
from pathlib import Path
from typing import Any

ENGINE_DIR = Path(__file__).resolve().parent
if str(ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_DIR))

import pt_build  # noqa: E402
import pt_live_verify  # noqa: E402
import pt_tool  # noqa: E402


# ---------------------------------------------------------------------------
# DPI awareness & Win32 SendInput (layout-independent Unicode typing)
# ---------------------------------------------------------------------------

def _enable_dpi_awareness():
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)  # PROCESS_PER_MONITOR_DPI_AWARE
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


_INPUT_KEYBOARD = 1
_KEYEVENTF_KEYUP = 0x0002
_KEYEVENTF_UNICODE = 0x0004
_VK_RETURN = 0x0D
_VK_MENU = 0x12


class _MOUSEINPUT(ctypes.Structure):
    _fields_ = [
        ("dx", wintypes.LONG),
        ("dy", wintypes.LONG),
        ("mouseData", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ctypes.c_size_t),
    ]


class _KEYBDINPUT(ctypes.Structure):
    _fields_ = [
        ("wVk", wintypes.WORD),
        ("wScan", wintypes.WORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ctypes.c_size_t),
    ]


class _HARDWAREINPUT(ctypes.Structure):
    _fields_ = [
        ("uMsg", wintypes.DWORD),
        ("wParamL", wintypes.WORD),
        ("wParamH", wintypes.WORD),
    ]


class _INPUT_UNION(ctypes.Union):
    _fields_ = [("mi", _MOUSEINPUT), ("ki", _KEYBDINPUT), ("hi", _HARDWAREINPUT)]


class _INPUT(ctypes.Structure):
    _fields_ = [("type", wintypes.DWORD), ("union", _INPUT_UNION)]


def _send_vk(vk: int, *, key_up: bool = False):
    flags = _KEYEVENTF_KEYUP if key_up else 0
    inp = _INPUT(type=_INPUT_KEYBOARD, union=_INPUT_UNION(ki=_KEYBDINPUT(wVk=vk, wScan=0, dwFlags=flags, time=0, dwExtraInfo=0)))
    ctypes.windll.user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(_INPUT))


def send_key(vk: int):
    _send_vk(vk, key_up=False)
    time.sleep(0.02)
    _send_vk(vk, key_up=True)


def send_alt_combo(char: str):
    vk = ord(char.upper())
    _send_vk(_VK_MENU, key_up=False)
    time.sleep(0.03)
    send_key(vk)
    time.sleep(0.03)
    _send_vk(_VK_MENU, key_up=True)


def send_unicode_text(text: str, *, char_delay: float = 0.012):
    """Type text via KEYEVENTF_UNICODE so it works under both EN and RU keyboard layouts."""
    for ch in text:
        if ch == "\n":
            send_key(_VK_RETURN)
            time.sleep(0.04)
            continue
        code = ord(ch)
        down = _INPUT(type=_INPUT_KEYBOARD, union=_INPUT_UNION(ki=_KEYBDINPUT(wVk=0, wScan=code, dwFlags=_KEYEVENTF_UNICODE, time=0, dwExtraInfo=0)))
        up = _INPUT(type=_INPUT_KEYBOARD, union=_INPUT_UNION(ki=_KEYBDINPUT(wVk=0, wScan=code, dwFlags=_KEYEVENTF_UNICODE | _KEYEVENTF_KEYUP, time=0, dwExtraInfo=0)))
        ctypes.windll.user32.SendInput(1, ctypes.byref(down), ctypes.sizeof(_INPUT))
        ctypes.windll.user32.SendInput(1, ctypes.byref(up), ctypes.sizeof(_INPUT))
        if char_delay:
            time.sleep(char_delay)


def send_line(text: str):
    if text:
        send_unicode_text(text)
    send_key(_VK_RETURN)


def _click_hwnd(hwnd: int, screen_x: int, screen_y: int):
    """Send a background-safe mouse click to hwnd at screen coordinates via PostMessage."""
    import win32api
    import win32con
    import win32gui

    cx, cy = win32gui.ScreenToClient(hwnd, (int(screen_x), int(screen_y)))
    lp = win32api.MAKELONG(cx, cy)
    win32gui.PostMessage(hwnd, win32con.WM_MOUSEMOVE, 0, lp)
    time.sleep(0.04)
    win32gui.PostMessage(hwnd, win32con.WM_LBUTTONDOWN, win32con.MK_LBUTTON, lp)
    time.sleep(0.04)
    win32gui.PostMessage(hwnd, win32con.WM_LBUTTONUP, 0, lp)


def _send_key_hwnd(hwnd: int, vk: int):
    import win32con
    import win32gui

    win32gui.PostMessage(hwnd, win32con.WM_KEYDOWN, vk, 0)
    time.sleep(0.02)
    win32gui.PostMessage(hwnd, win32con.WM_KEYUP, vk, 0)


def _send_alt_hwnd(hwnd: int, char: str):
    import win32con
    import win32gui

    vk = ord(char.upper())
    win32gui.PostMessage(hwnd, win32con.WM_SYSKEYDOWN, vk, 0x20000001)
    time.sleep(0.03)
    win32gui.PostMessage(hwnd, win32con.WM_SYSKEYUP, vk, 0xE0000001)


def _send_line_hwnd(hwnd: int, text: str, *, char_delay: float = 0.008, use_wm_char_enter: bool = False):
    """Send text via WM_CHAR directly to hwnd (layout-independent, works in isolated desktop)."""
    import win32con
    import win32gui

    for ch in text:
        win32gui.PostMessage(hwnd, win32con.WM_CHAR, ord(ch), 0)
        if char_delay:
            time.sleep(char_delay)
    if use_wm_char_enter:
        win32gui.PostMessage(hwnd, win32con.WM_CHAR, 13, 0)
    else:
        _send_key_hwnd(hwnd, win32con.VK_RETURN)


# ---------------------------------------------------------------------------
# Metadata extraction from .pkt XML and IR spec
# ---------------------------------------------------------------------------

def extract_pkt_device_meta(pkt_path: Path) -> dict[str, dict[str, Any]]:
    """Return {device_name: {x, y, model, role, is_server}} from .pkt XML."""
    raw = Path(pkt_path).read_bytes()
    xml_bytes = pt_tool.decrypt_pkt_auto(raw) if hasattr(pt_tool, "decrypt_pkt_auto") else pt_tool.decrypt_pkt(raw)
    root = ET.fromstring(xml_bytes)
    meta: dict[str, dict[str, Any]] = {}
    for dev in root.findall(".//NETWORK/DEVICES/DEVICE"):
        eng = dev.find("ENGINE")
        ws = dev.find("WORKSPACE/LOGICAL")
        if eng is None or ws is None:
            continue
        name = (eng.findtext("NAME") or "").strip()
        model = (eng.findtext("TYPE") or "").strip()
        if not name or name.lower().startswith("power distribution"):
            continue
        try:
            x = float(ws.findtext("X") or 0.0)
            y = float(ws.findtext("Y") or 0.0)
        except ValueError:
            continue
        role = pt_build._dev_role(model)
        meta[name] = {
            "name": name,
            "model": model,
            "role": role,
            "is_server": "server" in model.lower(),
            "x": x,
            "y": y,
        }
    return meta


def extract_credentials(spec: dict | None) -> dict[str, dict[str, str]]:
    """Extract {device_name: {username, password, enable}} from IR spec configs."""
    creds: dict[str, dict[str, str]] = {}
    if not spec:
        return creds
    for d in spec.get("devices") or []:
        name = d.get("name", "")
        cfg = d.get("config") or []
        u, p, en, con_p = "", "", "", ""
        in_con = False
        con_priv15 = False
        user_priv15 = False
        for raw_ln in cfg:
            ln = raw_ln.strip()
            if re.match(r"^line\s+con(?:sole)?\s+0", ln, re.I):
                in_con = True
                continue
            if ln.startswith("!") or re.match(r"^(interface|router|line\s+vty)\b", ln, re.I):
                in_con = False
            m_user = re.match(r"^username\s+(\S+)\s+(?:privilege\s+(\d+)\s+)?(?:secret|password)\s+(?:\d+\s+)?(\S+)", ln, re.I)
            if m_user and not u:
                u, p = m_user.group(1), m_user.group(3)
                if m_user.group(2) == "15":
                    user_priv15 = True
            m_en = re.match(r"^enable\s+(?:secret|password)\s+(?:\d+\s+)?(\S+)", ln, re.I)
            if m_en and not en:
                en = m_en.group(1)
            if in_con:
                if re.match(r"^privilege\s+level\s+15\b", ln, re.I):
                    con_priv15 = True
                m_cp = re.match(r"^password\s+(?:\d+\s+)?(\S+)", ln, re.I)
                if m_cp and not con_p:
                    con_p = m_cp.group(1)
        creds[name] = {
            "username": u,
            "password": p or con_p,
            "enable": "" if (con_priv15 or user_priv15) else en,
        }
    return creds


# ---------------------------------------------------------------------------
# Automatic shot planner (Russian captions aligned with lab features)
# ---------------------------------------------------------------------------

_SHOT_STYLE_PRESETS = [
    {
        "sec_topo": "Топология сети и адресация устройств",
        "sec_l2": "Настройка коммутации",
        "sec_l3": "Маршрутизация и сетевые службы",
        "sec_ping": "Проверка сетевой связности",
        "topo_leads": [
            "Собранная схема корпоративной сети в Cisco Packet Tracer:",
            "Общий вид логической топологии сети в среде Cisco Packet Tracer:",
        ],
        "topo_caps": [
            "Общая топология сети в Cisco Packet Tracer",
            "Логическая схема собранной сети в Cisco Packet Tracer",
        ],
        "ip_leads": [
            "Параметры IP-адресации на устройстве {name}:",
            "Настроенная сетевая конфигурация на конечном узле {name}:",
        ],
        "ip_caps": [
            "Настройка IP-адресации на устройстве {name}",
            "Параметры IPv4-интерфейса на узле {name}",
        ],
        "l2_leads": [
            "Проверка конфигурации на коммутаторе {name}:",
            "Состояние портов и параметров коммутации на {name}:",
        ],
        "l3_leads": [
            "Состояние маршрутизации и служб на маршрутизаторе {name}:",
            "Диагностика таблицы маршрутизации и протоколов на {name}:",
        ],
        "ping_leads": [
            "Проверка доступности узлов сети с компьютера {src}:",
            "Тестирование сетевой связности (ping) с рабочего узла {src}:",
        ],
        "ping_caps": [
            "Проверка доступности {targets} с узла {src}",
            "Результаты тестирования связи с {src} до {targets}",
        ],
    },
    {
        "sec_topo": "Построение сетевой схемы и настройка адресов",
        "sec_l2": "Конфигурация канального уровня (L2)",
        "sec_l3": "Настройка маршрутизации (L3) и сервисов",
        "sec_ping": "Тестирование доступности узлов сети",
        "topo_leads": [
            "В рабочей области Cisco Packet Tracer собрана схема сети и выполнены кабельные соединения:",
            "Итоговая схема соединений между сетевым оборудованием и конечными станциями:",
        ],
        "topo_caps": [
            "Собранная схема сети в Cisco Packet Tracer",
            "Топология подключений устройств в Cisco Packet Tracer",
        ],
        "ip_leads": [
            "На конечном устройстве {name} заданы следующие параметры сетевого адаптера:",
            "Проверка выставленных сетевых настроек на рабочей станции {name}:",
        ],
        "ip_caps": [
            "Параметры сетевого интерфейса узла {name}",
            "Конфигурация IP-параметров на устройстве {name}",
        ],
        "l2_leads": [
            "Результаты проверки параметров коммутации на коммутаторе {name}:",
            "Вывод диагностических команд на коммутаторе {name}:",
        ],
        "l3_leads": [
            "Проверка маршрутной информации на маршрутизаторе {name}:",
            "Текущее состояние маршрутизации на устройстве {name}:",
        ],
        "ping_leads": [
            "С терминала {src} выполнена проверка прохождения ICMP-пакетов до удалённых узлов:",
            "Контрольный опрос узлов сети командой ping с устройства {src}:",
        ],
        "ping_caps": [
            "Проверка связи с узлом {targets} с компьютера {src}",
            "Обмен ICMP-пакетами от {src} к {targets}",
        ],
    },
    {
        "sec_topo": "Схема корпоративной сети и параметры узлов",
        "sec_l2": "Настройка VLAN, транков и коммутации",
        "sec_l3": "Сетевой уровень и службы маршрутизации",
        "sec_ping": "Проверка работоспособности сети",
        "topo_leads": [
            "Логическая топология спроектированной сети в эмуляторе Cisco Packet Tracer:",
            "Размещённые устройства и активные каналы связи в проекте:",
        ],
        "topo_caps": [
            "Логическая топология корпоративной сети",
            "Схема спроектированной сети в Cisco Packet Tracer",
        ],
        "ip_leads": [
            "Конфигурация IPv4-адресации на устройстве {name}:",
            "Сетевые реквизиты, назначенные на интерфейсе узла {name}:",
        ],
        "ip_caps": [
            "Конфигурация IPv4 на устройстве {name}",
            "Сетевые настройки конечного узла {name}",
        ],
        "l2_leads": [
            "Диагностика конфигурации L2 на коммутаторе {name}:",
            "Отчёт о состоянии таблиц и портов коммутатора {name}:",
        ],
        "l3_leads": [
            "Сведения о маршрутах и соседях на маршрутизаторе {name}:",
            "Проверка работы протоколов сетевого уровня на {name}:",
        ],
        "ping_leads": [
            "Проверка сквозной связности между сегментами с устройства {src}:",
            "Диагностика доступности сетевых узлов в командной строке {src}:",
        ],
        "ping_caps": [
            "Проверка связности от {src} до {targets}",
            "Тестирование доступности {targets} с устройства {src}",
        ],
    },
    {
        "sec_topo": "Исходная топология и конфигурация конечных станций",
        "sec_l2": "Параметры коммутаторов и виртуальных сетей",
        "sec_l3": "Маршрутизация трафика и сетевые сервисы",
        "sec_ping": "Контрольная проверка связности",
        "topo_leads": [
            "Внешний вид собранной лабораторной топологии после инициализации портов:",
            "Рабочая схема сети в Cisco Packet Tracer с активными интерфейсами:",
        ],
        "topo_caps": [
            "Рабочая топология сети в Cisco Packet Tracer",
            "Схема сети с активными соединениями",
        ],
        "ip_leads": [
            "Вкладка IP Configuration на конечном устройстве {name}:",
            "Назначенный адрес, маска и шлюз по умолчанию на {name}:",
        ],
        "ip_caps": [
            "Настройки IP Configuration на {name}",
            "Адресные параметры рабочего узла {name}",
        ],
        "l2_leads": [
            "Состояние портов и параметров VLAN на коммутаторе {name}:",
            "Проверка применённых настроек на коммутаторе {name}:",
        ],
        "l3_leads": [
            "Таблица маршрутизации и статус протоколов на {name}:",
            "Результаты выполнения команд проверки на маршрутизаторе {name}:",
        ],
        "ping_leads": [
            "Выполнен пинг целевых узлов из командной строки {src}:",
            "Контроль доставки ICMP-запросов с компьютера {src}:",
        ],
        "ping_caps": [
            "Контрольный пинг {targets} с компьютера {src}",
            "Подтверждение доступности {targets} с узла {src}",
        ],
    },
    {
        "sec_topo": "Развёртывание топологии и распределение IP-адресов",
        "sec_l2": "Коммутация и организация VLAN",
        "sec_l3": "Настройка маршрутизатора и сетевых служб",
        "sec_ping": "Верификация сетевых соединений",
        "topo_leads": [
            "Топология сети в Cisco Packet Tracer после подключения всех сегментов:",
            "Построенная модель сети с настроенными соединениями:",
        ],
        "topo_caps": [
            "Схема подключения устройств в Cisco Packet Tracer",
            "Модель корпоративной сети в Cisco Packet Tracer",
        ],
        "ip_leads": [
            "Настроенная адресация IPv4 на устройстве {name}:",
            "Параметры подключения к сети на узле {name}:",
        ],
        "ip_caps": [
            "Сетевая адресация устройства {name}",
            "Параметры IP на конечном устройстве {name}",
        ],
        "l2_leads": [
            "Контроль параметров коммутатора {name} через консоль CLI:",
            "Информация о состоянии портов и VLAN коммутатора {name}:",
        ],
        "l3_leads": [
            "Контроль маршрутов и работы служб на маршрутизаторе {name}:",
            "Вывод таблицы маршрутизации маршрутизатора {name}:",
        ],
        "ping_leads": [
            "Проверка обмена пакетами с узла {src} до остальных сегментов сети:",
            "Тест доступности удалённых хостов с компьютера {src}:",
        ],
        "ping_caps": [
            "Тестирование связи с {targets} от {src}",
            "Проверка отклика от {targets} на узле {src}",
        ],
    },
    {
        "sec_topo": "Схема сети и адресация хостов",
        "sec_l2": "Настройка оборудования уровня доступа и распределения",
        "sec_l3": "Динамическая и межсетевая маршрутизация",
        "sec_ping": "Итоговое тестирование связности",
        "topo_leads": [
            "Завершённая топология сети в окне Cisco Packet Tracer:",
            "Общая схема оборудования и каналов связи в лабораторной работе:",
        ],
        "topo_caps": [
            "Итоговая топология сети в Cisco Packet Tracer",
            "Схема лабораторного стенда в Cisco Packet Tracer",
        ],
        "ip_leads": [
            "Сетевые параметры конечной станции {name}:",
            "Адрес и шлюз, настроенные на узле {name}:",
        ],
        "ip_caps": [
            "Параметры адресации станции {name}",
            "Настройка сетевого подключения на {name}",
        ],
        "l2_leads": [
            "Проверка настроек коммутации на устройстве {name}:",
            "Статус интерфейсов и виртуальных сетей на коммутаторе {name}:",
        ],
        "l3_leads": [
            "Анализ таблицы маршрутизации на маршрутизаторе {name}:",
            "Проверка конфигурации сетевого уровня на {name}:",
        ],
        "ping_leads": [
            "Проверка доступности сетевых узлов командой ping на {src}:",
            "Результаты пинга конечных устройств с узла {src}:",
        ],
        "ping_caps": [
            "Результаты проверки связности от {src} к {targets}",
            "Пинг {targets} с терминала {src}",
        ],
    },
]


def _pick_style_idx(style: str | int | None, seed: int | None, count: int) -> tuple[int, random.Random]:
    rng = random.Random(seed)
    if style is None or str(style).strip().lower() in ("", "auto", "random"):
        return rng.randrange(count), rng
    try:
        return int(style) % count, rng
    except ValueError:
        return rng.randrange(count), rng


def plan_shots(
    spec: dict,
    sim_report: dict | None = None,
    *,
    style: str | int | None = None,
    seed: int | None = None,
) -> list[dict[str, Any]]:
    """Build an ordered list of verification shots with varied, natural Russian captions."""
    style_idx, rng = _pick_style_idx(style, seed, len(_SHOT_STYLE_PRESETS))
    preset = _SHOT_STYLE_PRESETS[style_idx]

    devs = spec.get("devices") or []
    blob = "\n".join("\n".join(d.get("config") or []) for d in devs).lower()

    hosts = [d for d in devs if pt_build._dev_role(d.get("model") or d.get("template") or "") == "host"]
    switches = [d for d in devs if pt_build._dev_role(d.get("model") or d.get("template") or "") == "switch"]
    routers = [d for d in devs if pt_build._dev_role(d.get("model") or d.get("template") or "") == "router"]

    sec_num = 1
    sec_topo_title = f"{sec_num}. {preset['sec_topo']}"
    shots: list[dict[str, Any]] = [
        {
            "id": "topology",
            "section": sec_topo_title,
            "lead": rng.choice(preset["topo_leads"]),
            "caption": rng.choice(preset["topo_caps"]),
            "type": "topology",
            "device": None,
            "commands": [],
        }
    ]

    for h in hosts[:3]:
        hname = h["name"]
        shots.append({
            "id": f"ip_{hname}",
            "section": sec_topo_title,
            "lead": rng.choice(preset["ip_leads"]).format(name=hname),
            "caption": rng.choice(preset["ip_caps"]).format(name=hname),
            "type": "host_ip",
            "device": hname,
            "commands": [],
        })

    # L2 switching checks
    has_vlan = any(d.get("vlans") for d in devs) or "switchport access vlan" in blob
    has_trunk = "switchport mode trunk" in blob
    has_ec = "channel-group" in blob or "port-channel" in blob
    has_rstp = "spanning-tree" in blob
    has_psec = "port-security" in blob

    if switches and (has_vlan or has_trunk or has_ec or has_rstp or has_psec):
        sec_num += 1
        sec_l2 = f"{sec_num}. {preset['sec_l2']}"
        for sw in switches[:3]:
            sname = sw["name"]
            scfg = "\n".join(sw.get("config") or []).lower()
            cmds = []
            desc = []
            if "switchport access vlan" in scfg or sw.get("vlans"):
                cmds.append("show vlan brief")
                desc.append("списка VLAN")
            if "switchport mode trunk" in scfg or "channel-group" in scfg:
                cmds.append("show interfaces trunk")
                desc.append("транковых портов")
            if "channel-group" in scfg:
                cmds.append("show etherchannel summary")
                desc.append("портовых групп EtherChannel")
            if "port-security" in scfg:
                m_ps = re.search(r"interface\s+(\S+)\s*\n(?:[^\n]*\n){0,8}?\s*switchport port-security", scfg)
                iface = m_ps.group(1) if m_ps else "FastEthernet0/10"
                cmds.append(f"show port-security interface {iface}")
                desc.append("параметров Port Security")
            if not cmds and "spanning-tree" in scfg:
                cmds.append("show spanning-tree")
                desc.append("состояния связующего дерева STP")
            if cmds:
                cmds = cmds[:2]
                cap_verb = rng.choice(["Проверка", "Состояние", "Вывод", "Контроль"])
                shots.append({
                    "id": f"l2_{sname}",
                    "section": sec_l2,
                    "lead": rng.choice(preset["l2_leads"]).format(name=sname),
                    "caption": f"{cap_verb} {' и '.join(desc[:2])} на коммутаторе {sname}",
                    "type": "cli",
                    "device": sname,
                    "commands": cmds,
                })

    # L3 routing & services checks
    has_ospf = "router ospf" in blob
    has_eigrp = "router eigrp" in blob
    has_bgp = "router bgp" in blob
    has_rip = "router rip" in blob
    has_dhcp = "ip dhcp pool" in blob
    has_nat = "ip nat inside" in blob
    has_ntp = "ntp " in blob

    if routers and (has_ospf or has_eigrp or has_bgp or has_rip or "ip route " in blob or has_dhcp or has_nat or has_ntp):
        sec_num += 1
        sec_l3 = f"{sec_num}. {preset['sec_l3']}"
        for rt in routers[:3]:
            rname = rt["name"]
            rcfg = "\n".join(rt.get("config") or []).lower()
            cmds = ["show ip route"]
            desc = ["таблицы маршрутизации"]
            if "router ospf" in rcfg:
                cmds.append("show ip ospf neighbor")
                desc.append("соседства OSPF")
            elif "router eigrp" in rcfg:
                cmds.append("show ip eigrp neighbors")
                desc.append("соседства EIGRP")
            elif "router bgp" in rcfg:
                cmds.append("show ip bgp summary")
                desc.append("соседства BGP")
            elif "ip dhcp pool" in rcfg:
                cmds.append("show ip dhcp binding")
                desc.append("выданных DHCP-адресов")
            elif "ntp " in rcfg:
                cmds.append("show ntp status")
                desc.append("статуса синхронизации NTP")
            cap_verb = rng.choice(["Проверка", "Состояние", "Вывод", "Анализ"])
            shots.append({
                "id": f"l3_{rname}",
                "section": sec_l3,
                "lead": rng.choice(preset["l3_leads"]).format(name=rname),
                "caption": f"{cap_verb} {' и '.join(desc[:2])} на маршрутизаторе {rname}",
                "type": "cli",
                "device": rname,
                "commands": cmds[:2],
            })

    # Connectivity checks (ping from first host)
    ping_targets: list[tuple[str, str]] = []
    if sim_report and sim_report.get("matrix"):
        src0 = hosts[0]["name"] if hosts else None
        for m in sim_report["matrix"]:
            if m.get("ok") and (src0 is None or m.get("src") == src0):
                ping_targets.append((m["dst"], m["dst_ip"]))
                if len(ping_targets) >= 2:
                    break
    if not ping_targets and len(hosts) >= 2:
        for h in hosts[1:3]:
            if h.get("ip"):
                ping_targets.append((h["name"], h["ip"]))

    if hosts and ping_targets:
        sec_num += 1
        src_host = hosts[0]["name"]
        cmds = [f"ping {ip}" for _, ip in ping_targets]
        t_desc = " и ".join(f"{name} ({ip})" for name, ip in ping_targets)
        shots.append({
            "id": f"ping_{src_host}",
            "section": f"{sec_num}. {preset['sec_ping']}",
            "lead": rng.choice(preset["ping_leads"]).format(src=src_host),
            "caption": rng.choice(preset["ping_caps"]).format(targets=t_desc, src=src_host),
            "type": "host_cmd",
            "device": src_host,
            "commands": cmds,
        })

    return shots


# ---------------------------------------------------------------------------
# Live PT 8.0 GUI interaction & screenshot capture
# ---------------------------------------------------------------------------

def _capture_window_image(hwnd: int):
    """Capture a window cleanly via Win32 PrintWindow (works even in isolated desktops)."""
    import win32gui
    import win32ui
    from PIL import Image

    l, t, r, b = win32gui.GetWindowRect(hwnd)
    w, h = r - l, b - t
    if w <= 0 or h <= 0:
        raise RuntimeError(f"Некорректные размеры окна: {(l, t, r, b)}")

    hwndDC = win32gui.GetWindowDC(hwnd)
    mfcDC = win32ui.CreateDCFromHandle(hwndDC)
    saveDC = mfcDC.CreateCompatibleDC()
    saveBitMap = win32ui.CreateBitmap()
    saveBitMap.CreateCompatibleBitmap(mfcDC, w, h)
    saveDC.SelectObject(saveBitMap)
    try:
        # PW_RENDERFULLCONTENT = 2 renders Qt/Chromium/DirectComposition child surfaces cleanly
        res = ctypes.windll.user32.PrintWindow(hwnd, saveDC.GetSafeHdc(), 2)
        if res == 0:
            ctypes.windll.user32.PrintWindow(hwnd, saveDC.GetSafeHdc(), 0)
        bmpinfo = saveBitMap.GetInfo()
        bmpstr = saveBitMap.GetBitmapBits(True)
        return Image.frombuffer(
            "RGB",
            (bmpinfo["bmWidth"], bmpinfo["bmHeight"]),
            bmpstr,
            "raw",
            "BGRX",
            0,
            1,
        )
    finally:
        win32gui.DeleteObject(saveBitMap.GetHandle())
        saveDC.DeleteDC()
        mfcDC.DeleteDC()
        win32gui.ReleaseDC(hwnd, hwndDC)


def _find_logical_bar_bottom(main_hwnd: int) -> tuple[int, int, int, int, int]:
    """Return (win_left, win_top, win_w, win_h, bar_bottom_win_y) for maximized PT window."""
    import win32gui

    l, t, r, b = win32gui.GetWindowRect(main_hwnd)
    cx, _cy = win32gui.ClientToScreen(main_hwnd, (0, 0))
    client_offset_x = max(0, cx - l)
    img = _capture_window_image(main_hwnd)
    bar_bottom = 150
    found_rows = []
    for y in range(40, min(260, img.height)):
        blue_cnt = 0
        for x in range(100, min(350, img.width), 4):
            pr, pg, pb = img.getpixel((x, y))[:3]
            if pb > 65 and pr < 45 and pg < 65:
                blue_cnt += 1
        if blue_cnt >= 25:
            found_rows.append(y)
    if found_rows:
        bar_bottom = max(found_rows) + 1
    return l, t, img.width, img.height, bar_bottom, client_offset_x


def _wait_new_device_window(device_name: str, existing_hwnds: set[int], timeout: float = 2.0) -> int | None:
    t0 = time.time()
    target = device_name.strip().lower()
    while time.time() - t0 < timeout:
        for hwnd, title, _cls in pt_live_verify._enum_pt_windows():
            if hwnd in existing_hwnds:
                continue
            tl = title.strip().lower()
            if tl == target or (target in tl and "cisco packet tracer" not in tl):
                return hwnd
        time.sleep(0.15)
    return None


def _open_device_window(
    main_hwnd: int,
    dev_meta: dict[str, Any],
    cx: int,
    bar_bottom_screen_y: int,
    existing_hwnds: set[int],
) -> int | None:
    import win32con

    base_x = int(round(cx + dev_meta["x"]))
    # Empirical PT 8.0 offset: icon center is ~2px above (bar_bottom + XML Y), avoiding the text label below
    base_y = int(round(bar_bottom_screen_y + dev_meta["y"] - 2))

    offsets = [
        (0, 0),
        (0, -14),
        (14, 0),
        (-14, 0),
        (0, 14),
        (0, -28),
        (28, 0),
        (-28, 0),
    ]
    for dx, dy in offsets:
        _click_hwnd(main_hwnd, base_x + dx, base_y + dy)
        hwnd = _wait_new_device_window(dev_meta["name"], existing_hwnds, timeout=1.3)
        if hwnd:
            return hwnd
        # Dismiss any accidental inline rename popup before retrying
        _send_key_hwnd(main_hwnd, win32con.VK_ESCAPE)
        time.sleep(0.1)
    return None


def _focus_and_rect(hwnd: int) -> tuple[int, int, int, int]:
    import win32gui
    try:
        win32gui.ShowWindow(hwnd, 9)  # SW_RESTORE
        win32gui.SetForegroundWindow(hwnd)
    except Exception:
        pass
    time.sleep(0.35)
    return win32gui.GetWindowRect(hwnd)


def _close_window(hwnd: int):
    import win32con
    import win32gui
    try:
        win32gui.PostMessage(hwnd, win32con.WM_CLOSE, 0, 0)
    except Exception:
        pass
    time.sleep(0.25)


def _handle_cli_shot(
    hwnd: int,
    commands: list[str],
    cred: dict[str, str],
    *,
    skip_login: bool = False,
):
    import win32con
    import win32gui

    l, t, r, b = _focus_and_rect(hwnd)
    # Tab bar: Physical (~48), Config (~105), CLI (~153), Attributes (~215) at y ~ t+54
    _click_hwnd(hwnd, l + 153, t + 54)
    time.sleep(0.55)
    # Focus terminal pane inside CLI tab
    _click_hwnd(hwnd, (l + r) // 2, (t + b) // 2)
    time.sleep(0.35)
    # Use WM_CHAR(13) for single Enter in PT 8.0 Qt CLI
    win32gui.PostMessage(hwnd, win32con.WM_CHAR, 13, 0)
    time.sleep(0.6)

    if not skip_login:
        u = cred.get("username") or ""
        p = cred.get("password") or ""
        en = cred.get("enable") or ""
        if u and p:
            _send_line_hwnd(hwnd, u, char_delay=0.012, use_wm_char_enter=True)
            time.sleep(0.45)
            _send_line_hwnd(hwnd, p, char_delay=0.012, use_wm_char_enter=True)
            time.sleep(0.55)
        elif p:
            _send_line_hwnd(hwnd, p, char_delay=0.012, use_wm_char_enter=True)
            time.sleep(0.55)

        if en:
            _send_line_hwnd(hwnd, "enable", char_delay=0.012, use_wm_char_enter=True)
            time.sleep(0.35)
            _send_line_hwnd(hwnd, en, char_delay=0.012, use_wm_char_enter=True)
            time.sleep(0.45)

    for cmd in commands:
        _send_line_hwnd(hwnd, cmd, char_delay=0.012, use_wm_char_enter=True)
        low = cmd.strip().lower()
        if low.startswith("ping"):
            time.sleep(7.5)
        elif low.startswith("show"):
            time.sleep(0.75)
            # Clear any --More-- pager cleanly without eating the next command's first character
            for _ in range(4):
                win32gui.PostMessage(hwnd, win32con.WM_CHAR, 32, 0)
                time.sleep(0.18)
            win32gui.PostMessage(hwnd, win32con.WM_CHAR, 13, 0)
            time.sleep(0.25)
        else:
            time.sleep(0.85)


def _close_desktop_subapp(hwnd: int):
    """Close any open Desktop sub-app (IP Config / Command Prompt) via its blue bar X button."""
    import win32gui

    l, t, r, _b = win32gui.GetWindowRect(hwnd)
    img = _capture_window_image(hwnd)
    if img.width > 120 and img.height > 110:
        px = img.getpixel((45, 88))[:3]
        if px[2] > 170 and px[0] < 50 and px[1] < 60:
            _click_hwnd(hwnd, r - 42, t + 88)
            time.sleep(0.35)


def _handle_host_ip_shot(hwnd: int, is_server: bool):
    l, t, r, b = _focus_and_rect(hwnd)
    # PC/Laptop: Desktop tab at x~166; Server-PT has Services tab before Desktop, so Desktop at x~232
    desktop_x = l + (232 if is_server else 166)
    _click_hwnd(hwnd, desktop_x, t + 54)
    time.sleep(0.35)
    _close_desktop_subapp(hwnd)
    # IP Configuration is the 1st icon in top row of Desktop grid (center x~93)
    _click_hwnd(hwnd, l + 93, t + 135)
    time.sleep(0.8)


def _handle_host_cmd_shot(hwnd: int, commands: list[str], is_server: bool):
    l, t, r, b = _focus_and_rect(hwnd)
    desktop_x = l + (232 if is_server else 166)
    _click_hwnd(hwnd, desktop_x, t + 54)
    time.sleep(0.35)
    _close_desktop_subapp(hwnd)
    # Command Prompt is the 4th icon in top row of Desktop grid (center x~477)
    _click_hwnd(hwnd, l + 477, t + 135)
    time.sleep(0.5)
    # Click inside black Command Prompt pane
    _click_hwnd(hwnd, (l + r) // 2, (t + b) // 2)
    time.sleep(0.25)
    for cmd in commands:
        _send_line_hwnd(hwnd, cmd)
        low = cmd.strip().lower()
        if low.startswith(("ping", "tracert", "ipconfig /renew")):
            time.sleep(11.0)
        elif low.startswith("ssh"):
            time.sleep(1.5)
        else:
            time.sleep(0.8)


def _trim_dwm_frame(hwnd: int, img):
    """Remove invisible Windows 10/11 DWM border shadows (rendered black by PrintWindow) and titlebar overhang."""
    import win32gui

    l, t, r, b = win32gui.GetWindowRect(hwnd)
    pad_l = pad_t = pad_r = pad_b = 0

    try:
        ext = wintypes.RECT()
        hr = ctypes.windll.dwmapi.DwmGetWindowAttribute(hwnd, 9, ctypes.byref(ext), ctypes.sizeof(ext))
        if hr == 0:
            pad_l = max(0, ext.left - l)
            pad_t = max(0, ext.top - t)
            pad_r = max(0, r - ext.right)
            pad_b = max(0, b - ext.bottom)
    except Exception:
        pass

    # Fallback / safety scan on the captured image itself for pure-black outer DWM border strips
    w, h = img.size
    px = img.load()
    max_scan = min(16, w // 10, h // 10)
    bl = 0
    while bl < max_scan and sum(px[bl, h // 2][:3]) < 18:
        bl += 1
    br = 0
    while br < max_scan and sum(px[w - 1 - br, h // 2][:3]) < 18:
        br += 1
    bb = 0
    while bb < max_scan and sum(px[w // 2, h - 1 - bb][:3]) < 18:
        bb += 1
    bt = 0
    while bt < max_scan and sum(px[w // 2, bt][:3]) < 18:
        bt += 1

    pad_l = max(pad_l, bl)
    pad_r = max(pad_r, br)
    pad_b = max(pad_b, bb)
    pad_t = max(pad_t, bt)

    if w - pad_l - pad_r > 80 and h - pad_t - pad_b > 80:
        img = img.crop((pad_l, pad_t, w - pad_r, h - pad_b))
    return img, l + pad_l, t + pad_t


def _add_subtle_border(img, color=(190, 190, 190)):
    """Add a clean 1px light-gray frame around trimmed device windows."""
    from PIL import ImageOps
    return ImageOps.expand(img, border=1, fill=color)


def _autocrop_topology(img):
    """Tightly crop logical topology canvas around non-white devices/links with padding."""
    w, h = img.size
    # Exclude 24px right/bottom scrollbars
    scan_w = max(100, w - 24)
    scan_h = max(100, h - 24)
    min_x, min_y = scan_w, scan_h
    max_x, max_y = 0, 0
    px = img.load()
    for y in range(4, scan_h, 2):
        for x in range(4, scan_w, 2):
            r, g, b = px[x, y][:3]
            if r < 245 or g < 245 or b < 245:
                if x < min_x:
                    min_x = x
                if x > max_x:
                    max_x = x
                if y < min_y:
                    min_y = y
                if y > max_y:
                    max_y = y
    if max_x <= min_x or max_y <= min_y:
        return img
    pad = 50
    x1 = max(0, min_x - pad)
    y1 = max(0, min_y - pad)
    x2 = min(scan_w, max_x + pad)
    y2 = min(scan_h, max_y + pad)
    # Ensure minimum sensible dimensions
    if x2 - x1 < 600:
        cx = (x1 + x2) // 2
        x1 = max(0, cx - 300)
        x2 = min(scan_w, x1 + 600)
    if y2 - y1 < 320:
        cy = (y1 + y2) // 2
        y1 = max(0, cy - 160)
        y2 = min(scan_h, y1 + 320)
    return img.crop((x1, y1, x2, y2))


def capture_screenshots(
    pkt_path: Path,
    shots: list[dict[str, Any]],
    out_dir: Path,
    *,
    spec: dict | None = None,
    fast_forward: int = 12,
    wait_sec: int = 18,
) -> dict[str, Any]:
    """Launch live Packet Tracer 8.0, capture every planned shot, return manifest dict."""
    import win32con
    import win32gui

    _enable_dpi_awareness()
    exe = pt_live_verify.find_pt_exe()
    if not exe:
        return {"ok": False, "error": "Cisco Packet Tracer 8.x не найден на диске", "shots": []}

    pkt_path = Path(pkt_path).resolve()
    if not pkt_path.is_file():
        return {"ok": False, "error": f"Файл .pkt не найден: {pkt_path}", "shots": []}

    out_dir = Path(out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    full_dir = out_dir / "full"
    full_dir.mkdir(parents=True, exist_ok=True)

    dev_meta_map = extract_pkt_device_meta(pkt_path)
    creds_map = extract_credentials(spec)

    pt_live_verify._kill_pt()
    time.sleep(1.0)

    # Software Qt rendering ensures PC/Server Desktop sub-windows render cleanly in PrintWindow
    pt_env = os.environ.copy()
    pt_env["QT_OPENGL"] = "software"
    pt_env["QT_QUICK_BACKEND"] = "software"
    pt_env["QTWEBENGINE_CHROMIUM_FLAGS"] = "--disable-gpu --disable-gpu-compositing"

    proc = subprocess.Popen(
        [str(exe), str(pkt_path)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=pt_env,
    )
    t0 = time.time()
    main_hwnd = None
    main_title = ""
    error_popup = None

    try:
        while time.time() - t0 < wait_sec:
            for hwnd, title, _cls in pt_live_verify._enum_pt_windows():
                low = title.lower()
                if any(k in low for k in pt_live_verify.ERROR_KEYWORDS):
                    error_popup = title
                    break
                if "cisco packet tracer" in low and pkt_path.stem.lower() in low:
                    main_hwnd = hwnd
                    main_title = title
                elif "cisco packet tracer" in low and main_hwnd is None:
                    main_hwnd = hwnd
                    main_title = title
            if error_popup:
                break
            if main_hwnd and pkt_path.stem.lower() in main_title.lower() and (time.time() - t0) >= 5.5:
                break
            time.sleep(0.6)

        if error_popup:
            return {"ok": False, "error": f"Ошибка Packet Tracer: {error_popup}", "shots": []}
        if not main_hwnd:
            return {"ok": False, "error": "Окно Cisco Packet Tracer не открылось за отведённое время", "shots": []}

        # Re-read the active document main window after loading completes
        for hwnd, title, _cls in pt_live_verify._enum_pt_windows():
            low = title.lower()
            if "cisco packet tracer" in low and pkt_path.stem.lower() in low:
                main_hwnd = hwnd
                main_title = title
                break

        # Maximize and focus main PT window
        try:
            win32gui.ShowWindow(main_hwnd, win32con.SW_MAXIMIZE)
            win32gui.SetForegroundWindow(main_hwnd)
        except Exception:
            pass
        time.sleep(1.0)

        wl, wt, ww, wh, bar_bottom_win_y, client_ox = _find_logical_bar_bottom(main_hwnd)
        cx = wl + client_ox
        bar_bottom_screen_y = wt + bar_bottom_win_y

        # Fast-forward simulation time by clicking '>>' button so STP/EtherChannel/routing/DHCP converge
        for _ in range(max(0, fast_forward)):
            _click_hwnd(main_hwnd, wl + 144, wt + wh - 129)
            time.sleep(0.25)
        time.sleep(0.8)

        results: list[dict[str, Any]] = []
        base_hwnds = {h for h, _, _ in pt_live_verify._enum_pt_windows()}
        logged_in_devices: set[str] = set()

        for idx, shot in enumerate(shots, 1):
            shot_id = shot.get("id") or f"shot_{idx:02d}"
            stype = shot.get("type", "topology")
            dev_name = shot.get("device")
            png_path = out_dir / f"{idx:02d}_{shot_id}.png"
            full_png_path = full_dir / f"{idx:02d}_{shot_id}_full.png"
            rec = dict(shot)
            rec["index"] = idx
            rec["image_path"] = None
            rec["full_image_path"] = None
            rec["ok"] = False
            rec["error"] = None

            if stype == "topology":
                try:
                    win32gui.SetForegroundWindow(main_hwnd)
                except Exception:
                    pass
                time.sleep(0.4)
                full_img = _capture_window_image(main_hwnd)
                clean_full, _ml, _mt = _trim_dwm_frame(main_hwnd, full_img)
                clean_full.save(full_png_path)
                crop_box = (
                    client_ox,
                    bar_bottom_win_y,
                    max(client_ox + 200, ww - client_ox),
                    max(bar_bottom_win_y + 200, wh - 140),
                )
                img = _autocrop_topology(full_img.crop(crop_box))
                img.save(png_path)
                rec["image_path"] = str(png_path)
                rec["full_image_path"] = str(full_png_path)
                rec["ok"] = True
                results.append(rec)
                continue

            if not dev_name or dev_name not in dev_meta_map:
                rec["error"] = f"Устройство {dev_name!r} не найдено в .pkt"
                results.append(rec)
                continue

            dmeta = dev_meta_map[dev_name]
            dev_hwnd = _open_device_window(main_hwnd, dmeta, cx, bar_bottom_screen_y, base_hwnds)
            if not dev_hwnd:
                rec["error"] = f"Не удалось открыть окно устройства {dev_name}"
                results.append(rec)
                continue

            try:
                cmds = list(shot.get("commands") or [])
                if stype == "cli":
                    _handle_cli_shot(
                        dev_hwnd,
                        cmds,
                        creds_map.get(dev_name, {}),
                        skip_login=(dev_name in logged_in_devices),
                    )
                    logged_in_devices.add(dev_name)
                elif stype == "host_ip":
                    _handle_host_ip_shot(dev_hwnd, dmeta["is_server"])
                elif stype == "host_cmd":
                    _handle_host_cmd_shot(dev_hwnd, cmds, dmeta["is_server"])
                else:
                    rec["error"] = f"Неизвестный тип скриншота: {stype}"
                    results.append(rec)
                    continue

                time.sleep(0.35)
                raw_dev = _capture_window_image(dev_hwnd)
                if raw_dev.width > 100 and raw_dev.height > 100:
                    clean_dev, vis_l, vis_t = _trim_dwm_frame(dev_hwnd, raw_dev)
                    bordered_dev = _add_subtle_border(clean_dev)
                    bordered_dev.save(png_path)
                    rec["image_path"] = str(png_path)

                    # Save full-screen PT composite with the device window cleanly overlaid
                    try:
                        full_main, m_l, m_t = _trim_dwm_frame(main_hwnd, _capture_window_image(main_hwnd))
                        px = max(0, min(full_main.width - bordered_dev.width, vis_l - m_l - 1))
                        py = max(0, min(full_main.height - bordered_dev.height, vis_t - m_t - 1))
                        full_main.paste(bordered_dev, (px, py))
                        full_main.save(full_png_path)
                        rec["full_image_path"] = str(full_png_path)
                    except Exception:
                        pass

                    rec["ok"] = True
                else:
                    rec["error"] = "Некорректные размеры окна устройства"
            finally:
                _close_window(dev_hwnd)

            results.append(rec)

        manifest = {
            "ok": all(r["ok"] for r in results),
            "pkt_path": str(pkt_path),
            "window_title": main_title,
            "shots": results,
        }
        (out_dir / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
        return manifest
    finally:
        try:
            proc.terminate()
        except Exception:
            pass
        time.sleep(0.5)
        pt_live_verify._kill_pt()


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: python pt_screenshotter.py <file.pkt> <out_dir> [shots.json]")
        raise SystemExit(1)
    pkt = Path(sys.argv[1])
    out = Path(sys.argv[2])
    spec_data = None
    if len(sys.argv) >= 4:
        shots_cfg = json.loads(Path(sys.argv[3]).read_text(encoding="utf-8"))
        shot_list = shots_cfg if isinstance(shots_cfg, list) else shots_cfg.get("shots", [])
    else:
        import pkt_doctor
        diag = pkt_doctor.diagnose_pkt(pkt.read_bytes(), filename=pkt.name)
        spec_data = diag["ir"]
        shot_list = plan_shots(spec_data, diag["simulation"])
    res = capture_screenshots(pkt, shot_list, out, spec=spec_data)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    raise SystemExit(0 if res.get("ok") else 1)
