#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
manual_parser.py — Zero-API Методичка / Assignment Parser (PDF, DOCX, TXT, MD, Images).

Locally parses any Cisco lab manual without external API calls:
  - PDF text + structured tables (PyMuPDF / pymupdf4llm)
  - DOCX paragraphs + tables (python-docx)
  - Images / scanned screenshots (RapidOCR ONNX offline OCR)
  - Extracts lab title, detected Cisco protocols, devices, subnets, and variant formulas
  - Generates a ready-to-use Master Prompt (with exact donor inventory & PT 8.0 rules)
    for any AI agent (Antigravity, Claude Code, Cursor, ChatGPT/Claude web UI).
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

PROTOCOL_PATTERNS = {
    "VLAN / 802.1Q": r"\b(vlan|802\.1q|dot1q|trunk|транк)\b",
    "EtherChannel (LACP/PAgP)": r"\b(etherchannel|port-channel|lacp|pagp|channel-group|агрегирован)\b",
    "STP / RSTP": r"\b(rstp|stp|rapid-pvst|spanning-tree|portfast|bpduguard|root guard)\b",
    "OSPF": r"\b(ospf|ospfv3|area\s+0)\b",
    "EIGRP": r"\b(eigrp)\b",
    "RIP": r"\b(ripv2|router\s+rip|\brip\b)\b",
    "Static Routing": r"\b(ip\s+route|статическ\w*\s+маршрут)\b",
    "DHCP": r"\b(dhcp|ip\s+helper-address)\b",
    "NAT / PAT": r"\b(nat|pat|overload|трансляц\w*\s+адрес)\b",
    "ACL": r"\b(acl|access-list|спис\w*\s+доступа)\b",
    "SSHv2 / AAA": r"\b(ssh|aaa|crypto\s+key|transport\s+input)\b",
    "IPv6 / SLAAC": r"\b(ipv6|slaac|unicast-routing)\b",
    "HSRP": r"\b(hsrp|standby\s+\d+)\b",
    "L3 Switching (SVI)": r"\b(3560|3650|svi|ip\s+routing|multilayer)\b",
    "DNS / HTTP / Services": r"\b(dns|http|web-сервер|веб-сервер)\b",
    "Wi-Fi / Wireless": r"\b(wi-?fi|ssid|access\s*point|точк\w*\s+доступа|беспроводн)\b",
}

DEVICE_PATTERNS = {
    "ISR4331": r"\b(isr\s*4331|4331)\b",
    "ISR4321": r"\b(isr\s*4321|4321)\b",
    "2911": r"\b2911\b",
    "1941": r"\b1941\b",
    "2960-24TT": r"\b2960\b",
    "3560-24PS": r"\b3560\b",
    "3650-24PS": r"\b3650\b",
    "ASA 5506-X": r"\b(asa|5506|5505)\b",
}


def extract_pdf(data: bytes) -> dict:
    import pymupdf

    doc = pymupdf.open(stream=data, filetype="pdf")
    pages_text: list[str] = []
    tables_md: list[str] = []

    for idx, page in enumerate(doc, 1):
        txt = page.get_text("text") or ""
        pages_text.append(f"--- Страница {idx} ---\n{txt.strip()}")
        try:
            tabs = page.find_tables()
            for t in tabs.tables:
                rows = t.extract()
                if rows and len(rows) >= 2:
                    md = _rows_to_markdown(rows)
                    if md:
                        tables_md.append(f"[Таблица со стр. {idx}]\n{md}")
        except Exception:
            pass

    full_text = "\n\n".join(pages_text).strip()
    # If PDF is scanned (very little text), try OCR on rendered pages
    if len(full_text) < 120 and len(doc) <= 15:
        ocr_chunks = []
        for idx, page in enumerate(doc, 1):
            pix = page.get_pixmap(dpi=180)
            ocr_txt = _ocr_image_bytes(pix.tobytes("png"))
            if ocr_txt:
                ocr_chunks.append(f"--- Страница {idx} (OCR) ---\n{ocr_txt}")
        if ocr_chunks:
            full_text = "\n\n".join(ocr_chunks)

    return {"text": full_text, "tables": tables_md, "pages": len(doc)}


def extract_docx(data: bytes) -> dict:
    import io
    import docx

    doc = docx.Document(io.BytesIO(data))
    parts: list[str] = []
    tables_md: list[str] = []

    for p in doc.paragraphs:
        t = p.text.strip()
        if t:
            parts.append(t)

    for idx, tbl in enumerate(doc.tables, 1):
        rows = [[cell.text.strip().replace("\n", " ") for cell in row.cells] for row in tbl.rows]
        md = _rows_to_markdown(rows)
        if md:
            tables_md.append(f"[Таблица {idx}]\n{md}")
            parts.append("\n" + md + "\n")

    return {"text": "\n".join(parts), "tables": tables_md, "pages": 1}


def _ocr_image_bytes(data: bytes) -> str:
    try:
        from rapidocr_onnxruntime import RapidOCR
        import numpy as np
        import cv2

        arr = np.frombuffer(data, dtype=np.uint8)
        img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
        if img is None:
            return ""
        ocr = RapidOCR()
        result, _ = ocr(img)
        if not result:
            return ""
        return "\n".join(item[1] for item in result if len(item) >= 2 and item[1])
    except Exception:
        return ""


def _rows_to_markdown(rows: list[list]) -> str:
    clean = [[(c or "").strip().replace("\n", " ") for c in r] for r in rows if any((c or "").strip() for c in r)]
    if not clean:
        return ""
    ncols = max(len(r) for r in clean)
    padded = [r + [""] * (ncols - len(r)) for r in clean]
    header = "| " + " | ".join(padded[0]) + " |"
    sep = "| " + " | ".join(["---"] * ncols) + " |"
    body = ["| " + " | ".join(r) + " |" for r in padded[1:]]
    return "\n".join([header, sep] + body)


def parse_file(filename: str, data: bytes, variant: int | None = None) -> dict:
    """Parse any uploaded manual file (.pdf, .docx, .txt, .md, .png, .jpg) locally."""
    ext = Path(filename).suffix.lower()
    if ext == ".pdf":
        raw = extract_pdf(data)
    elif ext == ".docx":
        raw = extract_docx(data)
    elif ext in (".png", ".jpg", ".jpeg", ".webp", ".bmp"):
        raw = {"text": _ocr_image_bytes(data), "tables": [], "pages": 1}
    else:
        raw = {"text": data.decode("utf-8", errors="replace"), "tables": [], "pages": 1}

    return analyze_text(raw["text"], filename=filename, tables=raw["tables"], pages=raw["pages"], variant=variant)


def analyze_text(text: str, *, filename: str = "task.txt", tables: list[str] | None = None,
                 pages: int = 1, variant: int | None = None) -> dict:
    """Extract protocols, models, subnets, title, and build a Zero-API Master Prompt."""
    tables = tables or []
    protocols = [name for name, pat in PROTOCOL_PATTERNS.items() if re.search(pat, text, re.I)]
    models = [name for name, pat in DEVICE_PATTERNS.items() if re.search(pat, text, re.I)]
    subnets = sorted(set(re.findall(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?:/\d{1,2})?\b", text)))[:40]
    vlans = sorted(set(int(m) for m in re.findall(r"\bvlan\s*(\d{1,4})\b", text, re.I) if 1 <= int(m) <= 4094))

    # Guess title from first non-empty line
    title = filename
    for ln in text.splitlines():
        s = ln.strip()
        if s and not s.startswith("---"):
            title = s[:120]
            break

    # Variant hint detection (X, N, <вариант>)
    variant_hints = []
    if variant is not None:
        variant_hints.append(f"Указан вариант N = {variant}")
        if re.search(r"192\.168\.[XN]\.", text, re.I):
            variant_hints.append(f"Шаблон 192.168.X.0 → 192.168.{variant}.0")
        if re.search(r"192\.168\.100\s*\+\s*[XN]", text, re.I):
            variant_hints.append(f"Шаблон 192.168.(100+X).0 → 192.168.{100 + variant}.0")

    prompt = build_master_prompt(text, variant=variant, protocols=protocols, tables=tables)

    return {
        "filename": filename,
        "title": title,
        "pages": pages,
        "chars": len(text),
        "text": text,
        "tables": tables,
        "protocols": protocols,
        "models_mentioned": models,
        "subnets_found": subnets,
        "vlans_found": vlans,
        "variant": variant,
        "variant_hints": variant_hints,
        "master_prompt": prompt,
    }


def build_master_prompt(manual_text: str, *, variant: int | None = None,
                        protocols: list[str] | None = None,
                        tables: list[str] | None = None) -> str:
    """Build a self-contained Zero-API Master Prompt for any AI chat or coding agent."""
    var_block = (
        f"\nИНДИВИДУАЛЬНЫЙ ВАРИАНТ: N = {variant}. Подставь {variant} во все формулы адресации/VLAN/имён из методички!\n"
        if variant is not None
        else ""
    )
    proto_line = f"Обнаруженные темы/протоколы: {', '.join(protocols)}\n" if protocols else ""
    extra_tables = ("\n\nИЗВЛЕЧЁННЫЕ ТАБЛИЦЫ:\n" + "\n\n".join(tables[:5])) if tables else ""

    return f"""Ты — ведущий сетевой инженер Cisco (CCNP). Спроектируй полную рабочую лабораторную работу для Cisco Packet Tracer 8.0 строго по заданию ниже и верни ТОЛЬКО валидный JSON (формат Cisco Lab Studio IR, без markdown-обёртки вокруг или внутри одного ```json блока).
{var_block}{proto_line}
ФОРМАТ ОТВЕТА (IR JSON):
{{
  "meta": {{"title": "Название работы", "variant": {variant if variant is not None else "null"}}},
  "devices": [
    {{
      "name": "R1",
      "model": "ISR4331",
      "config": [
        "hostname R1",
        "interface GigabitEthernet0/0/0",
        " ip address 192.168.10.1 255.255.255.0",
        " no shutdown"
      ]
    }},
    {{
      "name": "SW1",
      "model": "2960-24TT",
      "vlans": [{{"id": 10, "name": "LAN"}}],
      "config": ["hostname SW1", "spanning-tree mode rapid-pvst", "..."]
    }},
    {{
      "name": "PC1",
      "model": "PC-PT",
      "ip": "192.168.10.10",
      "mask": "255.255.255.0",
      "gateway": "192.168.10.1",
      "dns": "192.168.10.1",
      "ipv6_auto": false
    }}
  ],
  "links": [
    {{"from": "R1", "from_port": "GigabitEthernet0/0/0", "to": "SW1", "to_port": "GigabitEthernet0/1"}}
  ]
}}

ДОСТУПНЫЕ МОДЕЛИ И ИХ ТОЧНЫЕ ПОРТЫ (donor.pkt):
- ISR4331: GigabitEthernet0/0/0, GigabitEthernet0/0/1, GigabitEthernet0/0/2
- ISR4321: GigabitEthernet0/0/0, GigabitEthernet0/0/1
- 2911: GigabitEthernet0/0, GigabitEthernet0/1, GigabitEthernet0/2
- 1941: GigabitEthernet0/0, GigabitEthernet0/1
- 2960-24TT: FastEthernet0/1..FastEthernet0/24, GigabitEthernet0/1, GigabitEthernet0/2
- 3560-24PS (L3 switch): FastEthernet0/1..FastEthernet0/24, GigabitEthernet0/1, GigabitEthernet0/2
- PC-PT / Laptop-PT / Server-PT / Printer-PT: FastEthernet0
- AccessPoint-PT: Port 0 (подключать обычным кабелем к свитчу; Wi-Fi клиенты Smartphone-PT без линка, через "ssid")
- Cloud-PT: Ethernet6 (медный порт)

ОБЯЗАТЕЛЬНЫЕ ПРАВИЛА PACKET TRACER 8.0:
1. На 2960-24TT НЕ используй `aaa new-model` — используй `username admin privilege 15 secret cisco` + `login local` на vty/con.
2. На маршрутизаторах с сабинтерфейсами обязательно добавляй родительский интерфейс с `no shutdown`.
3. На L3-коммутаторах 3560-24PS обязательно включай `ip routing`, если есть маршрутизация между VLAN/подсетями.
4. На Port-channel не пиши `switchport mode trunk`, если на физических портах задано `switchport mode dynamic`.
5. Для IPv6 маршрутизации пиши `ipv6 unicast-routing`; для SLAAC на ПК указывай `"ipv6_auto": true`.
6. Для DHCP-клиентов ставь `"dhcp": true` и не задавай статический `ip`.
7. Для всех хостов в подсетях проверяй, что шлюз совпадает с IP интерфейса роутера/SVI.
8. Все команды `config` — чистый Cisco IOS без приглашений `Router(config)#`.

ТЕКСТ ЗАДАНИЯ / МЕТОДИЧКИ:
{manual_text[:18000]}{extra_tables}
"""
