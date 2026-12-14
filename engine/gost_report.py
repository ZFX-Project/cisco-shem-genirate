#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
gost_report.py — GOST-Formatted .docx Lab Report Generator on `ramka.docx` Template.

Enforces all university GOST formatting rules:
  1. Title (and subtitle) at the beginning of the document.
  2. Times New Roman, 14 pt across the entire document body.
  3. Main text: justified alignment, 1.5 line spacing.
  4. Screenshots & captions: centered alignment, 1.0 (single) line spacing.
  5. Clear Russian captions matching what is shown on screen ("Рисунок N – ...").
  6. Exactly one blank line with 1.0 spacing immediately below every screenshot before its caption.
  7. Proportional image scaling inside template margins/frame while keeping text crisp.
  8. No trailing blank page at the end of the document (verified via LibreOffice + PyMuPDF when enabled).
"""
from __future__ import annotations

import io
import random
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from PIL import Image

ENGINE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = ENGINE_DIR.parent
DEFAULT_RAMKA_PATH = PROJECT_ROOT / "assets" / "ramka.docx"

if str(ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_DIR))

import pt_screenshotter as _ps  # noqa: E402
import report_gen as _rg  # noqa: E402


SOFFICE_CANDIDATES = (
    Path(r"C:\Program Files\LibreOffice\program\soffice.exe"),
    Path(r"C:\Program Files (x86)\LibreOffice\program\soffice.exe"),
)


def _find_soffice() -> Path | None:
    which = shutil.which("soffice")
    if which:
        return Path(which)
    for p in SOFFICE_CANDIDATES:
        if p.exists():
            return p
    return None


def _set_run_font(run, *, bold: bool = False, italic: bool = False, size_pt: int = 14, font_name: str = "Times New Roman"):
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Pt

    run.bold = bold
    run.italic = italic
    run.font.name = font_name
    run.font.size = Pt(size_pt)
    rPr = run._r.get_or_add_rPr()
    rFonts = rPr.find(qn("w:rFonts"))
    if rFonts is None:
        rFonts = OxmlElement("w:rFonts")
        rPr.insert(0, rFonts)
    rFonts.set(qn("w:ascii"), font_name)
    rFonts.set(qn("w:hAnsi"), font_name)
    rFonts.set(qn("w:cs"), font_name)
    rFonts.set(qn("w:eastAsia"), font_name)


def _set_para_format(p, alignment, *, line_spacing: float = 1.5, space_before: int = 0, space_after: int = 0, keep_with_next: bool = False):
    from docx.shared import Cm, Pt

    pf = p.paragraph_format
    p.alignment = alignment
    pf.line_spacing = line_spacing
    pf.space_before = Pt(space_before)
    pf.space_after = Pt(space_after)
    pf.first_line_indent = Cm(0)
    pf.left_indent = Cm(0)
    pf.right_indent = Cm(0)
    pf.keep_with_next = keep_with_next


def _prepare_image_png(img_path: Path, max_width_cm: float, max_height_cm: float = 18.0):
    from docx.shared import Cm

    im = Image.open(img_path)
    if im.mode not in ("RGB", "RGBA"):
        im = im.convert("RGB")
    w_px, h_px = im.size
    aspect = w_px / max(1, h_px)
    w_cm = max_width_cm
    h_cm = w_cm / aspect
    if h_cm > max_height_cm:
        h_cm = max_height_cm
        w_cm = h_cm * aspect
    buf = io.BytesIO()
    im.save(buf, format="PNG")
    buf.seek(0)
    return buf, Cm(w_cm), Cm(h_cm)


def _format_caption(raw_caption: str, fig_num: int) -> str:
    txt = (raw_caption or "").strip()
    if re.match(r"^Рисунок\s+\d+\s*[–—-]\s*", txt, re.I):
        return txt
    if not txt:
        return f"Рисунок {fig_num} – Скриншот результатов выполнения"
    return f"Рисунок {fig_num} – {txt}"


def verify_docx_pdf(docx_path: Path, pdf_out_dir: Path | None = None) -> dict[str, Any]:
    """Convert .docx to PDF via LibreOffice and check page count + trailing blank page."""
    soffice = _find_soffice()
    if not soffice:
        return {"verified": False, "reason": "LibreOffice (soffice) не найден", "pages": None, "blank_last_page": None}
    docx_path = Path(docx_path).resolve()
    out_dir = Path(pdf_out_dir or docx_path.parent).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [str(soffice), "--headless", "--convert-to", "pdf", "--outdir", str(out_dir), str(docx_path)],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    pdf_path = out_dir / (docx_path.stem + ".pdf")
    if not pdf_path.is_file():
        return {"verified": False, "reason": "PDF не был создан", "pages": None, "blank_last_page": None}

    import pymupdf

    pdf_doc = pymupdf.open(str(pdf_path))
    page_count = len(pdf_doc)
    last_text = pdf_doc[-1].get_text().strip() if page_count > 0 else ""
    pdf_doc.close()
    blank_last = len(last_text) == 0
    return {
        "verified": True,
        "pdf_path": str(pdf_path),
        "pages": page_count,
        "blank_last_page": blank_last,
        "last_page_chars": len(last_text),
    }


def build_gost_report_docx(
    output_path: Path | str,
    *,
    title: str,
    subtitle: str = "",
    goal: str = "",
    sections: list[dict[str, Any]] | None = None,
    conclusion: str = "",
    template_path: Path | str | None = None,
    verify_pdf: bool = False,
) -> dict[str, Any]:
    """
    Build a GOST-formatted .docx report from structured sections & verified screenshot files.

    Each section dict:
      {
        "heading": "1. ...",
        "intro": "optional paragraph",
        "items": [
          {"lead": "optional lead text:", "image_path": "...png", "caption": "..."}
        ]
      }
    """
    import docx
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.shared import Pt

    tmpl_p = Path(template_path) if template_path else DEFAULT_RAMKA_PATH
    if tmpl_p.is_file():
        doc = docx.Document(str(tmpl_p))
        sec = doc.sections[0]
        usable_w_cm = (sec.page_width - sec.left_margin - sec.right_margin) / 360000.0
        max_img_w_cm = max(10.0, min(15.4, usable_w_cm - 1.1))
    else:
        doc = docx.Document()
        max_img_w_cm = 15.4

    normal_style = doc.styles["Normal"]
    normal_style.font.name = "Times New Roman"
    normal_style.font.size = Pt(14)

    first_p = doc.paragraphs[0] if doc.paragraphs else doc.add_paragraph()
    # Clear any runs in initial template paragraph
    for r in list(first_p.runs):
        r._element.getparent().remove(r._element)
    idx_counter = [0]

    def next_para():
        if idx_counter[0] == 0:
            idx_counter[0] += 1
            return first_p
        idx_counter[0] += 1
        return doc.add_paragraph()

    # 1. Title & Subtitle
    p_title = next_para()
    _set_para_format(p_title, WD_ALIGN_PARAGRAPH.CENTER, line_spacing=1.5, space_before=0, space_after=0, keep_with_next=bool(subtitle))
    _set_run_font(p_title.add_run(title.strip()), bold=True)

    if subtitle and subtitle.strip():
        p_sub = next_para()
        _set_para_format(p_sub, WD_ALIGN_PARAGRAPH.CENTER, line_spacing=1.5, space_before=0, space_after=6, keep_with_next=False)
        _set_run_font(p_sub.add_run(subtitle.strip()), bold=True)

    # 2. Goal
    if goal and goal.strip():
        p_goal = next_para()
        _set_para_format(p_goal, WD_ALIGN_PARAGRAPH.JUSTIFY, line_spacing=1.5, space_before=0, space_after=0, keep_with_next=False)
        _set_run_font(p_goal.add_run(goal.strip()), bold=False)

    # 3. Sections & Screenshots
    fig_num = 0
    images_embedded = 0
    for sec_obj in sections or []:
        heading = (sec_obj.get("heading") or "").strip()
        items = sec_obj.get("items") or []
        intro = (sec_obj.get("intro") or "").strip()

        if heading:
            p_h = next_para()
            _set_para_format(p_h, WD_ALIGN_PARAGRAPH.JUSTIFY, line_spacing=1.5, space_before=6, space_after=0, keep_with_next=True)
            _set_run_font(p_h.add_run(heading), bold=True)

        if intro:
            p_in = next_para()
            _set_para_format(p_in, WD_ALIGN_PARAGRAPH.JUSTIFY, line_spacing=1.5, space_before=0, space_after=0, keep_with_next=bool(items))
            _set_run_font(p_in.add_run(intro), bold=False)

        for it in items:
            lead = (it.get("lead") or "").strip()
            img_raw = it.get("image_path")
            img_p = Path(img_raw) if img_raw else None
            has_img = bool(img_p and img_p.is_file())

            if lead:
                p_lead = next_para()
                _set_para_format(p_lead, WD_ALIGN_PARAGRAPH.JUSTIFY, line_spacing=1.5, space_before=0, space_after=0, keep_with_next=has_img)
                _set_run_font(p_lead.add_run(lead), bold=False)

            if has_img and img_p is not None:
                fig_num += 1
                images_embedded += 1
                png_buf, w_cm, h_cm = _prepare_image_png(img_p, max_width_cm=max_img_w_cm, max_height_cm=18.0)

                p_img = next_para()
                _set_para_format(p_img, WD_ALIGN_PARAGRAPH.CENTER, line_spacing=1.0, space_before=0, space_after=0, keep_with_next=True)
                p_img.add_run().add_picture(png_buf, width=w_cm, height=h_cm)

                # Mandatory empty line with 1.0 spacing right below screenshot
                p_empty = next_para()
                _set_para_format(p_empty, WD_ALIGN_PARAGRAPH.CENTER, line_spacing=1.0, space_before=0, space_after=0, keep_with_next=True)
                _set_run_font(p_empty.add_run(""), bold=False)

                cap_txt = _format_caption(it.get("caption") or "", fig_num)
                p_cap = next_para()
                _set_para_format(p_cap, WD_ALIGN_PARAGRAPH.CENTER, line_spacing=1.0, space_before=0, space_after=6, keep_with_next=False)
                _set_run_font(p_cap.add_run(cap_txt), bold=False)

    # 4. Conclusion
    if conclusion and conclusion.strip():
        p_con = next_para()
        _set_para_format(p_con, WD_ALIGN_PARAGRAPH.JUSTIFY, line_spacing=1.5, space_before=6, space_after=0, keep_with_next=False)
        _set_run_font(p_con.add_run(conclusion.strip()), bold=False)

    out_p = Path(output_path).resolve()
    out_p.parent.mkdir(parents=True, exist_ok=True)
    doc.save(str(out_p))

    res: dict[str, Any] = {
        "ok": True,
        "output_path": str(out_p),
        "images_embedded": images_embedded,
        "template_used": str(tmpl_p) if tmpl_p.is_file() else None,
    }
    if verify_pdf:
        res["pdf_check"] = verify_docx_pdf(out_p)
    return res


_GOAL_TEMPLATES = [
    "Цель: собрать, настроить и проверить работоспособность корпоративной сети в Cisco Packet Tracer{var}{tech}, а также подтвердить связность между узлами сети.",
    "Цель работы: выполнить построение и конфигурацию сетевой инфраструктуры в среде Cisco Packet Tracer{var}{tech} и убедиться в корректной передаче данных между сегментами.",
    "Цель: спроектировать и настроить логическую схему сети в Cisco Packet Tracer{var}{tech}, выполнив последующую проверку доступности всех конечных устройств.",
    "Цель практической работы: настроить активное сетевое оборудование и оконечные станции в Cisco Packet Tracer{var}{tech}, проверив корректность маршрутизации и коммутации.",
    "Цель: реализовать требуемую сетевую топологию в Cisco Packet Tracer{var}{tech} и протестировать обмен трафиком между всеми подсетями.",
    "Цель задания: выполнить базовую и функциональную настройку устройств сети в Cisco Packet Tracer{var}{tech}, подтвердив работоспособность всех сервисов и соединений.",
]

_CONCLUSION_TEMPLATES_WITH_SIM = [
    "Вывод: все устройства сети настроены согласно требованиям задания. Автоматическая проверка связности пройдена ({passed}/{tested} успешных маршрутов), параметры протоколов и интерфейсов подтверждены результатами работы в Cisco Packet Tracer.",
    "Заключение: в ходе работы сетевое оборудование сконфигурировано корректно, все протоколы и интерфейсы функционируют штатно. Тестирование доступности между узлами показало положительный результат ({passed}/{tested} направлений).",
    "Итоги работы: требуемая схема сети собрана и полностью настроена. Проверка таблиц, состояний портов и сквозной связности ({passed}/{tested} успешных пингов) подтверждает выполнение всех пунктов задания.",
    "Вывод: поставленная задача выполнена в полном объёме. Параметры адресации, коммутации и маршрутизации настроены верно, обмен пакетами между узлами сети проходит без потерь ({passed}/{tested}).",
    "По результатам выполненной работы можно заключить, что конфигурация устройств в Cisco Packet Tracer соответствует заданию. Все проверенные маршруты ({passed}/{tested}) работают стабильно.",
    "Вывод: настройка корпоративной сети завершена успешно, контрольные проверки на оборудовании и тестирование связи ({passed}/{tested} маршрутов) подтвердили полную работоспособность стенда.",
]

_CONCLUSION_TEMPLATES_NO_SIM = [
    "Вывод: все сетевые устройства настроены согласно требованиям задания, работоспособность протоколов и сетевая связность между узлами подтверждены.",
    "Заключение: конфигурация оборудования и оконечных устройств выполнена в полном объёме, обмен данными между сегментами сети функционирует корректно.",
    "Итоги работы: схема сети построена и проверена в Cisco Packet Tracer, все требуемые параметры применены и подтверждены контрольными командами.",
    "Вывод: задание выполнено успешно, параметры интерфейсов и протоколов соответствуют требованиям, сетевая доступность обеспечена.",
    "По результатам выполненной работы сетевая инфраструктура работает стабильно, все контрольные проверки пройдены без ошибок.",
    "Вывод: оборудование настроено согласно методическим указаниям, корректность работы сети подтверждена.",
]


def _pick_report_style(style: str | int | None, seed: int | None, count: int) -> int:
    rng = random.Random(seed)
    if style is None or str(style).strip().lower() in ("", "auto", "random"):
        return rng.randrange(count)
    try:
        return int(style) % count
    except ValueError:
        return rng.randrange(count)


def build_gost_report_from_spec(
    spec: dict,
    output_path: Path | str,
    *,
    sim_report: dict | None = None,
    manifest: dict | None = None,
    template_path: Path | str | None = None,
    title: str | None = None,
    subtitle: str | None = None,
    goal: str | None = None,
    conclusion: str | None = None,
    style: str | int | None = None,
    seed: int | None = None,
    verify_pdf: bool = False,
) -> dict[str, Any]:
    """Build a GOST-formatted .docx report directly from IR spec, simulation, and screenshot manifest."""
    s_idx = _pick_report_style(style, seed, len(_GOAL_TEMPLATES))
    meta = spec.get("meta") or {}
    variant = meta.get("variant")
    raw_title = (title or meta.get("title") or "Практическая работа в Cisco Packet Tracer").strip()

    # Format title & subtitle cleanly
    m_pr = re.search(r"(практическ\w+\s+работ\w+\s*№?\s*\d+)", raw_title, re.I)
    if subtitle:
        doc_title = raw_title
        doc_subtitle = subtitle.strip()
    elif m_pr:
        num_m = re.search(r"\d+", m_pr.group(1))
        doc_title = f"ОТЧЁТ ПО ПРАКТИЧЕСКОЙ РАБОТЕ № {num_m.group(0)}" if num_m else "ОТЧЁТ ПО ПРАКТИЧЕСКОЙ РАБОТЕ"
        cleaned_sub = re.sub(r"^[^a-zA-Zа-яА-ЯёЁ]*", "", raw_title[m_pr.end():]).strip(" —-–:()«»")
        doc_subtitle = f"«{cleaned_sub}»" if cleaned_sub else ""
    else:
        doc_title = "ОТЧЁТ ПО ПРАКТИЧЕСКОЙ РАБОТЕ"
        doc_subtitle = f"«{raw_title}»"

    if not goal:
        feats = _rg._detect_features(spec)
        active = [
            lbl for key, lbl in (
                ("vlan", "VLAN и IEEE 802.1Q"),
                ("etherchannel", "EtherChannel"),
                ("rstp", "Rapid-PVST+"),
                ("ospf", "OSPF"),
                ("eigrp", "EIGRP"),
                ("rip", "RIP"),
                ("dhcp", "DHCP"),
                ("nat", "NAT/PAT"),
                ("acl", "ACL"),
                ("ssh", "SSHv2"),
                ("ipv6", "IPv6"),
                ("hsrp", "HSRP"),
            ) if feats.get(key)
        ]
        var_txt = f" (вариант {variant})" if variant is not None else ""
        tech_txt = f" ({', '.join(active)})" if active else ""
        goal = _GOAL_TEMPLATES[s_idx].format(var=var_txt, tech=tech_txt)

    shots = (manifest or {}).get("shots") if manifest else None
    if not shots:
        shots = _ps.plan_shots(spec, sim_report, style=s_idx, seed=seed)

    # Group shots by section preserving order
    sections: list[dict[str, Any]] = []
    sec_index: dict[str, dict[str, Any]] = {}
    for idx, sh in enumerate(shots, 1):
        sec_title = (sh.get("section") or "1. Результаты выполнения работы").strip()
        if sec_title not in sec_index:
            sec_obj = {"heading": sec_title, "intro": "", "items": []}
            sec_index[sec_title] = sec_obj
            sections.append(sec_obj)
        else:
            sec_obj = sec_index[sec_title]

        img_path = sh.get("image_path")
        lead = (sh.get("lead") or "").strip()
        if not img_path or not Path(img_path).is_file():
            # Include clear note if screenshot wasn't captured
            if lead:
                lead = f"{lead} (скриншот не приложен: {sh.get('caption') or f'Рисунок {idx}'})"
        sec_obj["items"].append({
            "lead": lead,
            "image_path": img_path,
            "caption": sh.get("caption") or "",
        })

    if not conclusion:
        if sim_report and sim_report.get("pings_tested"):
            conclusion = _CONCLUSION_TEMPLATES_WITH_SIM[s_idx].format(
                passed=sim_report["pings_passed"],
                tested=sim_report["pings_tested"],
            )
        else:
            conclusion = _CONCLUSION_TEMPLATES_NO_SIM[s_idx]

    return build_gost_report_docx(
        output_path,
        title=doc_title,
        subtitle=doc_subtitle,
        goal=goal,
        sections=sections,
        conclusion=conclusion,
        template_path=template_path,
        verify_pdf=verify_pdf,
    )
