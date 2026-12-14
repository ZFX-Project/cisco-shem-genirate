#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
cli.py — Unified Zero-API CLI for cisco-shem-v2.

Examples:
  python cli.py parse manual.pdf -v 18      # Parse PDF/DOCX/image manual & print summary/prompt
  python cli.py blueprint ospf_multi -v 18 -o out/ospf_v18.pkt --report docx
  python cli.py build spec.json -o out/lab.pkt --autofix --report docx
  python cli.py doctor broken.pkt --fix -o fixed.pkt
  python cli.py simulate lab.pkt --trace PC1 SRV1
  python cli.py report-v2 out/lab.pkt --spec spec.json --shots shots.json -o report.docx --verify-pdf
"""
from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "engine"))

import autofix as _af  # noqa: E402
import autolayout as _al  # noqa: E402
import gost_report as _gost  # noqa: E402
import manual_parser as _mp  # noqa: E402
import pkt_doctor as _doc  # noqa: E402
import pt_build  # noqa: E402
import pt_screenshotter as _ps  # noqa: E402
import report_gen as _rep  # noqa: E402
import simulator as _sim  # noqa: E402
import validate as _v  # noqa: E402
from blueprints import catalog as bp_catalog  # noqa: E402


def cmd_parse(args):
    p = Path(args.file)
    res = _mp.parse_file(p.name, p.read_bytes(), variant=args.variant)
    if args.prompt_out:
        Path(args.prompt_out).write_text(res["master_prompt"], encoding="utf-8")
        print(f"Master Prompt сохранён в {args.prompt_out}")
    print(f"Файл: {res['filename']} | Страниц: {res['pages']} | Символов: {res['chars']}")
    print(f"Протоколы: {', '.join(res['protocols']) or '—'}")
    print(f"Модели: {', '.join(res['models_mentioned']) or '—'}")
    print(f"VLAN: {res['vlans_found']}")
    print(f"Подсети ({len(res['subnets_found'])}): {', '.join(res['subnets_found'][:12])}")
    return 0


def _apply_build_visual_and_layout_flags(ir: dict, args):
    if getattr(args, "human_layout", False):
        notes = _al.apply_human_jitter(ir, seed=getattr(args, "layout_seed", None))
        for n in notes:
            print(f"  [human-layout] {n}")
    if getattr(args, "vlan_blocks", False):
        ir.setdefault("visual", {})["vlan_blocks"] = True


def cmd_blueprint(args):
    if args.name == "list":
        for b in bp_catalog.list_blueprints():
            print(f"  {b['id']:18s} | {b['difficulty']:12s} | {b['name']}")
        return 0
    ir = bp_catalog.generate_blueprint(args.name, args.variant)
    ir, _ = _af.autofix_spec(ir, apply_autolayout=False)
    _apply_build_visual_and_layout_flags(ir, args)
    pkt = pt_build.build_pkt_bytes(ir)
    out = Path(args.output or (ROOT / "out" / f"{args.name}_v{args.variant}.pkt"))
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(pkt)
    sim = _sim.NetworkSimulator.from_pkt(pkt).full_report()
    print(f"Собрано {out} ({len(pkt)} байт) | Пинги: {sim['pings_passed']}/{sim['pings_tested']} | OK={sim['ok']}")
    if args.report:
        _write_report(
            ir, sim, out, args.report,
            variant=args.variant,
            template=getattr(args, "template", None),
            auto_screenshots=getattr(args, "auto_screenshots", False),
            shots_file=getattr(args, "shots", None),
            report_style=getattr(args, "report_style", "auto"),
            verify_pdf=getattr(args, "verify_pdf", False),
        )
    return 0 if sim["ok"] else 1


def _load_shots_config(shots_file: str | None) -> tuple[list[dict] | None, dict]:
    if not shots_file:
        return None, {}
    raw = json.loads(Path(shots_file).read_text(encoding="utf-8"))
    if isinstance(raw, list):
        return raw, {}
    meta = {k: raw[k] for k in ("title", "subtitle", "goal", "conclusion") if k in raw}
    return raw.get("shots"), meta


def _resolve_report_style(report_style: str | int | None) -> int:
    if report_style is None or str(report_style).strip().lower() in ("", "auto", "random"):
        return random.randrange(6)
    try:
        return int(report_style) % 6
    except ValueError:
        return random.randrange(6)


def _write_report(
    ir: dict,
    sim: dict,
    pkt_path: Path,
    fmt: str,
    variant: int | None = None,
    template: str | None = None,
    auto_screenshots: bool = False,
    shots_file: str | None = None,
    report_style: str | int | None = "auto",
    verify_pdf: bool = False,
):
    if fmt == "gost-docx":
        rep_path = pkt_path.with_name(pkt_path.stem + "_отчет.docx")
        style_idx = _resolve_report_style(report_style)
        shot_list, shot_meta = _load_shots_config(shots_file)
        if shot_list is None:
            shot_list = _ps.plan_shots(ir, sim, style=style_idx)
        manifest = None
        if auto_screenshots:
            shots_dir = pkt_path.parent / f"{pkt_path.stem}_screenshots"
            manifest = _ps.capture_screenshots(pkt_path, shot_list, shots_dir, spec=ir)
            print(f"Скриншоты: {sum(1 for s in manifest.get('shots', []) if s.get('ok'))}/{len(shot_list)} в {shots_dir}")
        else:
            manifest = {"shots": shot_list}
        res = _gost.build_gost_report_from_spec(
            ir,
            rep_path,
            sim_report=sim,
            manifest=manifest,
            template_path=template,
            title=shot_meta.get("title"),
            subtitle=shot_meta.get("subtitle"),
            goal=shot_meta.get("goal"),
            conclusion=shot_meta.get("conclusion"),
            style=style_idx,
            verify_pdf=verify_pdf,
        )
        print(f"Отчёт ГОСТ сохранён: {rep_path} (рисунков: {res['images_embedded']})")
        if res.get("pdf_check"):
            pc = res["pdf_check"]
            print(f"PDF проверка: verified={pc.get('verified')}, pages={pc.get('pages')}, blank_last_page={pc.get('blank_last_page')}")
        return

    rep_path = pkt_path.with_suffix("." + fmt)
    if fmt == "docx":
        rep_path.write_bytes(_rep.generate_docx_bytes(ir, sim_report=sim, variant=variant, pkt_filename=pkt_path.name))
    elif fmt == "html":
        rep_path.write_text(_rep.generate_html(ir, sim_report=sim, variant=variant, pkt_filename=pkt_path.name), encoding="utf-8")
    else:
        rep_path.write_text(_rep.generate_markdown(ir, sim_report=sim, variant=variant, pkt_filename=pkt_path.name), encoding="utf-8")
    print(f"Отчёт сохранён: {rep_path}")


def cmd_build(args):
    ir = json.loads(Path(args.spec).read_text(encoding="utf-8"))
    if args.autofix:
        ir, fixes = _af.autofix_spec(ir)
        for f in fixes:
            print(f"  [autofix] {f['device']}: {f['message']}")
    elif _al.needs_layout(ir):
        _al.apply_layout(ir)

    dp = pt_build.DEFAULT_DONOR_PKT if pt_build.DEFAULT_DONOR_PKT.exists() else pt_build.FALLBACK_DONOR_XML
    reg = _v.load_registry(None)
    di, dports = _v.donor_device_index([dp])
    problems = _v.validate_spec(ir, reg, di, dports)
    errors = [p for p in problems if p["severity"] == "error"]
    for p in problems:
        print(f"  [{p['severity'].upper()}] {p['device']}: {p['message']}")
    if errors and not args.force:
        print(f"ОШИБКА: {len(errors)} критических ошибок (добавьте --autofix или --force)")
        return 1

    _apply_build_visual_and_layout_flags(ir, args)
    pkt = pt_build.build_pkt_bytes(ir)
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(pkt)
    sim = _sim.NetworkSimulator.from_pkt(pkt).full_report()
    print(f"Собрано {out} ({len(pkt)} байт) | Пинги: {sim['pings_passed']}/{sim['pings_tested']} | OK={sim['ok']}")
    for pr in sim["problems"]:
        print(f"  [SIM] {pr}")
    if args.report:
        _write_report(
            ir, sim, out, args.report,
            template=getattr(args, "template", None),
            auto_screenshots=getattr(args, "auto_screenshots", False),
            shots_file=getattr(args, "shots", None),
            report_style=getattr(args, "report_style", "auto"),
            verify_pdf=getattr(args, "verify_pdf", False),
        )
    return 0 if sim["ok"] else 1


def cmd_doctor(args):
    p = Path(args.pkt)
    diag = _doc.diagnose_pkt(p.read_bytes(), filename=p.name)
    s = diag["summary"]
    print(f"=== Доктор: {p.name} ===")
    print(f"Устройств: {s['devices']} | Линков: {s['links']} | Ошибок вал.: {s['val_errors']} | Пинги: {s['pings']} | Доступно автофиксов: {s['fixable_count']}")
    ir = diag["ir"]
    if args.old_variant is not None and args.new_variant is not None:
        ir, ch = _doc.shift_variant(ir, args.old_variant, args.new_variant)
        for c in ch:
            print(" ", c)
    if args.fix or args.output:
        ir, fixes = _af.autofix_spec(ir, apply_autolayout=args.relayout)
        for f in fixes:
            print(f"  [fix] {f['device']}: {f['message']}")
        out = Path(args.output or p.with_name(p.stem + "_fixed.pkt"))
        pkt = pt_build.build_pkt_bytes(ir)
        out.write_bytes(pkt)
        sim = _sim.NetworkSimulator.from_pkt(pkt).full_report()
        print(f"Сохранено: {out} | Пинги после фикса: {sim['pings_passed']}/{sim['pings_tested']} | OK={sim['ok']}")
    return 0


def cmd_simulate(args):
    p = Path(args.target)
    sim = _sim.NetworkSimulator.from_ir(json.loads(p.read_text(encoding="utf-8"))) if p.suffix.lower() == ".json" else _sim.NetworkSimulator.from_pkt(p)
    if args.trace:
        res = sim.trace_packet(args.trace[0], args.trace[1])
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res["ok"] else 1
    rep = sim.full_report()
    print(f"Хостов: {rep['hosts_count']} | Пинги: {rep['pings_passed']}/{rep['pings_tested']} | OK={rep['ok']}")
    for m in rep["matrix"]:
        print(f"  [{'OK' if m['ok'] else 'FAIL'}] {m['src']} ({m['src_ip']}) <-> {m['dst']} ({m['dst_ip']}): {m['reason']}")
    for pr in rep["problems"]:
        print(f"  ! {pr}")
    return 0 if rep["ok"] else 1


def cmd_report_v2(args):
    pkt_path = Path(args.pkt).resolve()
    if args.spec:
        ir = json.loads(Path(args.spec).read_text(encoding="utf-8"))
        sim = _sim.NetworkSimulator.from_pkt(pkt_path).full_report()
    else:
        diag = _doc.diagnose_pkt(pkt_path.read_bytes(), filename=pkt_path.name)
        ir = diag["ir"]
        sim = diag["simulation"]

    style_idx = _resolve_report_style(getattr(args, "report_style", "auto"))
    shot_list, shot_meta = _load_shots_config(args.shots)
    if args.manifest:
        manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    elif args.no_capture:
        manifest = {"shots": shot_list or _ps.plan_shots(ir, sim, style=style_idx)}
    else:
        if shot_list is None:
            shot_list = _ps.plan_shots(ir, sim, style=style_idx)
        shots_dir = Path(args.shots_dir) if args.shots_dir else (pkt_path.parent / f"{pkt_path.stem}_screenshots")
        manifest = _ps.capture_screenshots(pkt_path, shot_list, shots_dir, spec=ir, fast_forward=args.fast_forward)
        ok_cnt = sum(1 for s in manifest.get("shots", []) if s.get("ok"))
        print(f"Скриншоты: {ok_cnt}/{len(shot_list)} в {shots_dir}")

    out_docx = Path(args.output) if args.output else pkt_path.with_name(pkt_path.stem + "_отчет.docx")
    res = _gost.build_gost_report_from_spec(
        ir,
        out_docx,
        sim_report=sim,
        manifest=manifest,
        template_path=args.template,
        title=args.title or shot_meta.get("title"),
        subtitle=args.subtitle or shot_meta.get("subtitle"),
        goal=args.goal or shot_meta.get("goal"),
        conclusion=args.conclusion or shot_meta.get("conclusion"),
        style=style_idx,
        verify_pdf=args.verify_pdf,
    )
    print(f"Отчёт ГОСТ сохранён: {res['output_path']} (рисунков: {res['images_embedded']})")
    if res.get("pdf_check"):
        pc = res["pdf_check"]
        print(f"PDF проверка: verified={pc.get('verified')}, pages={pc.get('pages')}, blank_last_page={pc.get('blank_last_page')}")
    return 0 if res.get("ok") else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="cisco-shem-v2", description="Cisco Lab Skill v2 (Zero-API)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_par = sub.add_parser("parse", help="Разобрать методичку (PDF/DOCX/TXT/PNG)")
    p_par.add_argument("file")
    p_par.add_argument("-v", "--variant", type=int, default=None)
    p_par.add_argument("--prompt-out", default=None)
    p_par.set_defaults(fn=cmd_parse)

    p_bp = sub.add_parser("blueprint", help="Собрать лабу из параметрического шаблона (или 'list')")
    p_bp.add_argument("name")
    p_bp.add_argument("-v", "--variant", type=int, default=10)
    p_bp.add_argument("-o", "--output", default=None)
    p_bp.add_argument("--report", choices=("docx", "gost-docx", "html", "md"), default=None)
    p_bp.add_argument("--template", default=None, help="Путь к шаблону рамка.docx")
    p_bp.add_argument("--auto-screenshots", action="store_true", help="Снять скриншоты в живом Packet Tracer 8.0")
    p_bp.add_argument("--shots", default=None, help="Путь к JSON со списком скриншотов и подписей")
    p_bp.add_argument("--human-layout", action="store_true", help="Слегка сместить устройства, как при ручной расстановке")
    p_bp.add_argument("--layout-seed", type=int, default=None, help="Seed для воспроизводимой ручной расстановки")
    p_bp.add_argument("--vlan-blocks", action="store_true", help="Включить цветные фоновые блоки VLAN на схеме")
    p_bp.add_argument("--report-style", default="auto", help="Стиль формулировок отчёта (auto или 0..5)")
    p_bp.add_argument("--verify-pdf", action="store_true", help="Проверить итог через LibreOffice PDF")
    p_bp.set_defaults(fn=cmd_blueprint)

    p_b = sub.add_parser("build", help="Собрать .pkt из IR JSON")
    p_b.add_argument("spec")
    p_b.add_argument("-o", "--output", required=True)
    p_b.add_argument("--autofix", action="store_true")
    p_b.add_argument("--force", action="store_true")
    p_b.add_argument("--report", choices=("docx", "gost-docx", "html", "md"), default=None)
    p_b.add_argument("--template", default=None, help="Путь к шаблону рамка.docx")
    p_b.add_argument("--auto-screenshots", action="store_true", help="Снять скриншоты в живом Packet Tracer 8.0")
    p_b.add_argument("--shots", default=None, help="Путь к JSON со списком скриншотов и подписей")
    p_b.add_argument("--human-layout", action="store_true", help="Слегка сместить устройства, как при ручной расстановке")
    p_b.add_argument("--layout-seed", type=int, default=None, help="Seed для воспроизводимой ручной расстановки")
    p_b.add_argument("--vlan-blocks", action="store_true", help="Включить цветные фоновые блоки VLAN на схеме")
    p_b.add_argument("--report-style", default="auto", help="Стиль формулировок отчёта (auto или 0..5)")
    p_b.add_argument("--verify-pdf", action="store_true", help="Проверить итог через LibreOffice PDF")
    p_b.set_defaults(fn=cmd_build)

    p_d = sub.add_parser("doctor", help="Диагностика, починка и клонирование .pkt")
    p_d.add_argument("pkt")
    p_d.add_argument("--fix", action="store_true")
    p_d.add_argument("--relayout", action="store_true")
    p_d.add_argument("--old-variant", type=int, default=None)
    p_d.add_argument("--new-variant", type=int, default=None)
    p_d.add_argument("-o", "--output", default=None)
    p_d.set_defaults(fn=cmd_doctor)

    p_s = sub.add_parser("simulate", help="Запустить L2/L3 симуляцию и трассировку")
    p_s.add_argument("target")
    p_s.add_argument("--trace", nargs=2, metavar=("SRC", "DST"))
    p_s.set_defaults(fn=cmd_simulate)

    p_rv2 = sub.add_parser("report-v2", help="Снять живые скриншоты PT 8.0 и собрать отчёт ГОСТ на рамка.docx")
    p_rv2.add_argument("pkt")
    p_rv2.add_argument("--spec", default=None, help="Путь к IR spec.json (необязательно)")
    p_rv2.add_argument("--shots", default=None, help="Путь к shots.json (необязательно)")
    p_rv2.add_argument("--manifest", default=None, help="Готовый manifest.json со скриншотами")
    p_rv2.add_argument("--shots-dir", default=None, help="Папка для сохранения скриншотов")
    p_rv2.add_argument("--template", default=None, help="Путь к шаблону рамка.docx")
    p_rv2.add_argument("-o", "--output", default=None, help="Путь к итоговому .docx")
    p_rv2.add_argument("--fast-forward", type=int, default=12, help="Количество нажатий >>")
    p_rv2.add_argument("--no-capture", action="store_true", help="Не запускать Packet Tracer (без захвата)")
    p_rv2.add_argument("--report-style", default="auto", help="Стиль формулировок отчёта (auto или 0..5)")
    p_rv2.add_argument("--verify-pdf", action="store_true", help="Конвертировать в PDF и проверить отсутствие пустой страницы")
    p_rv2.add_argument("--title", default=None)
    p_rv2.add_argument("--subtitle", default=None)
    p_rv2.add_argument("--goal", default=None)
    p_rv2.add_argument("--conclusion", default=None)
    p_rv2.set_defaults(fn=cmd_report_v2)

    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
