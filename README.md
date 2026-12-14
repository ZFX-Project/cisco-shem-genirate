# `cisco-shem-v2` — AI-скилл для Cisco Packet Tracer 8.0 и отчётов по ГОСТ

![Antigravity](https://img.shields.io/badge/Agent-Antigravity-6C47FF)
![Claude Code](https://img.shields.io/badge/Agent-Claude_Code-D97757)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Cisco Packet Tracer](https://img.shields.io/badge/Cisco_Packet_Tracer-8.0-1BA0D7?logo=cisco&logoColor=white)
![Zero API](https://img.shields.io/badge/External_LLM_API-Not_Required-2ea44f)

**Готовый автономный скилл для ИИ-агентов (Antigravity, Claude Code и др.)**, который выполняет полный цикл лабораторной работы в Cisco Packet Tracer:
1. Читает методичку (`.pdf`, `.docx`, текст, фото) и извлекает требования под нужный вариант.
2. Собирает валидный `.pkt` с авто-исправлением багов Packet Tracer 8.0.
3. Проверяет L2/L3-связность встроенным симулятором **до запуска PT**.
4. Запускает живой Cisco Packet Tracer 8.0 **в фоне** и сам снимает скриншоты нужных окон и команд (`show`, `ping`, `IP Configuration`).
5. Формирует готовый `.docx`-отчёт по ГОСТ на базе `ramka.docx` с уникальными формулировками текста и подписями `Рисунок N – ...`.

---

## Возможности

- **Парсер методичек + оффлайн OCR** (`RapidOCR`): понимает `.pdf`, `.docx`, `.txt`, `.md` и скриншоты без внешних API.
- **Детерминированный сборщик `.pkt`** (`donor.pkt` на 78 устройств / 64 модели): решает баг со сбросом IP на `169.254.x.x`, настраивает IPv4/DHCP/IPv6 SLAAC, сервисы `Server-PT` (HTTP/DNS/DHCP) и авто-кабели.
- **22+ авто-исправления Cisco IOS / PT 8.0** (`autofix.py`): `aaa new-model` на `2960-24TT`, `interface range`, `dot1q` на `3560-24PS`, защита `Port-channel`/`dynamic` от `err-disabled`, `no shutdown`, `ip routing`, `rapid-pvst` + `portfast`, `ipv6 unicast-routing`, EIGRP ASN.
- **Встроенный L2/L3-симулятор** (`simulator.py`): проверяет VLAN, Trunk, EtherChannel, OSPF, EIGRP, BGP, RIP, HSRP, DHCP, NAT/PAT, ACL, IPv6 SLAAC и трассировку пакетов.
- **Тихие живые скриншоты в PT 8.0** (`pt_screenshotter.py`): запускает PT в режиме `QT_OPENGL=software`, нажимает `Fast Forward Time (>>)`, вводит команды через `PostMessage`/`WM_CHAR` и захватывает окна через `PrintWindow` — не трогает мышь/клавиатуру и не зависит от раскладки (EN/RU).
- **Отчёт по ГОСТ на базе `ramka.docx`** (`gost_report.py`): Times New Roman 14 пт, интервал 1,5, подписи по центру `Рисунок N – ...`, вариативный стиль текста (`--report-style auto`), опциональная проверка через LibreOffice PDF (`--verify-pdf`).
- **Чистый вид схемы и `--human-layout`**: белый фон без цветных блоков VLAN по умолчанию + опциональный лёгкий сдвиг устройств «как у человека».
- **Доктор `.pkt`** (`pkt_doctor.py`): диагностика, лечение и быстрый пересчёт существующего `.pkt` на другой номер варианта.

---

## Установка (2 шага)

### Шаг 1. Клонируйте репозиторий и установите Python-зависимости
```bash
git clone https://github.com/ZFX-Project/cisco-shem-genirate.git
cd cisco-shem-genirate
pip install -r requirements.txt
```

### Шаг 2. Установите скилл в Antigravity и/или Claude Code
Запустите двойным кликом **`install.bat`** (или через PowerShell):

```powershell
# Установить сразу в Antigravity и Claude Code
.\install.ps1

# Или выборочно:
.\install.ps1 -Target antigravity
.\install.ps1 -Target claude
```

Скрипт скопирует скилл в:
- **Antigravity:** `%USERPROFILE%\.gemini\config\skills\cisco-shem-v2` и `%USERPROFILE%\.agents\skills\cisco-shem-v2`
- **Claude Code:** `%USERPROFILE%\.claude\skills\cisco-shem-v2`

и автоматически пропишет корректный путь `{{SKILL_DIR}}` внутри `SKILL.md` и `references/REPORT_STYLE.md`.

---

## Как пользоваться в нейросети

### В Antigravity
Прикрепите методичку (`.pdf` / `.docx` / текст) и напишите:
> `/cisco-shem-v2` Собери схему по этой методичке для варианта 17, проверь пинги, сними живые скриншоты в Packet Tracer и оформи отчёт по ГОСТ в рамке.

### В Claude Code
Откройте рабочую папку и дайте задачу, упомянув скилл `cisco-shem-v2`:
> Используй скилл `cisco-shem-v2`. Разбери `manual.pdf` для варианта 17, собери `.pkt`, сними скриншоты в Packet Tracer 8.0 и сделай `.docx` отчёт с `ramka.docx`.

Агент сам прочитает `SKILL.md` и `references/` и выполнит весь конвейер.

---

## Прямой запуск через CLI (опционально)

Скиллом можно пользоваться и напрямую из терминала без нейросети:

```bash
# Разобрать методичку под вариант 17
python cli.py parse manual.pdf -v 17 --prompt-out out/prompt.txt

# Собрать .pkt из spec.json с авто-исправлением и симуляцией
python cli.py build spec.json -o out/lab_v17.pkt --autofix

# Собрать .pkt с естественной расстановкой устройств «как у человека»
python cli.py build spec.json -o out/lab_v17.pkt --autofix --human-layout --layout-seed 42

# Снять живые скриншоты в Packet Tracer 8.0 и собрать отчёт по ГОСТ
python cli.py report-v2 out/lab_v17.pkt \
  --spec spec.json \
  --shots shots.json \
  --template assets/ramka.docx \
  -o out/lab_v17_report.docx \
  --verify-pdf

# Проверить связность и трассировку пакета
python cli.py simulate out/lab_v17.pkt --trace PC1 SRV01

# Пересчитать существующий .pkt на другой вариант (17 -> 18)
python cli.py doctor out/lab_v17.pkt --old-variant 17 --new-variant 18 --fix -o out/lab_v18.pkt

# Собрать лабу из встроенного шаблона (список: python cli.py blueprint list)
python cli.py blueprint enterprise_pr3 -v 17 -o out/pr3_v17.pkt --report gost-docx
```

---

## Системные требования

- **Windows 10 / 11** *(для авто-скриншотов используется Win32 API `PrintWindow`/`PostMessage`)*
- **Python 3.10+**
- **Cisco Packet Tracer 8.0** *(для авто-скриншотов и живой проверки)*
- **LibreOffice** *(опционально, для проверки отсутствия пустой страницы через `--verify-pdf`)*

---

## Структура скилла

```text
cisco-shem-v2/
├── SKILL.md                  # Инструкции скилла для Antigravity и Claude Code
├── references/
│   ├── SPEC_FORMAT.md        # Формат IR JSON (spec.json) и модели donor.pkt
│   ├── PT8_PITFALLS.md       # Известные ловушки Cisco IOS и Packet Tracer 8.0
│   └── REPORT_STYLE.md       # Правила ГОСТ-оформления и формат shots.json
├── cli.py                    # CLI-движок (parse, blueprint, build, doctor, simulate, report-v2)
├── install.bat / install.ps1 # Установщик в Antigravity и Claude Code
├── requirements.txt          # Минимальные Python-зависимости (без веб-фреймворков)
├── assets/
│   ├── donor.pkt             # Мега-донор (78 устройств / 64 модели)
│   └── ramka.docx            # Шаблон отчёта по ГОСТ с рамкой
├── blueprints/               # 10 параметрических шаблонов
└── engine/                   # Модули сборки, симуляции, автофикса, скриншотера и ГОСТ-отчётов
```
