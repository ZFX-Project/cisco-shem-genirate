<div align="center">

# 🌐 Cisco Shem v2 (`cisco-shem-v2`)
### Автономный AI-скилл для Cisco Packet Tracer 8.0 и отчётов по ГОСТ

Превращает методичку (`.pdf`, `.docx`, текст, фото) в готовую схему `.pkt`,
проверяет её симулятором, сам снимает живые скриншоты в Packet Tracer 8.0 и собирает `.docx`-отчёт в рамке.

[![Agent: Antigravity](https://img.shields.io/badge/agent-Antigravity-6C47FF?style=flat-square)](#)
[![Agent: Claude Code](https://img.shields.io/badge/agent-Claude%20Code-D97757?style=flat-square)](#)
[![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](#)
[![Packet Tracer](https://img.shields.io/badge/Packet%20Tracer-8.0-1BA0D7?style=flat-square&logo=cisco&logoColor=white)](#)
[![Zero API](https://img.shields.io/badge/LLM%20API-Zero--API-2ea44f?style=flat-square)](#)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11-0078D6?style=flat-square)](#)

<p align="center">
  <img src="docs/demo-pipeline.gif" width="760" alt="Демонстрация конвейера cisco-shem-v2">
</p>

*Полный цикл: сборка `.pkt` → живой захват окон Cisco Packet Tracer 8.0 → готовый отчёт по ГОСТ*

</div>

---

### ✨ Возможности

- 🧠 **Умный разбор методичек + OCR** — читает `.pdf`, `.docx`, `.txt`, `.md` и скриншоты (`RapidOCR`) с подстановкой номера варианта `N`
- ⚡ **Сборка `.pkt` без багов PT 8.0** — мега-донор на 78 устройств (`donor.pkt`), очистка `DHCP_CLIENT/PORT_DATA_MAP` (никаких `169.254.x.x`), уникальные MAC/BIA, IPv4/DHCP/IPv6 SLAAC
- 🔧 **22+ авто-исправления Cisco IOS** — `aaa new-model` на `2960-24TT`, `interface range`, `dot1q` на `3560`, защита `Port-channel`/`dynamic` от `err-disabled`, `rapid-pvst` + `portfast`, EIGRP ASN
- 🧪 **Встроенный L2/L3-симулятор** — проверяет VLAN, Trunk, EtherChannel, OSPF, EIGRP, BGP, RIP, HSRP, DHCP, NAT/PAT, ACL и трассировку пакетов **ещё до открытия Packet Tracer**
- 📸 **Тихие живые скриншоты в PT 8.0** — запускает Packet Tracer в `QT_OPENGL=software`, жмёт `>>`, вводит CLI-команды через `PostMessage`/`WM_CHAR` и захватывает окна через `PrintWindow` — не мешает мыши, клавиатуре и не зависит от раскладки
- 📄 **Отчёт по ГОСТ на базе `ramka.docx`** — Times New Roman 14 пт, интервал 1,5, подписи `Рисунок N – ...`, вариативные формулировки текста (`--report-style auto`) и проверка через LibreOffice PDF (`--verify-pdf`)
- 🎨 **Чистый вид и `--human-layout`** — белый лист без цветных блоков VLAN по умолчанию + опциональный лёгкий сдвиг устройств «как у человека»
- 🩺 **Доктор `.pkt`** — диагностика, лечение и пересчёт любого существующего `.pkt` на другой номер варианта

---

### 📸 Скриншоты

<p align="center">
  <img src="docs/screenshot-topology.png" width="46%" title="Собранная схема в Packet Tracer 8.0">
  <img src="docs/screenshot-gost-report.png" width="46%" title="Готовый отчёт по ГОСТ на базе ramka.docx">
</p>
<p align="center">
  <img src="docs/screenshot-cli.png" width="46%" title="Автоматический захват CLI-вывода (show vlan / show ip route)">
  <img src="docs/screenshot-ping.png" width="46%" title="Автоматическая проверка связности (ping)">
</p>

*Сверху: живая топология в Packet Tracer 8.0 и итоговый отчёт по ГОСТ в рамке; снизу: авто-скриншоты CLI и `ping`*

---

### 🛠 Как это работает

```text
Методичка (PDF/DOCX/текст)
   │
   ▼  cli.py parse -v N
spec.json (IR) ──▶ autofix.py (22+ правила) ──▶ validate.py ──▶ pt_build.py ──▶ result.pkt
                                                                                      │
   ┌──────────────────────────────────────────────────────────────────────────────────┘
   ▼
simulator.py (проверка пингов OK=True)
   │
   ▼  cli.py report-v2 --verify-pdf
pt_screenshotter.py (тихий захват окон в PT 8.0) ──▶ gost_report.py (ramka.docx) ──▶ Отчёт.docx
```

---

### 📥 Установка (2 шага)

1. Клонируйте репозиторий и установите Python-зависимости:
   ```bash
   git clone https://github.com/ZFX-Project/cisco-shem-genirate.git
   cd cisco-shem-genirate
   pip install -r requirements.txt
   ```
2. Запустите установщик скилла двойным кликом **`install.bat`** (или через PowerShell):
   ```powershell
   .\install.ps1                  # Установить в Antigravity и Claude Code
   .\install.ps1 -Target antigravity
   .\install.ps1 -Target claude
   ```

> 💡 Установщик автоматически копирует скилл в `%USERPROFILE%\.gemini\config\skills\cisco-shem-v2`, `%USERPROFILE%\.agents\skills\cisco-shem-v2` и `%USERPROFILE%\.claude\skills\cisco-shem-v2`, прописывая актуальный путь внутри `SKILL.md`.

---

### 🤖 Использование в нейросети

- **Antigravity:** прикрепите методичку (`.pdf` / `.docx`) и напишите:
  > `/cisco-shem-v2` Собери схему по этой методичке для варианта 17, проверь пинги, сними скриншоты в Packet Tracer и сделай отчёт по ГОСТ.
- **Claude Code:** откройте папку проекта и попросите:
  > Используй скилл `cisco-shem-v2`. Разбери `manual.pdf` для варианта 17, собери `.pkt`, сними скриншоты в PT 8.0 и оформи отчёт в `ramka.docx`.

---

### ⌨️ Основные команды CLI

| Команда | Назначение |
|---|---|
| `python cli.py parse manual.pdf -v 17` | Разобрать методичку под вариант 17 |
| `python cli.py build spec.json -o out/lab.pkt --autofix` | Собрать `.pkt` с авто-исправлением и симуляцией |
| `python cli.py build spec.json -o out/lab.pkt --autofix --human-layout` | Сборка с естественной расстановкой «как у человека» |
| `python cli.py report-v2 out/lab.pkt --spec spec.json --shots shots.json --template assets/ramka.docx -o report.docx --verify-pdf` | Снять скриншоты в PT 8.0 и собрать отчёт ГОСТ |
| `python cli.py simulate out/lab.pkt --trace PC1 SRV01` | Проверить связность и трассировку пакета |
| `python cli.py doctor old.pkt --old-variant 17 --new-variant 18 --fix -o new.pkt` | Пересчитать готовый `.pkt` на другой вариант |
| `python cli.py blueprint list` | Показать 10 встроенных шаблонов лабораторных работ |

---

### 📋 Требования

- **Windows 10 / 11** *(Win32 API `PrintWindow`/`PostMessage` для фоновых скриншотов)*
- **Python 3.10+**
- **Cisco Packet Tracer 8.0** *(для авто-скриншотов и живой верификации)*
- **LibreOffice** *(опционально, для проверки отсутствия пустой страницы через `--verify-pdf`)*
