#!/usr/bin/env python3
"""Собирает таблицу анализа угроз (threat_analysis.md и .xlsx) из threats_data.json."""
import json
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill

HERE = Path(__file__).parent
rows = json.loads((HERE / "threats_data.json").read_text(encoding="utf-8"))
COLS = [("n", "ID"), ("el", "Элемент модели"), ("stride", "Категория STRIDE"), ("pytm", "ID угрозы pytm"),
        ("desc", "Описание угрозы"), ("src", "Вероятный источник угрозы"), ("mot", "Мотивация нарушителя"),
        ("biz", "Возможное бизнес-последствие"), ("cm", "Контрмера"), ("prio", "Бизнес-приоритет")]

md = ["# Таблица анализа угроз STRIDE",
      "",
      "Бизнес-процесс: оформление и оплата заказа в интернет-магазине. Угрозы выбраны из отчёта pytm "
      "([report.md](../report.md)), номера потоков соответствуют диаграмме [dfd.png](../dfd.png). "
      "Угроза 8 добавлена вручную: pytm не анализирует действия внешнего актора.",
      "",
      "| " + " | ".join(t for _, t in COLS) + " |",
      "|" + "---|" * len(COLS)]
for r in rows:
    md.append("| " + " | ".join(str(r[k]).replace("|", "/") for k, _ in COLS) + " |")
stride = {}
for r in rows:
    stride.setdefault(r["stride"], 0)
    stride[r["stride"]] += 1
md += ["", "## Покрытие STRIDE", "", "| Категория | Число угроз |", "|---|---|"]
md += [f"| {k} | {v} |" for k, v in stride.items()]
(HERE / "threat_analysis.md").write_text("\n".join(md) + "\n", encoding="utf-8")

wb = Workbook()
ws = wb.active
ws.title = "Угрозы STRIDE"
ws.append([t for _, t in COLS])
for r in rows:
    ws.append([r[k] for k, _ in COLS])
widths = [5, 24, 18, 12, 40, 28, 28, 40, 45, 12]
for i, w in enumerate(widths):
    ws.column_dimensions[chr(65 + i)].width = w
for c in ws[1]:
    c.font = Font(bold=True)
    c.fill = PatternFill("solid", fgColor="DDE7F3")
for row in ws.iter_rows():
    for c in row:
        c.alignment = Alignment(wrap_text=True, vertical="top")
ws.freeze_panes = "B2"
wb.save(HERE / "threat_analysis.xlsx")
print("threat_analysis.md и threat_analysis.xlsx созданы")
