#!/usr/bin/env python3
"""
Генерирует все артефакты модели угроз одной командой:
    python build_artifacts.py

Результат:
    dfd.dot, dfd.png  – диаграмма потоков данных (нужен Graphviz: команда dot)
    report.md         – отчёт pytm со списком угроз
    threats.json      – модель и найденные угрозы в JSON
    findings.csv      – сводка угроз: ID, элемент, описание, критичность, категория STRIDE

Если Graphviz не установлен, PNG не создаётся, но dfd.dot можно открыть
на https://dreampuf.github.io/GraphvizOnline/.
"""
import csv
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).parent
MODEL = HERE / "order_process_model.py"

# Соответствие префиксов идентификаторов угроз pytm (CAPEC-подобная библиотека)
# категориям STRIDE. Используется только для сводной таблицы; итоговая категория
# в docs/threat_analysis.md определена вручную по смыслу угрозы.
STRIDE_BY_PREFIX = {
    "AA": "Spoofing", "AC": "Elevation of Privilege", "CR": "Information Disclosure",
    "DE": "Information Disclosure", "DO": "Denial of Service", "DR": "Information Disclosure",
    "DS": "Information Disclosure", "HA": "Tampering", "INP": "Tampering",
    "LB": "Tampering", "SC": "Tampering",
}


def run(*args: str) -> str:
    res = subprocess.run([sys.executable, str(MODEL), *args], capture_output=True, text=True,
                         encoding="utf-8", cwd=HERE)
    if res.returncode != 0:
        sys.exit(res.stderr)
    return res.stdout


def main() -> None:
    # 1. DFD. pytm переносит длинные имена границ символом \n, который внутри
    #    HTML-подписи Graphviz выводится буквально, поэтому заменяем его на <br/>.
    dot = run("--dfd")
    dot = re.sub(r"<i>(.*?)</i>", lambda m: "<i>" + m.group(1).replace("\\n", "<br/>") + "</i>", dot)
    (HERE / "dfd.dot").write_text(dot, encoding="utf-8")
    if shutil.which("dot"):
        subprocess.run(["dot", "-Tpng", "-Gdpi=150", "dfd.dot", "-o", "dfd.png"], cwd=HERE, check=True)
        print("dfd.png создан")
    else:
        print("Graphviz не найден: создан только dfd.dot")

    # 2. Отчёт Markdown по шаблону
    (HERE / "report.md").write_text(run("--report", "templates/report_template.md"), encoding="utf-8")
    print("report.md создан")

    # 3. JSON и сводная таблица угроз
    run("--json", "threats.json")
    data = json.loads((HERE / "threats.json").read_text(encoding="utf-8"))
    findings = data.get("findings", [])
    with open(HERE / "findings.csv", "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f, delimiter=";")
        w.writerow(["ID", "Элемент", "Описание угрозы", "Критичность", "STRIDE (по префиксу)"])
        for x in findings:
            prefix = re.match(r"[A-Z]+", x["threat_id"]).group(0)
            w.writerow([x["threat_id"], x["target"], x["description"], x["severity"],
                        STRIDE_BY_PREFIX.get(prefix, "")])
    print(f"threats.json и findings.csv созданы, угроз найдено: {len(findings)}")


if __name__ == "__main__":
    main()
