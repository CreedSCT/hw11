import json
from pathlib import Path

import pandas as pd
import matplotlib.pyplot as plt


DATA_PATH = Path("data") / "botsv1.json"


# -----------------------------
# Load botsv1.json (Splunk-like)
# -----------------------------
def load_botsv1_json(path: Path) -> pd.DataFrame:
    if not path.exists():
        raise FileNotFoundError(f"Не найден файл: {path.resolve()}")

    with path.open("r", encoding="utf-8") as f:
        raw = json.load(f)

    if not isinstance(raw, list):
        raise ValueError("botsv1.json должен быть списком объектов (list).")

    results = []
    for i, item in enumerate(raw):
        if isinstance(item, dict) and "result" in item and isinstance(item["result"], dict):
            results.append(item["result"])
        elif isinstance(item, dict):
            results.append(item)
        else:
            print(f"Пропускаю странную запись #{i}: {type(item)}")

    return pd.json_normalize(results)


def to_int_safe(series: pd.Series) -> pd.Series:
    return pd.to_numeric(series, errors="coerce").astype("Int64")


def plot_bar(df_counts: pd.DataFrame, x_col: str, y_col: str, title: str, out_png: str, rotate: int = 0):
    if df_counts.empty:
        print(f"⚠ Нет данных для графика: {title}")
        return
    if x_col not in df_counts.columns or y_col not in df_counts.columns:
        print(f"⚠ Нет нужных колонок для графика: {x_col}, {y_col}. Есть: {list(df_counts.columns)}")
        return

    plt.figure(figsize=(12, 6))
    plt.bar(df_counts[x_col].astype(str), df_counts[y_col])
    plt.title(title)
    plt.xlabel(x_col)
    plt.ylabel(y_col)
    if rotate:
        plt.xticks(rotation=rotate, ha="right")
    plt.tight_layout()
    plt.savefig(out_png, dpi=200)
    plt.show()
    print(f"✅ Сохранён график: {out_png}")


def pick_first_existing_col(df: pd.DataFrame, candidates: list[str]) -> str | None:
    for c in candidates:
        if c in df.columns:
            return c
    return None


def main():
    # 1) Load
    df = load_botsv1_json(DATA_PATH)
    print("✅ Данные загружены")
    print("Размер:", df.shape)
    print("Колонки (первые 25):", list(df.columns[:25]))
    print("\nПервые 3 строки:")
    print(df.head(3))

    # 2) Что за логи
    if "sourcetype" in df.columns:
        print("\nSourcetype распределение:")
        print(df["sourcetype"].value_counts().head(20))
    else:
        print("\n⚠ Колонки 'sourcetype' нет — анализируем как общий набор.")

    # 3) WinEventLog анализ
    win = df.copy()

    # EventCode -> int
    if "EventCode" in win.columns:
        win["EventCode_int"] = to_int_safe(win["EventCode"])
    else:
        # fallback
        win["EventCode_int"] = pd.Series([pd.NA] * len(win), dtype="Int64")

    # Подозрительные события (SOC-ориентированный набор)
    suspicious_event_codes = [4625, 4672, 4688, 4720, 4728, 4732, 1102]

    suspicious = win[win["EventCode_int"].isin(suspicious_event_codes)].copy()

    print("\n==============================")
    print("Подозрительные события (по EventCode)")
    print("==============================")

    if suspicious.empty:
        print("⚠ Подозрительных EventCode из списка не найдено.")
    else:
        # ✅ правильное формирование таблицы подсчёта
        event_counts = (
            suspicious["EventCode_int"]
            .value_counts()
            .rename_axis("EventCode")
            .reset_index(name="Count")
        )

        print(event_counts)

        event_counts.to_csv("report_eventcode_counts.csv", index=False, encoding="utf-8")
        print("✅ Сохранён отчёт: report_eventcode_counts.csv")

        plot_bar(
            event_counts,
            x_col="EventCode",
            y_col="Count",
            title="Подозрительные Windows EventCode (counts)",
            out_png="win_suspicious_eventcodes.png",
            rotate=0,
        )

    # 4) ТОП процессов для EventCode 4688
    print("\n==============================")
    print("ТОП процессов для EventCode 4688 (создание процесса)")
    print("==============================")

    proc_df = suspicious[suspicious["EventCode_int"] == 4688].copy()

    proc_col = pick_first_existing_col(
        proc_df,
        ["New_Process_Name", "Process_Command_Line", "process", "Image", "CommandLine", "ProcessName"],
    )

    if proc_df.empty:
        print("⚠ В данных нет событий 4688 из списка (или они не попали в выборку).")
    elif proc_col is None:
        print("⚠ Есть 4688, но не найдено поля с процессом/командой.")
        print("Доступные колонки (кусок):", list(proc_df.columns[:40]))
    else:
        top_proc = proc_df[proc_col].value_counts().head(10).reset_index()
        top_proc.columns = [proc_col, "Count"]
        print(top_proc)

        top_proc.to_csv("report_top_processes_4688.csv", index=False, encoding="utf-8")
        print("✅ Сохранён отчёт: report_top_processes_4688.csv")

        plot_bar(
            top_proc,
            x_col=proc_col,
            y_col="Count",
            title=f"ТОП-10 процессов/команд (EventCode 4688): {proc_col}",
            out_png="win_top10_processes_4688.png",
            rotate=35,
        )

    # 5) DNS анализ (если есть QueryName)
    print("\n==============================")
    print("DNS анализ (если есть)")
    print("==============================")

    dns_col = pick_first_existing_col(
        df,
        ["QueryName", "query", "domain", "Domain", "dns_query", "query_name"],
    )

    if dns_col is None:
        print("⚠ DNS колонок не найдено — в этом botsv1.json, похоже, только WinEventLog.")
    else:
        dns_top10 = df[dns_col].dropna().value_counts().head(10).reset_index()
        dns_top10.columns = ["Domain", "Count"]
        print(dns_top10)

        dns_top10.to_csv("report_dns_top10.csv", index=False, encoding="utf-8")
        print("✅ Сохранён отчёт: report_dns_top10.csv")

        plot_bar(
            dns_top10,
            x_col="Domain",
            y_col="Count",
            title="ТОП-10 DNS запросов",
            out_png="dns_top10.png",
            rotate=35,
        )

    print("\n✅ Готово. Проверь отчёты CSV и картинки PNG в папке проекта.")


if __name__ == "__main__":
    main()