from __future__ import annotations
import ipaddress
import json
import os
import random
import sys
from datetime import datetime, timedelta
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import requests
import seaborn as sns

INTERNAL_NETS = [ipaddress.ip_network(n) for n in
                 ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16")]
LOG_FILE = Path("logs/eve.json")
INVENTORY_FILE = Path("logs/inventory.json")
REPORT_JSON = Path("report.json")
REPORT_CSV = Path("report.csv")
REPORT_VULNS_CSV = Path("report_vulns.csv")
CHART_PNG = Path("top_ips.png")

VT_API_KEY = os.getenv("VT_API_KEY")            # https://www.virustotal.com
VULNERS_API_KEY = os.getenv("VULNERS_API_KEY")  # https://vulners.com
TG_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")
TG_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID")

DNS_WINDOW = "60s"
DNS_THRESHOLD = 100
ALERT_THRESHOLD = 5
VT_MALICIOUS_THRESHOLD = 3
CVSS_HIGH = 7.0


if os.name == "nt":
    os.system("")
USE_COLOR = sys.stdout.isatty() and "NO_COLOR" not in os.environ


def paint(text: str, color: str) -> str:
    codes = {"red": "1;31", "green": "32", "yellow": "33", "cyan": "36", "bold": "1", "gray": "90"}
    return f"\033[{codes[color]}m{text}\033[0m" if USE_COLOR else text


def banner(title: str) -> None:
    print("\n" + paint("=" * 72, "cyan"))
    print(paint(f"  {title}", "bold"))
    print(paint("=" * 72, "cyan"))


def print_table(stats: pd.DataFrame) -> None:
    print(paint(f"{'IP':<16}{'Тип':<8}{'События':>8}{'DNS/мин':>9}{'Алерты':>8}{'VT':>5}  Статус", "bold"))
    print(paint("-" * 72, "gray"))
    for _, r in stats.iterrows():
        vt = "-" if pd.isna(r.vt_malicious) else str(r.vt_malicious)
        if r.is_threat:
            status, color = "УГРОЗА", "red"
        elif r.vt_status == "error":
            status, color = "VT не проверен", "yellow"
        else:
            status, color = "ок", "green"
        scope = "внутр." if r.scope == "внутренний" else "внешн."
        row = f"{r.src_ip:<16}{scope:<8}{r.total_events:>8}{r.dns_peak:>9}{r.critical_alerts:>8}{vt:>5}  {status}"
        print(paint(row, color))
    print(paint("  VT: '-' = проверка не выполнялась (внутренний/непубличный IP или ошибка)", "gray"))


def print_vuln_table(vulns: pd.DataFrame) -> None:
    print(paint(f"{'Хост':<11}{'ПО':<26}{'CVE':>5}{'≥7.0':>6}{'CVSS':>6}  {'Топ CVE':<16}Статус", "bold"))
    print(paint("-" * 72, "gray"))
    for _, v in vulns.iterrows():
        cvss = "-" if pd.isna(v.max_cvss) else f"{v.max_cvss:.1f}"
        if v.status == "error":
            color = "yellow"
        elif v.high_count > 0:
            color = "red"
        else:
            color = "green"
        row = (f"{v.host:<11}{v.software[:25]:<26}{v.cves_total:>5}{v.high_count:>6}{cvss:>6}  "
               f"{v.top_cve:<16}{v.status}")
        print(paint(row, color))


def generate_sample_logs(path: Path) -> None:
    """Создаёт имитацию eve.json (формат Suricata, одна JSON-запись на строку)."""
    random.seed(42)
    path.parent.mkdir(parents=True, exist_ok=True)
    start = datetime(2026, 12, 18, 10, 0, 0)
    events = []

    def at(sec):
        return (start + timedelta(seconds=sec)).strftime("%Y-%m-%dT%H:%M:%S.%f+0000")

    def ts(i):
        return at(i * 3)

    for i in range(40):
        events.append({"timestamp": ts(i), "event_type": "alert",
                       "src_ip": "203.0.113.50", "dest_ip": "10.0.0.5",
                       "alert": {"signature": "ET SCAN Nmap Scripting Engine",
                                 "category": "Attempted Information Leak", "severity": 1}})
    for i in range(15):
        events.append({"timestamp": ts(100 + i), "event_type": "alert",
                       "src_ip": "198.51.100.23", "dest_ip": "10.0.0.5",
                       "alert": {"signature": "ET SCAN SSH BruteForce",
                                 "category": "Attempted Administrator Privilege Gain", "severity": 1}})
    for i in range(250):
        events.append({"timestamp": at(600 + i * 0.2), "event_type": "dns",
                       "src_ip": "10.0.0.15", "dest_ip": "8.8.8.8",
                       "dns": {"type": "query", "rrname": f"x{random.randint(1000, 9999)}.tunnel-example.test"}})
    # Обычный шум
    for i in range(120):
        events.append({"timestamp": ts(500 + i), "event_type": "dns",
                       "src_ip": random.choice(["10.0.0.21", "10.0.0.22", "10.0.0.23"]),
                       "dest_ip": "8.8.8.8",
                       "dns": {"type": "query", "rrname": random.choice(["example.com", "python.org", "github.com"])}})
    for i in range(8):
        events.append({"timestamp": ts(700 + i), "event_type": "alert",
                       "src_ip": "192.0.2.77", "dest_ip": "10.0.0.8",
                       "alert": {"signature": "ET POLICY Outdated TLS", "category": "Policy Violation", "severity": 3}})

    with path.open("w", encoding="utf-8") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")
    print(f"  [i] Создан пример лога: {path} ({len(events)} событий)")


def load_suricata(path: Path) -> pd.DataFrame:
    if not path.exists():
        generate_sample_logs(path)
    rows = []
    with path.open(encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                continue
            rows.append({
                "timestamp": e.get("timestamp"),
                "event_type": e.get("event_type"),
                "src_ip": e.get("src_ip"),
                "dest_ip": e.get("dest_ip"),
                "signature": e.get("alert", {}).get("signature"),
                "severity": e.get("alert", {}).get("severity"),
                "dns_query": e.get("dns", {}).get("rrname"),
            })
    return pd.DataFrame(rows)


def load_inventory(path: Path) -> list[dict]:
    """Список установленного ПО на хостах (в реальности — из CMDB/сканера)."""
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        sample = [
            {"host": "10.0.0.5", "vendor": "apache", "product": "http_server", "version": "2.4.49"},
            {"host": "10.0.0.5", "vendor": "openbsd", "product": "openssh", "version": "7.4"},
            {"host": "10.0.0.8", "vendor": "nginx", "product": "nginx", "version": "1.27.3"},
        ]
        path.write_text(json.dumps(sample, indent=2), encoding="utf-8")
        print(f"  [i] Создан пример инвентаря ПО: {path} ({len(sample)} записей)")
    return json.loads(path.read_text(encoding="utf-8"))


def check_virustotal(ip: str) -> dict:
    """Репутация IP в VirusTotal API v3. Без ключа — имитация."""
    if not VT_API_KEY:
        fake = {"203.0.113.50": 12, "198.51.100.23": 5}.get(ip, 0)
        return {"malicious": fake, "status": "mock"}
    try:
        r = requests.get(f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                         headers={"x-apikey": VT_API_KEY}, timeout=15)
        r.raise_for_status()
        stats = r.json()["data"]["attributes"]["last_analysis_stats"]
        return {"malicious": stats.get("malicious", 0), "status": "checked"}
    except (requests.RequestException, KeyError, ValueError) as exc:
        print(paint(f"  [!] VirusTotal недоступен для {ip}: {str(exc)[:80]}", "yellow"))
        return {"malicious": None, "status": "error"}  # None = проверка не выполнена, а не «0 обнаружений»


def vt_lookup(ip: str) -> tuple:
    """Решает, нужно ли отправлять IP в VirusTotal. Возвращает (обнаружения, статус)."""
    addr = ipaddress.ip_address(ip)
    if any(addr in net for net in INTERNAL_NETS):
        return None, "skipped (внутренний IP)"
    if VT_API_KEY and not addr.is_global:
        return None, "skipped (не публичный IP)"
    res = check_virustotal(ip)
    return res["malicious"], res["status"]


MOCK_VULNERS = {
    ("http_server", "2.4.49"): [("CVE-2021-41773", 7.5), ("CVE-2021-42013", 9.8)],
    ("openssh", "7.4"): [("CVE-2018-15473", 5.3), ("CVE-2023-38408", 9.8)],
}


def check_vulners(item: dict) -> dict:
    """Уязвимости ПО через Vulners API v4 (audit/software). Без ключа — имитация."""
    if not VULNERS_API_KEY:
        cves = [{"id": c, "cvss": s} for c, s in MOCK_VULNERS.get((item["product"], item["version"]), [])]
        return {"status": "mock", "cves": cves}
    try:
        r = requests.post(
            "https://vulners.com/api/v4/audit/software",
            headers={"X-Api-Key": VULNERS_API_KEY, "Content-Type": "application/json"},
            json={"software": [{"vendor": item["vendor"], "product": item["product"],
                                "version": item["version"]}],
                  "match": "partial", "fields": ["title", "metrics"]},
            timeout=30)
        r.raise_for_status()
        data = r.json()
        if not data:
            return {"status": "checked", "cves": []}
        cves = [{"id": v["id"], "cvss": (v.get("metrics") or {}).get("cvss", {}).get("score")}
                for v in data[0].get("vulnerabilities") or []]
        return {"status": "checked", "cves": cves}
    except (requests.RequestException, KeyError, IndexError, ValueError) as exc:
        print(paint(f"  [!] Vulners недоступен для {item['product']}: {str(exc)[:80]}", "yellow"))
        return {"status": "error", "cves": []}


def analyze(df: pd.DataFrame) -> pd.DataFrame:
    """Поведенческий анализ каждого IP (+ VirusTotal для публичных)."""
    stats = df.groupby("src_ip").agg(total_events=("event_type", "size")).reset_index()

    dns = df[df["event_type"] == "dns"].groupby("src_ip").size().rename("dns_queries")
    crit = (df[(df["event_type"] == "alert") & (df["severity"] <= 2)]
            .groupby("src_ip").size().rename("critical_alerts"))
    stats = stats.merge(dns, on="src_ip", how="left").merge(crit, on="src_ip", how="left")
    stats[["dns_queries", "critical_alerts"]] = stats[["dns_queries", "critical_alerts"]].fillna(0).astype(int)

    d = df[df["event_type"] == "dns"].copy()
    d["ts"] = pd.to_datetime(d["timestamp"], utc=True, errors="coerce")
    d = d.dropna(subset=["ts"]).sort_values("ts")
    peak = (d.set_index("ts").assign(n=1).groupby("src_ip")["n"]
            .apply(lambda x: int(x.rolling(DNS_WINDOW).sum().max())).rename("dns_peak"))
    stats = stats.merge(peak, on="src_ip", how="left")
    stats["dns_peak"] = stats["dns_peak"].fillna(0).astype(int)

    vt_scores, vt_statuses, reasons, scopes = [], [], [], []
    for _, row in stats.iterrows():
        why = []
        if row.dns_peak >= DNS_THRESHOLD:
            why.append(f"DNS-флуд (до {row.dns_peak} запросов за {DNS_WINDOW}, всего {row.dns_queries})")
        if row.critical_alerts >= ALERT_THRESHOLD:
            why.append(f"критичные алерты Suricata ({row.critical_alerts})")

        vt, vt_status = vt_lookup(row.src_ip)
        if vt is not None and vt >= VT_MALICIOUS_THRESHOLD:
            why.append(f"VirusTotal: {vt} движков считают IP вредоносным")

        is_internal = any(ipaddress.ip_address(row.src_ip) in net for net in INTERNAL_NETS)
        scopes.append("внутренний" if is_internal else "внешний")
        vt_scores.append(vt)
        vt_statuses.append(vt_status)
        reasons.append("; ".join(why))

    stats["scope"] = scopes
    stats["vt_malicious"] = pd.array(vt_scores, dtype="Int64")
    stats["vt_status"] = vt_statuses
    stats["reason"] = reasons
    stats["is_threat"] = stats["reason"] != ""
    return stats.sort_values("total_events", ascending=False)


def analyze_vulns(inventory: list[dict]) -> pd.DataFrame:
    """Проверка ПО через Vulners: ищем уязвимости с высоким CVSS."""
    records = []
    for item in inventory:
        res = check_vulners(item)
        scored = [c for c in res["cves"] if c["cvss"] is not None]
        top = max(scored, key=lambda c: c["cvss"]) if scored else None
        records.append({
            "host": item["host"],
            "software": f"{item['vendor']} {item['product']} {item['version']}",
            "status": res["status"],
            "cves_total": len(res["cves"]),
            "high_count": sum(1 for c in scored if c["cvss"] >= CVSS_HIGH),
            "max_cvss": top["cvss"] if top else None,
            "top_cve": top["id"] if top else "-",
            "cves": sorted(scored, key=lambda c: c["cvss"], reverse=True)[:20],
        })
    return pd.DataFrame(records)


def find_attacked_vulnerable(df: pd.DataFrame, vulns: pd.DataFrame) -> list[dict]:
    """Хосты с опасными уязвимостями, на которые при этом идут алерты Suricata."""
    serious = df[(df["event_type"] == "alert") & (df["severity"] <= 2)]
    attacks = serious.groupby("dest_ip").size()
    result = {}
    for _, v in vulns[vulns["high_count"] > 0].iterrows():
        n = int(attacks.get(v.host, 0))
        if n > 0 and (v.host not in result or v.max_cvss > result[v.host]["max_cvss"]):
            result[v.host] = {"host": v.host, "software": v.software, "top_cve": v.top_cve,
                              "max_cvss": v.max_cvss, "alerts_against_host": n}
    return list(result.values())


def send_telegram(text: str) -> None:
    if not (TG_TOKEN and TG_CHAT_ID):
        return
    try:
        requests.post(f"https://api.telegram.org/bot{TG_TOKEN}/sendMessage",
                      json={"chat_id": TG_CHAT_ID, "text": text}, timeout=10).raise_for_status()
    except requests.RequestException as exc:
        print(paint(f"  [!] Не удалось отправить в Telegram: {exc}", "yellow"))


def respond(stats: pd.DataFrame, vulns: pd.DataFrame, attacked: list[dict]) -> None:
    found = False
    for _, t in stats[stats["is_threat"]].iterrows():
        found = True
        print(paint(f"  [УГРОЗА] {t.src_ip}", "red") + f" — {t.reason}")
        if t.scope == "внутренний":
            print(paint(f"  [ISOLATE] (имитация) хост {t.src_ip} отключён от сети (карантинный VLAN)", "yellow"))
        else:
            print(paint(f"  [BLOCK]  (имитация) {t.src_ip} добавлен в чёрный список файрвола", "yellow"))
        send_telegram(f"УГРОЗА: {t.src_ip} — {t.reason}")

    for _, v in vulns[vulns["high_count"] > 0].iterrows():
        found = True
        msg = f"{v.host}: {v.software} — {v.high_count} уязвимостей с CVSS ≥ {CVSS_HIGH} (макс. {v.max_cvss}, {v.top_cve})"
        print(paint("  [PATCH]  ", "yellow") + msg)
        send_telegram("УЯЗВИМОСТЬ: " + msg)

    for a in attacked:
        found = True
        msg = (f"{a['host']} уязвим ({a['top_cve']}, CVSS {a['max_cvss']}) и под атакой "
               f"({a['alerts_against_host']} критичных алертов Suricata) — срочно обновить ПО!")
        print(paint("  [ESCALATE] ", "red") + msg)
        send_telegram("КРИТИЧНО: " + msg)

    if not found:
        print(paint("  Угроз не обнаружено", "green"))
    if TG_TOKEN and TG_CHAT_ID:
        print(paint("  [notify] уведомления отправлены в Telegram", "cyan"))
    else:
        print(paint("  [notify] Telegram не настроен — уведомления только в консоли", "gray"))


def save_report(stats: pd.DataFrame, vulns: pd.DataFrame, attacked: list[dict]) -> None:
    stats.to_csv(REPORT_CSV, index=False, encoding="utf-8")
    vulns.drop(columns="cves").to_csv(REPORT_VULNS_CSV, index=False, encoding="utf-8")
    report = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "total_ips": int(len(stats)),
        "threats_found": int(stats["is_threat"].sum()),
        "vt_errors": int((stats["vt_status"] == "error").sum()),
        "vulners_errors": int((vulns["status"] == "error").sum()),
        "vt_mode": "VirusTotal API" if VT_API_KEY else "MOCK (нет VT_API_KEY)",
        "vulners_mode": "Vulners API" if VULNERS_API_KEY else "MOCK (нет VULNERS_API_KEY)",
        "threats": stats[stats["is_threat"]].to_dict(orient="records"),
        "vulnerabilities": vulns.to_dict(orient="records"),
        "attacked_vulnerable_hosts": attacked,
    }
    REPORT_JSON.write_text(json.dumps(report, ensure_ascii=False, indent=2, default=str), encoding="utf-8")


def plot_top5(stats: pd.DataFrame) -> None:
    top = stats.head(5)
    colors = ["#d9534f" if t else "#5bc0de" for t in top["is_threat"]]
    plt.figure(figsize=(9, 5))
    sns.barplot(data=top, x="src_ip", y="total_events", hue="src_ip",
                palette=dict(zip(top["src_ip"], colors)), legend=False)
    plt.title("Топ-5 IP по числу событий (красный — угроза)")
    plt.xlabel("Source IP")
    plt.ylabel("Количество событий")
    plt.tight_layout()
    plt.savefig(CHART_PNG, dpi=150)
    plt.close()


def main() -> None:
    banner("1. Сбор данных")
    df = load_suricata(LOG_FILE)
    inventory = load_inventory(INVENTORY_FILE)
    print(f"  Suricata:   {len(df)} событий")
    print(f"  VirusTotal: {'реальный API' if VT_API_KEY else 'режим имитации (нет VT_API_KEY)'}")
    print(f"  Vulners:    {'реальный API' if VULNERS_API_KEY else 'режим имитации (нет VULNERS_API_KEY)'}"
          f" ({len(inventory)} единиц ПО)")

    banner("2. Анализ")
    print(paint("  Трафик и репутация IP", "bold"))
    stats = analyze(df)
    print_table(stats)
    print(paint("\n  Уязвимости ПО (Vulners)", "bold"))
    vulns = analyze_vulns(inventory)
    print_vuln_table(vulns)
    attacked = find_attacked_vulnerable(df, vulns)
    if (stats["vt_status"] == "error").any() or (vulns["status"] == "error").any():
        print(paint("\n  Внимание: часть проверок не выполнена — результат неполный", "yellow"))

    banner("3. Реагирование")
    respond(stats, vulns, attacked)

    banner("4. Отчёт")
    save_report(stats, vulns, attacked)
    plot_top5(stats)
    print(f"  Угроз по трафику: {int(stats['is_threat'].sum())} из {len(stats)} IP; "
          f"уязвимого ПО: {int((vulns['high_count'] > 0).sum())} из {len(vulns)}")
    print(f"  Файлы: {REPORT_JSON}, {REPORT_CSV}, {REPORT_VULNS_CSV}, {CHART_PNG}")


if __name__ == "__main__":
    main()