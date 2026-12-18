"""Read-only access to the alert history written by the monitor, plus rule-based severity."""
import json, os, re
from collections import Counter

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ALERT_ID = re.compile(r"AL-[0-9a-f]{12}")

def history_path():
    return os.environ.get("SENTINEL_HISTORY", os.path.join(ROOT, "results", "alert_history.jsonl"))

def load_alerts():
    """All well-formed records, oldest first. Malformed lines are skipped. Ground-truth labels are removed."""
    out = []
    try:
        with open(history_path()) as fh:
            for line in fh:
                try: a = json.loads(line)
                except ValueError: continue
                if isinstance(a, dict) and ALERT_ID.fullmatch(str(a.get("alert_id", ""))) and "category" in a:
                    a.pop("true_label", None)       # the agent must not see the answer key
                    out.append(a)
    except FileNotFoundError:
        pass
    return out

def get_alert(alert_id):
    if not ALERT_ID.fullmatch(str(alert_id)): raise ValueError(f"invalid alert id: {str(alert_id)[:40]!r}")
    for a in load_alerts():
        if a["alert_id"] == alert_id: return a
    raise KeyError(f"alert not found: {alert_id}")

def recent(limit=10):
    return load_alerts()[-max(1, min(int(limit), 50)):][::-1]

def _has_address(a):
    return a.get("src") not in (None, "", "dataset")

def related(alert_id, limit=10):
    """Other alerts sharing observable attributes, with the reason for each link."""
    base = get_alert(alert_id); out = []
    for a in reversed(load_alerts()):
        if a["alert_id"] == alert_id or a.get("source") != base.get("source"): continue
        why = []
        if _has_address(base) and a.get("src") == base["src"]: why.append("same source address")
        if _has_address(base) and a.get("dst") == base["dst"]: why.append("same destination address")
        if a.get("dport") == base.get("dport"): why.append("same destination port")
        if a.get("category") == base.get("category"): why.append("same predicted category")
        # without addresses, require two shared attributes
        if len(why) >= (1 if any("address" in w for w in why) else 2): out.append({"alert": a, "linked_by": why})
    return {"total": len(out), "shown": out[:max(1, min(int(limit), 20))]}

def statistics():
    al = load_alerts()
    return {"total_alerts": len(al), "by_category": dict(Counter(a["category"] for a in al)),
            "by_destination_port": dict(Counter(str(a.get("dport")) for a in al).most_common(5))}

def severity(alert, related_total):
    """Transparent rule, independent of the language model. Returns (level, reasons)."""
    base = {"DDoS": 2, "DoS": 2, "Bot": 2, "Web Attack": 2, "Brute Force": 1, "PortScan": 0}.get(alert["category"], 1)
    reasons = [f"category '{alert['category']}' starts at {['LOW', 'MEDIUM', 'HIGH'][base]}"]
    conf = float(alert.get("confidence", 0))
    if conf < 0.8:
        base -= 1; reasons.append(f"lowered: model confidence {conf:.2f} is below 0.80")
    if related_total >= 20:
        base += 1; reasons.append(f"raised: {related_total} related alerts")
    return ["LOW", "MEDIUM", "HIGH", "CRITICAL"][max(0, min(base, 3))], reasons
