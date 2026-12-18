"""Incident reports. Facts come from the stored alert; model text is kept in a separate, labelled section."""
import json, os, time
from .store import ALERT_ID, ROOT

def _dir():
    return os.environ.get("SENTINEL_REPORTS", os.path.join(ROOT, "results", "reports"))

def _path(alert_id):
    if not ALERT_ID.fullmatch(alert_id): raise ValueError("invalid alert id")
    return os.path.join(_dir(), f"{alert_id}.json")

def build(alert, related, level, reasons, analysis, run):
    addr = lambda k: alert.get(k) if alert.get(k) not in (None, "", "dataset") else None
    has = addr("src") is not None
    return {
        "incident_id": "INC-" + alert["alert_id"][3:], "alert_id": alert["alert_id"], "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
        "detection_time": alert.get("time"), "traffic_source": alert.get("source"),
        "source_ip": addr("src"), "destination_ip": addr("dst"), "source_port": alert.get("sport") if has else None,
        "destination_port": alert.get("dport"), "protocol": alert.get("proto") if alert.get("proto") != "n/a" else None,
        "model_prediction": {"category": alert["category"], "confidence": alert.get("confidence"), "p_attack": alert.get("p_attack")},
        "severity": {"level": level, "method": "rule-based", "reasons": reasons},
        "observed_evidence": alert.get("evidence", {}),
        "related_alerts": {"total": related["total"], "alert_ids": [r["alert"]["alert_id"] for r in related["shown"]]},
        "ai_interpretation": analysis, "status": "open - unconfirmed, needs human review", "agent_run": run,
    }

def save(rep):
    os.makedirs(_dir(), exist_ok=True)
    with open(_path(rep["alert_id"]), "w") as fh: json.dump(rep, fh, indent=1)

def load(alert_id):
    try:
        with open(_path(alert_id)) as fh: return json.load(fh)
    except (FileNotFoundError, ValueError): return None

def to_markdown(r):
    na = lambda v: "not available" if v is None else v
    lines = [f"# Incident {r['incident_id']}", f"Status: {r['status']}", "",
             f"- Detected: {na(r['detection_time'])} ({na(r['traffic_source'])})",
             f"- Source: {na(r['source_ip'])}:{na(r['source_port'])}", f"- Destination: {na(r['destination_ip'])}:{na(r['destination_port'])}",
             f"- Protocol: {na(r['protocol'])}",
             f"- Model prediction: {r['model_prediction']['category']} (confidence {na(r['model_prediction']['confidence'])})",
             f"- Severity: {r['severity']['level']} ({'; '.join(r['severity']['reasons'])})",
             f"- Related alerts: {r['related_alerts']['total']}", "", "## Observed evidence"]
    lines += [f"- {k}: {na(v)}" for k, v in r["observed_evidence"].items()] or ["- not available"]
    lines += ["", "## AI interpretation (not verified)"]
    for k, v in r["ai_interpretation"].items():
        lines.append(f"### {k.replace('_', ' ').capitalize()}")
        lines += [f"- {x}" for x in v] if isinstance(v, list) else [v]
    run = r["agent_run"]
    lines += ["", f"_Model: {run['provider']}/{run['model']}, {run['duration_s']} s, tools executed: {', '.join(run['tools_executed']) or 'none'}_"]
    return "\n".join(lines) + "\n"
