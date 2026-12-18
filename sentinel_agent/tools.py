"""OpenMinion tools. All read-only; inputs validated; no shell, file-write or network access."""
import json
from openminion import tool
from . import store

CALLS = []   # names of tools the runtime actually executed, for the audit trail

def _run(name, fn):
    CALLS.append(name)
    try: return json.dumps(fn())
    except (KeyError, ValueError) as e: return json.dumps({"error": str(e)})

@tool(min_scope="READ_ONLY", idempotent=True)
def get_alert_details(alert_id: str) -> str:
    """Return the stored record and flow evidence for one alert id."""
    return _run("get_alert_details", lambda: store.get_alert(alert_id))

@tool(min_scope="READ_ONLY", idempotent=True)
def investigate_related_alerts(alert_id: str) -> str:
    """Return other alerts that share an address, port or category with this alert."""
    def fn():
        r = store.related(alert_id, 5)
        return {"total": r["total"], "examples": [{"alert_id": x["alert"]["alert_id"], "category": x["alert"]["category"],
                "dport": x["alert"].get("dport"), "src": x["alert"].get("src"), "linked_by": x["linked_by"]} for x in r["shown"]]}
    return _run("investigate_related_alerts", fn)

@tool(min_scope="READ_ONLY", idempotent=True)
def get_attack_statistics() -> str:
    """Return alert counts by predicted category and destination port."""
    return _run("get_attack_statistics", store.statistics)

ALL_TOOLS = [get_alert_details, investigate_related_alerts, get_attack_statistics]
