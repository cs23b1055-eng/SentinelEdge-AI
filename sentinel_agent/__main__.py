"""python -m sentinel_agent list | stats | investigate ALERT_ID [--force]"""
import argparse, json, sys
from . import store

ap = argparse.ArgumentParser(prog="sentinel_agent"); sub = ap.add_subparsers(dest="cmd", required=True)
sub.add_parser("list"); sub.add_parser("stats")
p = sub.add_parser("investigate"); p.add_argument("alert_id"); p.add_argument("--force", action="store_true"); p.add_argument("--tools", action="store_true", help="let the model call the tools (more model calls)"); p.add_argument("--timeout", type=int, default=180)
a = ap.parse_args()
if a.cmd == "list":
    for x in store.recent(20): print(x["alert_id"], x["time"], x["category"], x["confidence"], x.get("dport"))
elif a.cmd == "stats":
    print(json.dumps(store.statistics(), indent=1))
else:
    from .investigator import investigate
    out = investigate(a.alert_id, force=a.force, use_tools=a.tools, timeout_seconds=a.timeout)
    print("SENTINEL_RESULT " + json.dumps(out))      # marker: the runtime may log to stdout too
    sys.exit(1 if out["status"] == "failed" else 0)
