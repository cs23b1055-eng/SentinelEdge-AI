"""Agent tests. SDK tests use a local scripted stand-in for the model: they test wiring, not model quality."""
import json, os, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import pytest
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
from sentinel_agent import report, store

def alert(i, category="DoS", dport=80, conf=0.99, src="10.0.0.5"):
    return {"alert_id": f"AL-{i:012x}", "time": "2026-12-17 10:00:00", "src": src, "sport": 4000 + i, "dst": "10.0.0.9", "dport": dport,
            "proto": "TCP", "category": category, "confidence": conf, "p_attack": conf, "source": "replay", "evidence": {"SYN Flag Count": 1.0},
            "true_label": "DoS Hulk"}

@pytest.fixture
def history(tmp_path, monkeypatch):
    p = tmp_path / "h.jsonl"
    p.write_text("\n".join([json.dumps(alert(1)), "not json", json.dumps({"alert_id": "bad"}), json.dumps(alert(2)),
                            json.dumps(alert(3, "PortScan", 22, src="10.0.0.7"))]) + "\n")
    monkeypatch.setenv("SENTINEL_HISTORY", str(p)); monkeypatch.setenv("SENTINEL_REPORTS", str(tmp_path / "reports"))
    return p

def test_store_skips_malformed_and_hides_ground_truth(history):
    al = store.load_alerts(); assert len(al) == 3 and all("true_label" not in a for a in al)

def test_store_rejects_bad_ids(history):
    for bad in ("../../etc/passwd", "AL-zz", "", "AL-000000000001; rm -rf /"):
        with pytest.raises(ValueError): store.get_alert(bad)
    with pytest.raises(KeyError): store.get_alert("AL-ffffffffffff")

def test_related_and_severity(history):
    r = store.related("AL-000000000001"); assert r["total"] == 2 and "same source address" in r["shown"][1]["linked_by"] and r["shown"][0]["linked_by"] == ["same destination address"]
    assert store.severity(alert(1), 1)[0] == "HIGH"
    assert store.severity(alert(1), 25)[0] == "CRITICAL"
    assert store.severity(alert(1, "PortScan", conf=0.6), 0)[0] == "LOW"

def test_report_never_invents_addresses(history):
    a = dict(alert(1), src="dataset", dst="dataset", proto="n/a")
    r = report.build(a, {"total": 0, "shown": []}, "HIGH", [], {"summary": "s"}, {"provider": "p", "model": "m", "duration_s": 1, "tools_executed": []})
    assert r["source_ip"] is None and r["destination_ip"] is None and r["source_port"] is None and r["protocol"] is None
    assert "not available" in report.to_markdown(r)

# ---------------- through the real SDK
ANSWER = {"summary": "scripted", "why_flagged": "scripted", "alternative_explanations": [], "investigation_steps": ["check logs"], "recommended_actions": ["review"]}

class Model(BaseHTTPRequestHandler):
    mode = "tool"; seen = []
    def log_message(self, *a): pass
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"]))); Model.seen.append(body)
        if Model.mode == "http500":
            self.send_response(500); self.end_headers(); return
        names = [t["function"]["name"] for t in body.get("tools") or []]
        done = any(m.get("role") == "tool" for m in body["messages"])
        target = next((n for n in names if "get_alert_details" in n), None)
        msg = {"role": "assistant", "content": "not json" if Model.mode == "prose" else json.dumps(ANSWER)}
        if Model.mode == "tool" and target and not done:
            msg = {"role": "assistant", "content": None, "tool_calls": [{"id": "c1", "type": "function",
                   "function": {"name": target, "arguments": json.dumps({"alert_id": "AL-000000000001"})}}]}
        forced = next((t["function"] for t in body.get("tools") or [] if t["function"]["name"] == "submit_output"), None)
        if forced and Model.mode != "prose":      # typed internal calls; the closure judge needed the JSON in "content" too
            props = forced["parameters"].get("properties", {})
            args = None
            if "satisfied" in props: args = {"satisfied": True, "next_action": "close", "final_answer": json.dumps(ANSWER)}
            elif "status" in props: args = {"status": "final_answer"}
            if args:
                msg = {"role": "assistant", "content": json.dumps(args) if "satisfied" in args else None, "tool_calls": [{"id": "s1", "type": "function",
                       "function": {"name": "submit_output", "arguments": json.dumps(args)}}]}
        out = json.dumps({"id": "x", "object": "chat.completion", "model": "scripted", "choices": [{"index": 0, "message": msg,
                          "finish_reason": "tool_calls" if msg.get("tool_calls") else "stop"}], "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)

@pytest.fixture
def sdk(history, tmp_path, monkeypatch):
    pytest.importorskip("openminion")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Model); threading.Thread(target=srv.serve_forever, daemon=True).start()
    cfg = {"agents": {"openminion": {"name": "openminion", "provider": "openai", "default_channel": "console"}}, "default_agent": "openminion",
           "providers": {"openai": {"api_key_env": "OPENAI_API_KEY", "base_url": f"http://127.0.0.1:{srv.server_port}/v1", "model": "scripted", "timeout_seconds": 10}},
           "storage": {"backend": "sqlite", "path": str(tmp_path / "om.db")}}
    path = tmp_path / "agents.json"; path.write_text(json.dumps(cfg))
    monkeypatch.setenv("HOME", str(tmp_path)); monkeypatch.setenv("OPENAI_API_KEY", "placeholder"); monkeypatch.setenv("SENTINEL_AGENT_CONFIG", str(path))
    Model.seen = []; yield Model
    srv.shutdown()

def test_sdk_tool_execution_report_and_cache(sdk):
    from sentinel_agent.investigator import investigate
    sdk.mode = "tool"; out = investigate("AL-000000000001", use_tools=True, timeout_seconds=90)
    assert out["status"] == "ok", out
    assert "get_alert_details" in out["report"]["agent_run"]["tools_executed"], out
    n = len(sdk.seen); assert investigate("AL-000000000001")["status"] == "cached" and len(sdk.seen) == n

@pytest.mark.parametrize("mode", ["http500", "prose"])
def test_sdk_failures_are_reported_not_raised(sdk, mode):
    from sentinel_agent.investigator import investigate
    sdk.mode = mode; out = investigate("AL-000000000001", timeout_seconds=90)
    assert out["status"] == "failed" and report.load("AL-000000000001") is None, out

def test_reply_without_reading_the_alert_is_discarded(sdk):
    from sentinel_agent.investigator import investigate
    sdk.mode = "notool"; out = investigate("AL-000000000001", use_tools=True, timeout_seconds=90)
    assert out["status"] == "failed" and report.load("AL-000000000001") is None, out

def test_direct_mode_sends_evidence_and_no_tools(sdk):
    from sentinel_agent.investigator import investigate
    sdk.mode = "notool"; out = investigate("AL-000000000001", timeout_seconds=90)
    assert out["status"] == "ok" and out["report"]["agent_run"]["mode"] == "direct" and out["report"]["agent_run"]["tools_executed"] == [], out
    offered = {t["function"]["name"] for b in sdk.seen for t in b.get("tools") or []}
    assert not any("get_alert_details" in n or "related" in n for n in offered), offered
    sent = json.dumps(sdk.seen); assert "SYN Flag Count = 1.0" in sent and "DoS Hulk" not in sent

def test_unknown_alert_fails_safely(history):
    pytest.importorskip("openminion")
    from sentinel_agent.investigator import investigate
    assert investigate("AL-ffffffffffff")["status"] == "failed"

def test_units_are_stated_for_the_model():
    pytest.importorskip("openminion")
    from sentinel_agent.investigator import _measure
    assert _measure("Flow Duration", 834977.0) == "Flow Duration = 0.834977 seconds"
    assert _measure("Flow Duration", None) == "Flow Duration = None"

def test_nested_answer_is_unwrapped():
    pytest.importorskip("openminion")
    from sentinel_agent.investigator import Analysis
    assert Analysis.model_validate({"answer": ANSWER}).summary == "scripted"
    with pytest.raises(ValueError): Analysis.model_validate({"answer": "text"})
