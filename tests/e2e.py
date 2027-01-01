#!/usr/bin/env python3
"""Full-stack E2E: Rust agent (Linux build) + Node relay + Node client.

Covers pairing with local approval, permission tiers, shell exec with
confirmation, correction feedback, denied confirmation, file sandbox
(incl. traversal denial), chunked upload/download with SHA-256 verify
and resume, interactive terminal, pause/emergency stop, and audit log
presence. The client negotiates protocol v2 (session.hello) and falls
back to v1 against older agents, so this also exercises that fallback.

Usage: python3 tests/e2e.py [path-to-agent-binary]
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AGENT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "target/debug/MuseDesk")
RELAY_PORT = 18787
UI_PORT = 18765
TOKEN = "e2e-test-relay-token"

passed = []
failed = []


def check(name, cond, detail=""):
    if cond:
        passed.append(name)
        print(f"  ok  {name}")
    else:
        failed.append(name)
        print(f"FAIL  {name}  {detail}")


def http(method, url, body=None, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode() or "{}")


def main():
    tmp = tempfile.mkdtemp(prefix="2bdesk-e2e-")
    data_dir = os.path.join(tmp, "data")
    root_dir = os.path.join(tmp, "root")
    os.makedirs(root_dir)
    with open(os.path.join(root_dir, "hello.txt"), "w") as f:
        f.write("salam donya\n")

    relay_env = dict(os.environ, PORT=str(RELAY_PORT), HOST="127.0.0.1", RELAY_TOKEN=TOKEN)
    relay = subprocess.Popen(
        ["node", os.path.join(ROOT, "relay/relay.mjs")],
        env=relay_env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    agent_env = dict(os.environ)
    for prefix in ("MUSEDESK", "2BDESK"):
        agent_env.update({
            f"{prefix}_DATA": data_dir,
            f"{prefix}_ROOT": root_dir,
            f"{prefix}_RELAY": f"http://127.0.0.1:{RELAY_PORT}",
            f"{prefix}_RELAY_TOKEN": TOKEN,
            f"{prefix}_UI_PORT": str(UI_PORT),
            f"{prefix}_TEST_MODE": "1",
        })
    agent = subprocess.Popen(
        [AGENT], env=agent_env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    client_state = os.path.join(tmp, "client.json")
    client_env = dict(os.environ, **{
        "MUSEDESK_CLIENT_STATE": client_state,
        "2BDESK_CLIENT_STATE": client_state,
    })
    client_js = os.path.join(ROOT, "client/musedesk-client.mjs")

    def client(*args, timeout=90):
        return subprocess.run(
            ["node", client_js, *args],
            env=client_env, capture_output=True, text=True, timeout=timeout,
        )

    try:
        # wait for UI
        ui_token = None
        for _ in range(50):
            cfg = os.path.join(data_dir, "config.json")
            if os.path.exists(cfg):
                with open(cfg) as f:
                    ui_token = json.load(f)["ui_token"]
                break
            time.sleep(0.2)
        check("agent started, config created", ui_token is not None)
        # Send both header spellings; agent may accept either.
        auth = {"X-2BDesk-Token": ui_token, "X-MuseDesk-Token": ui_token}
        ui = f"http://127.0.0.1:{UI_PORT}"

        status, _ = http("GET", ui + "/api/state")
        check("UI API rejects missing token", status == 401, f"got {status}")
        # DNS-rebinding style Host and cross-site Origin must be rejected
        # even with a valid token.
        status, _ = http("GET", ui + "/api/state",
                         headers={**auth, "Host": f"127.0.0.1.evil.example:{UI_PORT}"})
        check("UI rejects lookalike Host", status == 401, f"got {status}")
        status, _ = http("POST", ui + "/api/pause", {"paused": True},
                         {**auth, "Origin": "http://evil.example"})
        check("UI rejects cross-site Origin", status == 401, f"got {status}")
        status, state = http("GET", ui + "/api/state", headers=auth)
        check("UI state ok", status == 200 and state["clients"] == [])

        # pairing: start code, run client pair in background, approve locally
        http("POST", ui + "/api/pair/start", {}, auth)
        _, state = http("GET", ui + "/api/state", headers=auth)
        code = state["pairing"]["code"]
        check("pairing code issued", bool(code), str(state["pairing"]))

        pair_proc = subprocess.Popen(
            ["node", client_js, "pair",
             "--relay", f"http://127.0.0.1:{RELAY_PORT}", "--code", code,
             "--name", "Muse", "--relay-token", TOKEN],
            env=client_env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        approved = False
        for _ in range(100):
            _, state = http("GET", ui + "/api/state", headers=auth)
            if state["pending"]:
                pid = state["pending"][0]["id"]
                http("POST", f"{ui}/api/pending/{pid}/approve", {}, auth)
                approved = True
                break
            if pair_proc.poll() is not None:
                break
            time.sleep(0.2)
        out, _ = pair_proc.communicate(timeout=30)
        check("pairing approved locally", approved)
        check("client paired", pair_proc.returncode == 0, out)

        _, state = http("GET", ui + "/api/state", headers=auth)
        check("client registered as observe",
              len(state["clients"]) == 1 and state["clients"][0]["tier"] == "observe",
              str(state["clients"]))
        fingerprint = state["clients"][0]["fingerprint"]

        r = client("call", "ping")
        check("ping", r.returncode == 0 and '"pong": true' in r.stdout, r.stdout + r.stderr)
        r = client("call", "system.info")
        check("system.info", r.returncode == 0 and "hostname" in r.stdout, r.stdout[:200])
        r = client("call", "process.list", '{"limit":5}')
        check("process.list", r.returncode == 0 and "processes" in r.stdout, r.stdout[:200])
        # Observe must not read file contents.
        r = client("call", "file.read", json.dumps({"path": os.path.join(root_dir, "hello.txt")}))
        check("file.read denied at observe tier",
              r.returncode != 0 and "permission_denied" in (r.stdout + r.stderr),
              r.stdout + r.stderr)

        # observe tier: shell must be denied outright
        r = client("shell", "echo should-not-run")
        check("shell denied at observe tier", r.returncode != 0 and "permission_denied" in (r.stdout + r.stderr),
              r.stdout + r.stderr)

        # panel chat <-> paired client, at observe tier (chat.* is Observe)
        status, resp = http("POST", ui + "/api/chat/conversations", {}, auth)
        conv = resp.get("conversation", {})
        conv_id = conv.get("id")
        check("chat create", status == 200 and resp.get("ok") and bool(conv_id), str(resp))
        status, resp = http("POST", f"{ui}/api/chat/conversations/{conv_id}/messages",
                            {"text": "سلام میوز، این پیام پنل است"}, auth)
        check("chat panel message",
              status == 200 and resp["message"]["role"] == "user"
              and resp["message"]["delivered"] is False
              and resp["conversation"]["title"].startswith("سلام میوز"),
              str(resp))
        status, resp = http("GET", ui + "/api/chat/conversations", headers=auth)
        check("chat list metadata",
              status == 200 and len(resp["conversations"]) == 1
              and resp["conversations"][0]["message_count"] == 1
              and resp["conversations"][0]["undelivered_count"] == 1,
              str(resp))
        status, _ = http("GET", ui + "/api/chat/conversations")
        check("chat list rejects missing token", status == 401, f"got {status}")
        r = client("call", "chat.poll", "{}")
        check("chat.poll collects panel message",
              r.returncode == 0 and "سلام میوز" in r.stdout and conv_id in r.stdout,
              r.stdout + r.stderr)
        r = client("call", "chat.poll", "{}")
        polled = json.loads(r.stdout) if r.returncode == 0 else {}
        check("chat.poll second time empty (delivered)",
              polled.get("messages") == [] and polled.get("has_more") is False,
              r.stdout + r.stderr)
        r = client("call", "chat.reply",
                   json.dumps({"conv_id": conv_id, "text": "سلام! پیامت رسید."}))
        check("chat.reply", r.returncode == 0 and "پیامت رسید" in r.stdout,
              r.stdout + r.stderr)
        r = client("call", "chat.reply",
                   json.dumps({"conv_id": "no-such-conv", "text": "hi"}))
        check("chat.reply unknown conversation",
              r.returncode != 0 and "chat_not_found" in (r.stdout + r.stderr),
              r.stdout + r.stderr)
        r = client("call", "chat.list", "{}")
        check("chat.list", r.returncode == 0 and conv_id in r.stdout, r.stdout + r.stderr)
        status, resp = http("GET", f"{ui}/api/chat/conversations/{conv_id}", headers=auth)
        msgs = resp.get("conversation", {}).get("messages", [])
        check("chat panel sees muse reply",
              status == 200 and [m["role"] for m in msgs] == ["user", "muse"]
              and msgs[0]["delivered"] is True,
              str(resp))
        check("chats.json persisted",
              os.path.exists(os.path.join(data_dir, "chats.json")))
        status, resp = http("DELETE", f"{ui}/api/chat/conversations/{conv_id}", headers=auth)
        check("chat delete", status == 200 and resp.get("ok"), str(resp))
        status, _ = http("GET", f"{ui}/api/chat/conversations/{conv_id}", headers=auth)
        check("chat deleted conversation 404", status == 404, f"got {status}")

        # upgrade to act; file reads work, shell needs local confirmation
        http("POST", f"{ui}/api/clients/{fingerprint}/tier", {"tier": "act"}, auth)
        r = client("call", "file.list", "{}")
        check("file.list sees hello.txt", "hello.txt" in r.stdout, r.stdout[:300])
        r = client("call", "file.read", json.dumps({"path": os.path.join(root_dir, "hello.txt")}))
        check("file.read", "salam donya" in r.stdout, r.stdout[:300])
        r = client("call", "file.read", '{"path":"/etc/passwd"}')
        check("file.read outside roots denied", r.returncode != 0 and "permission_denied" in (r.stdout + r.stderr),
              r.stdout + r.stderr)
        r = client("call", "file.read", json.dumps({"path": os.path.join(root_dir, "..", "data", "config.json")}))
        check("path traversal denied", r.returncode != 0, r.stdout + r.stderr)
        # project.open editor must be an allowlist, not arbitrary execution.
        http("POST", ui + "/api/projects/add", {"name": "demo", "path": root_dir}, auth)
        r = client("call", "project.open", '{"name":"demo","editor":"powershell"}')
        check("project.open arbitrary editor denied",
              r.returncode != 0 and "permission_denied" in (r.stdout + r.stderr),
              r.stdout + r.stderr)
        long_command = "echo " + ("x" * 300) + "; echo salam-2bdesk-TAIL"
        shell_proc = subprocess.Popen(
            ["node", client_js, "shell", long_command],
            env=client_env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        approved = False
        for _ in range(100):
            _, state = http("GET", ui + "/api/state", headers=auth)
            if state["pending"]:
                check("shell pending summary shows full command tail",
                      "salam-2bdesk-TAIL" in state["pending"][0]["summary"],
                      str(state["pending"])[:300])
                http("POST", f"{ui}/api/pending/{state['pending'][0]['id']}/approve", {}, auth)
                approved = True
                break
            time.sleep(0.2)
        out, _ = shell_proc.communicate(timeout=60)
        check("shell approved + executed", approved and "salam-2bdesk-TAIL" in out, out)

        # denied confirmation path
        shell_proc = subprocess.Popen(
            ["node", client_js, "shell", "echo nope"],
            env=client_env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        for _ in range(100):
            _, state = http("GET", ui + "/api/state", headers=auth)
            if state["pending"]:
                http("POST", f"{ui}/api/pending/{state['pending'][0]['id']}/deny", {}, auth)
                break
            time.sleep(0.2)
        out, _ = shell_proc.communicate(timeout=60)
        check("shell denied by user", shell_proc.returncode != 0 and "denied_by_user" in out, out)

        # correction flow: user asks for a change instead of approving;
        # client must exit 3 and surface the feedback verbatim.
        feedback = "Use the Documents folder, not Desktop."
        shell_proc = subprocess.Popen(
            ["node", client_js, "shell", "echo correct-me"],
            env=client_env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        corrected = False
        correction_detail = "no pending request appeared"
        for _ in range(100):
            _, state = http("GET", ui + "/api/state", headers=auth)
            if state["pending"]:
                pid = state["pending"][0]["id"]
                # Endpoint naming is the agent's; try the plausible routes.
                for route, body in (
                    (f"/api/pending/{pid}/correct", {"feedback": feedback}),
                    (f"/api/pending/{pid}/correction", {"feedback": feedback}),
                    (f"/api/pending/{pid}/request-correction", {"feedback": feedback}),
                    (f"/api/pending/{pid}/correct", {"message": feedback}),
                ):
                    status, resp = http("POST", ui + route, body, auth)
                    correction_detail = f"{route} -> {status} {resp}"
                    if status == 200:
                        corrected = True
                        break
                break
            if shell_proc.poll() is not None:
                break
            time.sleep(0.2)
        if not corrected:
            # Unblock the pending request so the client can exit; the
            # checks below then fail cleanly against an agent without a
            # correction endpoint instead of hanging the harness.
            _, state = http("GET", ui + "/api/state", headers=auth)
            if state["pending"]:
                http("POST", f"{ui}/api/pending/{state['pending'][0]['id']}/deny", {}, auth)
        out, _ = shell_proc.communicate(timeout=60)
        check("correction endpoint accepted feedback", corrected, correction_detail)
        check("correction_requested exit 3 + verbatim feedback",
              shell_proc.returncode == 3 and "correction_requested" in out
              and feedback in out,
              f"rc={shell_proc.returncode} out={out}")

        # trust window + trusted tier skips confirmation
        http("POST", f"{ui}/api/clients/{fingerprint}/tier", {"tier": "trusted"}, auth)
        http("POST", ui + "/api/trust", {"minutes": 5}, auth)
        r = client("shell", "echo trusted-ok")
        check("trusted shell without confirm", r.returncode == 0 and "trusted-ok" in r.stdout,
              r.stdout + r.stderr)
        r = client("call", "file.write",
                   json.dumps({"path": os.path.join(root_dir, "out.txt"), "text": "written by Muse\n"}))
        check("file.write in root", r.returncode == 0 and os.path.exists(os.path.join(root_dir, "out.txt")),
              r.stdout + r.stderr)
        r = client("call", "file.hash", json.dumps({"path": os.path.join(root_dir, "out.txt")}))
        check("file.hash", r.returncode == 0 and "sha256" in r.stdout, r.stdout)
        # chunked upload/download (>2 x 512KiB chunks) with hash verify
        payload = bytes((i * 31 + 7) % 256 for i in range(512 * 1024 * 2 + 12345))
        payload_sha = hashlib.sha256(payload).hexdigest()
        local_payload = os.path.join(tmp, "payload.bin")
        with open(local_payload, "wb") as f:
            f.write(payload)
        remote_payload = os.path.join(root_dir, "payload.bin")
        r = client("upload", local_payload, remote_payload)
        check("chunk upload verified",
              r.returncode == 0 and payload_sha in r.stdout
              and os.path.exists(remote_payload)
              and hashlib.sha256(open(remote_payload, "rb").read()).hexdigest() == payload_sha,
              r.stdout + r.stderr)
        local_download = os.path.join(tmp, "downloaded.bin")
        with open(local_download, "wb") as f:
            f.write(payload[:100_000])  # partial file, resume from here
        r = client("download", remote_payload, local_download, "--resume")
        check("chunk download --resume verified",
              r.returncode == 0 and payload_sha in r.stdout
              and open(local_download, "rb").read() == payload,
              r.stdout + r.stderr)

        # Broken symlink inside the root pointing outside must not become
        # a write target outside the root.
        outside = os.path.join(tmp, "outside.txt")
        os.symlink(outside, os.path.join(root_dir, "escape.txt"))
        r = client("call", "file.write",
                   json.dumps({"path": os.path.join(root_dir, "escape.txt"), "text": "escaped\n"}))
        check("broken symlink write denied",
              r.returncode != 0 and not os.path.exists(outside), r.stdout + r.stderr)
        # Shortcut files can execute code through handlers: not openable.
        with open(os.path.join(root_dir, "evil.lnk"), "w") as f:
            f.write("not a real shortcut")
        r = client("call", "file.open", json.dumps({"path": os.path.join(root_dir, "evil.lnk")}))
        check("file.open .lnk denied",
              r.returncode != 0 and "permission_denied" in (r.stdout + r.stderr),
              r.stdout + r.stderr)

        # interactive terminal
        r = client("call", "terminal.create", '{"shell":"sh"}')
        term_id = None
        try:
            parsed = json.loads(r.stdout)
            term_id = parsed.get("id") or parsed.get("result", {}).get("id")
        except Exception:
            pass
        check("terminal.create", term_id is not None, r.stdout + r.stderr)
        if term_id:
            client("call", "terminal.write", json.dumps({"id": term_id, "data": "echo term-hello\n"}))
            time.sleep(0.7)
            r = client("call", "terminal.poll", json.dumps({"id": term_id, "offset": 0}))
            check("terminal echo", "term-hello" in r.stdout, r.stdout)
            r = client("call", "terminal.kill", json.dumps({"id": term_id}))
            check("terminal.kill", r.returncode == 0, r.stdout + r.stderr)

        # pause / emergency stop
        http("POST", ui + "/api/pause", {"paused": True}, auth)
        r = client("call", "system.info")
        check("paused denies commands", r.returncode != 0 and "paused" in (r.stdout + r.stderr),
              r.stdout + r.stderr)
        r = client("call", "ping")
        check("ping reports paused", r.returncode == 0 and '"paused": true' in r.stdout, r.stdout)
        http("POST", ui + "/api/pause", {"paused": False}, auth)
        r = client("call", "system.info")
        check("resumed", r.returncode == 0, r.stdout[:200])

        # audit log hash chain exists
        audit_path = os.path.join(data_dir, "audit.log")
        lines = open(audit_path).read().strip().splitlines()
        check("audit log written", len(lines) >= 10, f"{len(lines)} lines")
        entries = [json.loads(l) for l in lines]
        chain_ok = all(
            entries[i]["prev"] == entries[i - 1]["hash"] for i in range(1, len(entries))
        )
        check("audit hash chain intact", chain_ok)

        # revoke
        http("POST", f"{ui}/api/clients/{fingerprint}/revoke", {}, auth)
        _, state = http("GET", ui + "/api/state", headers=auth)
        check("revoke removes client", state["clients"] == [], str(state["clients"]))
    finally:
        agent.terminate()
        relay.terminate()
        try:
            agent.wait(timeout=5)
            relay.wait(timeout=5)
        except subprocess.TimeoutExpired:
            agent.kill()
            relay.kill()
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"\n{len(passed)} passed, {len(failed)} failed")
    if failed:
        print("failed:", ", ".join(failed))
        sys.exit(1)


if __name__ == "__main__":
    main()
