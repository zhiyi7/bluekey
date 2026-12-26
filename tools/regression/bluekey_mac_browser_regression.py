# /// script
# requires-python = ">=3.11"
# dependencies = ["fido2>=2,<3"]
# ///
"""Local RP for real macOS BlueKey provider: Chrome → Edge → Chrome."""
import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from secrets import token_bytes

from fido2.server import Fido2Server
from fido2.webauthn import PublicKeyCredentialRpEntity, PublicKeyCredentialUserEntity

PHASES = (
    ("Chrome", "register", "注册一条 BlueKey 测试通行密钥"),
    ("Chrome", "authenticate", "用刚注册的 BlueKey 通行密钥登录。保持 Chrome 开着"),
    ("Edge", "authenticate", "切到 Edge，用同一条 BlueKey 通行密钥登录"),
    ("Chrome", "authenticate", "Edge 保持打开。在原来的 Chrome 中再次登录"),
)
PAGE = """<!doctype html><html lang="zh"><meta charset="utf-8">
<title>BlueKey macOS 多浏览器回归</title>
<h1>BlueKey macOS 多浏览器回归</h1>
<p>每一步都在系统选择器中选择 BlueKey，不要选择系统钥匙串、手机或 USB 安全密钥。</p>
<p>按顺序使用 Chrome、Edge 和原 Chrome 窗口。测试时保持两个浏览器运行。</p>
<p id="stage"></p><button id="refresh">读取当前步骤</button>
<button id="do">开始当前步骤</button><pre id="status"></pre>
<script type="module">
const byId = id => document.getElementById(id);
let current;
async function json(path, value) {
  const options = value === undefined ? {cache: "no-store"} :
    {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify(value)};
  const reply = await fetch(path, options);
  const data = await reply.json();
  if (!reply.ok) throw new Error(data.error);
  return data;
}
async function refresh() {
  current = await json("/phase");
  byId("stage").textContent = current.text;
  byId("do").disabled = current.done;
}
byId("refresh").onclick = () => refresh().catch(e => byId("status").textContent = e.message);
byId("do").onclick = async () => {
  byId("do").disabled = true;
  try {
    const {kind, options} = await json("/begin", {phase:current.phase});
    const result = kind === "register" ?
      await navigator.credentials.create({publicKey:PublicKeyCredential.parseCreationOptionsFromJSON(options)}) :
      await navigator.credentials.get({publicKey:PublicKeyCredential.parseRequestOptionsFromJSON(options)});
    if (!result) throw new Error("系统没有返回凭据");
    const confirmed = window.confirm("刚才确认完成的是 BlueKey 扩展，不是其他通行密钥提供方？");
    if (!confirmed) throw new Error("未确认 BlueKey。该步骤不算通过。");
    const verdict = await json("/finish", {phase:current.phase, response:result.toJSON()});
    byId("status").textContent = verdict.text;
    await refresh();
  } catch (e) {
    byId("status").textContent = e.name + ": " + e.message;
    byId("do").disabled = false;
  }
};
await refresh();
</script></html>"""


def browser_name(agent):
    if "Edg/" in agent:
        return "Edge"
    if "Chrome/" in agent and not any(x in agent for x in ("OPR/", "Chromium/")):
        return "Chrome"
    return "other"


class Run:
    def __init__(self, origin):
        self.phase = 0
        self.pending = None
        self.auth_data = None
        self.server = Fido2Server(
            PublicKeyCredentialRpEntity(name="BlueKey local regression", id="localhost"),
            verify_origin=lambda candidate: candidate == origin,
        )
        self.user = PublicKeyCredentialUserEntity(id=token_bytes(16), name="bluekey-regression",
                                                   display_name="Temporary BlueKey regression user")

    def status(self):
        passed = self.phase == len(PHASES)
        return {"phase": self.phase, "done": passed,
                "text": "PASS Chrome → Edge → Chrome：注册及 3 次登录均通过服务器验证"
                if passed else f"{self.phase + 1}/{len(PHASES)} · " + PHASES[self.phase][0] +
                "：" + PHASES[self.phase][2]}

    def expected(self, phase, agent):
        if self.phase >= len(PHASES) or phase != self.phase:
            raise ValueError("步骤已变化。请刷新当前步骤。")
        browser, kind, _ = PHASES[self.phase]
        if browser_name(agent) != browser:
            raise ValueError(f"请在 {browser} 完成此步骤。")
        return kind

    def begin(self, phase, agent):
        kind = self.expected(phase, agent)
        self.pending = None
        if kind == "register":
            options, state = self.server.register_begin(self.user, resident_key_requirement="required",
                                                        user_verification="required")
        else:
            # Discoverable flow: no allow-list. Server verifies only this run's registered key.
            options, state = self.server.authenticate_begin(user_verification="required")
        self.pending = (phase, state)
        return {"kind": kind, "options": dict(options)["publicKey"]}

    def finish(self, phase, agent, response):
        kind = self.expected(phase, agent)
        if self.pending is None or self.pending[0] != phase:
            raise ValueError("这一步没有未使用的挑战。")
        _, state = self.pending
        self.pending = None
        if kind == "register":
            auth = self.server.register_complete(state, response)
            if auth.credential_data is None or int(auth.flags) & 0x18 != 0x18:
                raise ValueError("注册缺少可用凭据或预期的 BE/BS 兼容位。")
            self.auth_data = auth
        else:
            self.server.authenticate_complete(state, [self.auth_data.credential_data], response)
        self.phase += 1
        result = f"PASS {PHASES[phase][0]} {kind} ({self.phase}/{len(PHASES)})"
        print(result, flush=True)
        return {"text": result}


def handler(run, host, origin):
    class Handler(BaseHTTPRequestHandler):
        def reply(self, status, data, content_type="application/json"):
            body = json.dumps(data, ensure_ascii=False).encode() if content_type == "application/json" else data
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.headers.get("Host") != host:
                self.reply(400, {"error": "Use the exact localhost address."})
            elif self.path == "/":
                self.reply(200, PAGE.encode(), "text/html; charset=utf-8")
            elif self.path == "/phase":
                self.reply(200, run.status())
            else:
                self.reply(404, {"error": "Not found"})

        def do_POST(self):
            try:
                if self.headers.get("Host") != host or self.headers.get("Origin") != origin:
                    raise ValueError("Use this local test page.")
                length = int(self.headers.get("Content-Length", 0))
                if not 0 < length <= 65536:
                    raise ValueError("Invalid request length")
                payload = json.loads(self.rfile.read(length))
                agent = self.headers.get("User-Agent", "")
                phase = payload["phase"]
                if self.path == "/begin":
                    body = run.begin(phase, agent)
                elif self.path == "/finish":
                    body = run.finish(phase, agent, payload["response"])
                else:
                    self.reply(404, {"error": "Not found"})
                    return
                self.reply(200, body)
            except (ValueError, TypeError, KeyError) as exc:
                self.reply(400, {"error": str(exc)})

    return Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8713)
    args = parser.parse_args()
    host = f"localhost:{args.port}"
    origin = f"http://{host}"
    with HTTPServer(("127.0.0.1", args.port), handler(Run(origin), host, origin)) as httpd:
        print(f"在 Chrome 和 Edge 打开 {origin}，均选择 BlueKey。结束后从 BlueKey 管理页按 localhost 和用户名删除测试凭据。", flush=True)
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
