#!/usr/bin/env python3
"""Bouncer: a repo guard that catches a leaked secret before it ships.

It runs on a Fly.io Sprite. Every GitHub call goes through the Sprite's GitHub
connector (http://sprite.internal/v1/gateway/github/<id>), so no GitHub token
exists inside this machine at all.

GET  /            the page
POST /scan        {"repo": "owner/name"} -> scan, then open an issue with what it found
GET  /healthz
"""
from __future__ import annotations

import base64
import json
import os
import re
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

GATEWAY = os.environ.get(
    "GITHUB_GATEWAY", "http://sprite.internal/v1/gateway/github/hDxhhZ4PM7uzd057_tKqJQ"
)
PORT = int(os.environ.get("PORT", "8080"))
MAX_FILES = int(os.environ.get("BOUNCER_MAX_FILES", "40"))
MAX_BYTES = int(os.environ.get("BOUNCER_MAX_BYTES", "200000"))

# Each rule is (name, regex, what to do about it).
RULES = [
    ("Stripe live secret key", re.compile(r"sk_live_[0-9A-Za-z]{20,}"), "Rotate the key in the Stripe dashboard now, then remove it from the file and load it from the environment."),
    ("AWS access key id", re.compile(r"AKIA[0-9A-Z]{16}"), "Deactivate the key in IAM, issue a new one, and keep it out of the repo."),
    ("GitHub token", re.compile(r"gh[pousr]_[0-9A-Za-z]{30,}"), "Revoke the token in GitHub settings and replace it with a fine-grained one stored as a secret."),
    ("Slack token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"), "Revoke the token in the Slack app settings."),
    ("Google API key", re.compile(r"AIza[0-9A-Za-z_\-]{35}"), "Restrict or rotate the key in the Google Cloud console."),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "Treat the key as compromised, rotate the pair, and never commit it."),
    ("Postgres URL with a password", re.compile(r"postgres(?:ql)?://[^:\s]+:[^@\s]{6,}@"), "Move the connection string to a secret store and rotate the database password."),
]

SKIP_EXT = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".woff", ".woff2", ".ttf", ".mp4", ".mp3", ".lock")


def gh(path: str, method: str = "GET", body: dict | None = None) -> tuple[int, dict | list | str]:
    url = GATEWAY + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Accept": "application/vnd.github+json",
        "Content-Type": "application/json",
        "User-Agent": "bouncer-sprite/1.0",
    })
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            raw = resp.read().decode("utf-8", "replace")
            try:
                return resp.status, json.loads(raw)
            except json.JSONDecodeError:
                return resp.status, raw
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def redact(secret: str) -> str:
    if len(secret) <= 12:
        return secret[:3] + "..."
    return f"{secret[:8]}...{secret[-4:]}"


def scan_text(path: str, text: str) -> list[dict]:
    hits = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if len(line) > 4000:
            continue
        for name, pattern, advice in RULES:
            match = pattern.search(line)
            if not match:
                continue
            hits.append({
                "file": path,
                "line": lineno,
                "rule": name,
                "match": redact(match.group(0)),
                "advice": advice,
            })
    return hits


def scan_repo(repo: str) -> dict:
    status, meta = gh(f"/repos/{repo}")
    if status != 200 or not isinstance(meta, dict):
        return {"error": f"cannot read {repo}: HTTP {status}", "repo": repo}
    branch = meta.get("default_branch", "main")
    status, tree = gh(f"/repos/{repo}/git/trees/{branch}?recursive=1")
    if status != 200 or not isinstance(tree, dict):
        return {"error": f"cannot list {repo} at {branch}: HTTP {status}", "repo": repo}
    files = [n for n in tree.get("tree", []) if n.get("type") == "blob"]
    files = [n for n in files if not n["path"].endswith(SKIP_EXT) and (n.get("size") or 0) < MAX_BYTES]
    files = files[:MAX_FILES]

    findings: list[dict] = []
    scanned = 0
    for node in files:
        status, blob = gh(f"/repos/{repo}/contents/{node['path']}?ref={branch}")
        if status != 200 or not isinstance(blob, dict):
            continue
        if blob.get("encoding") != "base64":
            continue
        try:
            text = base64.b64decode(blob.get("content", "")).decode("utf-8", "replace")
        except Exception:
            continue
        scanned += 1
        findings.extend(scan_text(node["path"], text))
    return {"repo": repo, "branch": branch, "files_listed": len(tree.get("tree", [])),
            "files_scanned": scanned, "findings": findings}


def open_issue(repo: str, result: dict) -> str:
    findings = result.get("findings") or []
    if not findings:
        return ""
    lines = [
        "Bouncer scanned this repository and found secrets that are readable in the repo.",
        "",
        f"Files scanned: {result['files_scanned']} of {result['files_listed']} in the tree.",
        "",
        "| File | Line | What | Value |",
        "| --- | --- | --- | --- |",
    ]
    for f in findings:
        lines.append(f"| `{f['file']}` | {f['line']} | {f['rule']} | `{f['match']}` |")
    lines += ["", "## What to do", ""]
    seen = set()
    for f in findings:
        if f["rule"] in seen:
            continue
        seen.add(f["rule"])
        lines.append(f"- **{f['rule']}**: {f['advice']}")
    lines += ["", "Found by Bouncer, a Sprite-hosted agent using the Fly.io GitHub connector. "
                  "The GitHub credential never entered the Sprite."]
    title = f"Bouncer: {len(findings)} leaked secret{'s' if len(findings) != 1 else ''} found"
    status, body = gh(f"/repos/{repo}/issues", "POST", {"title": title, "body": "\n".join(lines)})
    if status in (200, 201) and isinstance(body, dict):
        return body.get("html_url", "")
    return f"issue failed: HTTP {status}"


PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Bouncer</title>
<style>
:root{--bg:#0b0f14;--panel:#121821;--line:#1e2733;--text:#e6edf3;--dim:#8b98a5;--bad:#f87171;--good:#4ade80;--blue:#60a5fa}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.55 ui-monospace,SFMono-Regular,Menlo,monospace}
header{padding:20px 24px;border-bottom:1px solid var(--line)}h1{margin:0;font-size:16px;letter-spacing:.1em;text-transform:uppercase}
header p{margin:6px 0 0;color:var(--dim);font-size:12px}
main{max-width:900px;margin:0 auto;padding:24px}
input{width:100%;background:#0d131a;color:var(--text);border:1px solid var(--line);border-radius:8px;padding:11px;font:inherit}
button{background:var(--good);color:#06210f;border:0;border-radius:8px;padding:11px 18px;font:inherit;font-weight:700;cursor:pointer;margin-top:10px}
button[disabled]{opacity:.5;cursor:progress}
.card{border:1px solid var(--line);border-radius:10px;padding:16px;margin-top:18px;background:var(--panel)}
.card h2{margin:0 0 8px;font-size:14px;letter-spacing:.06em;text-transform:uppercase;color:var(--dim)}
.hit{border-left:3px solid var(--bad);padding:8px 0 8px 12px;margin:10px 0}
.hit b{color:var(--bad)}.dim{color:var(--dim)}a{color:var(--blue)}
code{background:#0d131a;padding:1px 5px;border-radius:4px}
.ok{border-left-color:var(--good)}
</style></head>
<body>
<header><h1>Bouncer</h1><p>a repo guard on a Fly.io Sprite &middot; GitHub access through the Sprite connector, so no token lives on this machine</p></header>
<main>
  <label class="dim" for="repo">Repository to guard</label>
  <input id="repo" value="Misterram143s/bouncer-demo"/>
  <button id="go" onclick="scan()">Scan and open an issue</button>
  <div id="out"></div>
</main>
<script>
async function scan(){
  const repo=document.getElementById('repo').value.trim();
  const btn=document.getElementById('go'); btn.disabled=true; btn.textContent='Scanning...';
  document.getElementById('out').innerHTML='<div class="card"><h2>Working</h2><p class="dim">Reading the tree through the connector, scanning files, then opening an issue.</p></div>';
  try{
    const r=await fetch('/scan',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({repo})});
    const d=await r.json();
    render(d);
  }catch(e){ document.getElementById('out').innerHTML='<div class="card"><h2>Error</h2><p>'+e+'</p></div>'; }
  btn.disabled=false; btn.textContent='Scan and open an issue';
}
function render(d){
  if(d.error){ document.getElementById('out').innerHTML='<div class="card"><h2>Error</h2><p>'+esc(d.error)+'</p></div>'; return; }
  const f=d.findings||[];
  const hits=f.map(x=>`<div class="hit"><b>${esc(x.rule)}</b> in <code>${esc(x.file)}</code> line ${x.line}<br/><span class="dim">${esc(x.match)}</span></div>`).join('');
  const issue=d.issue_url?`<p><a href="${esc(d.issue_url)}" target="_blank" rel="noreferrer">Issue opened: ${esc(d.issue_url)}</a></p>`:'';
  document.getElementById('out').innerHTML=`
    <div class="card ${f.length?'':'ok'}">
      <h2>${f.length? f.length+' leaked secret'+(f.length>1?'s':'')+' found' : 'Clean'}</h2>
      <p class="dim">${esc(d.repo)} &middot; branch ${esc(d.branch||'')} &middot; ${d.files_scanned} of ${d.files_listed} files scanned</p>
      ${hits}${issue}
    </div>`;
}
function esc(v){return String(v).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
</script>
</body></html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print("%s - %s" % (self.address_string(), fmt % args), flush=True)

    def _send(self, code: int, body: bytes, ctype: str):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/healthz"):
            self._send(200, b'{"ok":true}', "application/json")
        elif self.path in ("/", "/index.html"):
            self._send(200, PAGE.encode(), "text/html; charset=utf-8")
        else:
            self._send(404, b"not found", "text/plain")

    def do_POST(self):
        if not self.path.startswith("/scan"):
            self._send(404, b"not found", "text/plain")
            return
        length = int(self.headers.get("Content-Length") or 0)
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            self._send(400, b'{"error":"bad json"}', "application/json")
            return
        repo = (payload.get("repo") or "").strip()
        if not re.fullmatch(r"[\w.-]+/[\w.-]+", repo):
            self._send(400, b'{"error":"repo must look like owner/name"}', "application/json")
            return
        result = scan_repo(repo)
        if not result.get("error"):
            result["issue_url"] = open_issue(repo, result)
        body = json.dumps(result).encode()
        self._send(200, body, "application/json")


if __name__ == "__main__":
    print(f"bouncer listening on :{PORT}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
