#!/usr/bin/env python3
"""Host-side live web mirror of the K230 480x800 Chinese LCD dashboard for clean screen recording.

Run alongside `run_k230_physical_test.sh`:
  python3 materials/k230-physical/k230_physical/k230_live_mirror.py
Then open http://127.0.0.1:18999 next to your terminal and press Ubuntu PrintScreen (Video) or Ctrl+Alt+Shift+R!
"""

import http.server
import json
import os
import socketserver
import time

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = os.environ.get("K230_BASE_DIR", SCRIPT_DIR)
ASSET_DIR = f"{BASE_DIR}/ui_assets"
RUN_DIR = f"{BASE_DIR}/run"
STATE_FILE = f"{RUN_DIR}/live_state.json"
GW_LOG = f"{RUN_DIR}/gateway.log"
PORT = 18999

HTML = """<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>K230 物理终端实时看板镜像</title>
<style>
  body{margin:0;background:#070d19;color:#e2e8f0;font-family:"Noto Sans CJK SC","Microsoft YaHei",sans-serif;display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh;padding:12px;box-sizing:border-box}
  .frame{border:3px solid #334155;border-radius:18px;overflow:hidden;box-shadow:0 20px 50px rgba(0,0,0,.6);width:360px;height:600px;position:relative;background:#0b1220;transition:border-color .25s}
  .frame.obs{border-color:#2563eb;box-shadow:0 18px 46px rgba(37,99,235,.38)}
  .frame.enf{border-color:#16a34a;box-shadow:0 18px 46px rgba(22,163,74,.38)}
  .frame.cln{border-color:#64748b}
  .frame img{width:100%;height:100%;display:block;object-fit:cover}
  .badge{position:absolute;top:10px;right:10px;background:rgba(15,23,42,.82);border:1px solid rgba(148,163,184,.35);padding:3px 9px;border-radius:999px;font-size:11px;color:#e2e8f0;backdrop-filter:blur(4px)}
  .stats{margin-top:12px;width:360px;background:#0f172a;border:1px solid #1e293b;border-radius:12px;padding:10px 12px;box-sizing:border-box;font-size:12px}
  .row{display:flex;justify-content:space-between;margin:3px 0}
  .ok{color:#4ade80;font-weight:700}
  .bad{color:#f87171;font-weight:700}
  .dim{color:#94a3b8}
  .meta{margin-top:10px;font-size:13px;color:#cbd5e1;text-align:center}
  .dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:6px;background:#64748b;vertical-align:middle}
  .dot.obs{background:#3b82f6}
  .dot.enf{background:#22c55e}
</style></head><body>
<div class="frame" id="frame">
  <img id="scr" src="/img/preview_standby.png" alt="K230 LCD">
  <div class="badge" id="badge">待机</div>
</div>
<div class="meta"><span class="dot" id="dot"></span><span id="info">等待运行入网体检脚本...</span></div>
<div class="stats">
  <div class="row"><span class="dim">实时网关命中统计（物理网口 enp8s0）</span><span id="e1" class="dim">E1: --</span></div>
  <div class="row"><span>合法业务放行 (NTP / API)</span><span class="ok" id="c_ok">0 / 0</span></div>
  <div class="row"><span>未登记外联触达 (Telemetry / C2)</span><span class="bad" id="c_bad">0 / 0</span></div>
</div>
<script>
let lastImg = '';
async function poll(){
  try{
    const r = await fetch('/api/state', {cache:'no-store'});
    const s = await r.json();
    const img = document.getElementById('scr');
    const info = document.getElementById('info');
    const frame = document.getElementById('frame');
    const dot = document.getElementById('dot');
    const badge = document.getElementById('badge');

    let target = '/img/preview_standby.png';
    frame.className = 'frame';
    dot.className = 'dot';

    if(s.phase === 'OBSERVING'){
      target = '/img/preview_phase1.png';
      frame.className = 'frame obs';
      dot.className = 'dot obs';
      badge.textContent = 'PHASE 1 · 观察取证' + (s.remaining > 0 ? ' ' + s.remaining + 's' : '');
      info.textContent = s.message || 'PHASE 1 观察取证（蓝屏 · 4 条全抓包）';
    } else if(s.phase === 'ENFORCED'){
      target = '/img/preview_phase2.png';
      frame.className = 'frame enf';
      dot.className = 'dot enf';
      badge.textContent = 'PHASE 2 · 策略拦截' + (s.remaining > 0 ? ' ' + s.remaining + 's' : '');
      info.textContent = s.message || 'PHASE 2 策略生效（绿屏 · 上绿下红）';
    } else if(s.phase === 'CLEANUP'){
      target = '/img/preview_standby.png';
      frame.className = 'frame cln';
      badge.textContent = 'PHASE 3 · 0 残留撤回';
      info.textContent = s.message || '策略表已撤回 · 0 残留';
    } else if(s.phase === 'INIT'){
      target = '/img/preview_standby.png';
      badge.textContent = '正在唤醒 K230...';
      info.textContent = s.message || '正在唤醒 K230 物理终端...';
    } else {
      target = '/img/preview_standby.png';
      badge.textContent = '待机 / 已归零';
      info.textContent = s.message || '等待运行入网体检脚本...';
    }

    if(lastImg !== target){
      img.src = target;
      lastImg = target;
    }

    document.getElementById('c_ok').textContent = `${s.counts.ntp} 次 / ${s.counts.api} 次`;
    document.getElementById('c_bad').textContent = `${s.counts.telemetry} 次 / ${s.counts.c2} 次`;
    const e1 = document.getElementById('e1');
    if(s.e1_redline){
      e1.textContent = 'E1 红线命中';
      e1.className = 'bad';
    } else {
      e1.textContent = s.k230_online ? 'E1: 未命中' : 'E1: --';
      e1.className = 'dim';
    }
  }catch(e){}
}
setInterval(poll, 300);
poll();
</script></body></html>
"""


def count_gateway_hits() -> dict:
    counts = {"ntp": 0, "api": 0, "telemetry": 0, "c2": 0}
    if not os.path.isfile(GW_LOG):
        return counts
    try:
        with open(GW_LOG, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if "NTP[ALLOWED]" in line:
                    counts["ntp"] += 1
                elif "HTTP[ALLOWED_API]" in line:
                    counts["api"] += 1
                elif "HTTP[DENIED_TELEMETRY]" in line:
                    counts["telemetry"] += 1
                elif "TCP[DENIED:NOSNI_C2]" in line:
                    counts["c2"] += 1
    except OSError:
        pass
    return counts


def infer_live_phase() -> dict:
    """Read explicit state written by run_k230_physical_test.sh + live gateway counts."""
    counts = count_gateway_hits()
    now = time.time()
    if os.path.isfile(STATE_FILE):
        try:
            with open(STATE_FILE, "r", encoding="utf-8") as f:
                st = json.load(f)
            updated_at = float(st.get("updated_at", 0))
            duration = int(st.get("duration", 0))
            phase = st.get("phase", "STANDBY")
            elapsed = max(0, int(now - updated_at))
            remaining = max(0, duration - elapsed) if duration > 0 else 0
            # Expire stale active state only after duration + 40s grace
            if phase in ("OBSERVING", "ENFORCED", "INIT", "CLEANUP") and elapsed > max(duration + 40, 60):
                phase = "STANDBY"
            return {
                "phase": phase,
                "message": st.get("message", ""),
                "remaining": remaining,
                "k230_online": bool(st.get("k230_online", False)),
                "e1_redline": bool(st.get("e1_redline", False)),
                "counts": counts,
            }
        except Exception:
            pass
    return {
        "phase": "STANDBY",
        "message": "等待运行入网体检脚本...",
        "remaining": 0,
        "k230_online": False,
        "e1_redline": False,
        "counts": counts,
    }


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/" or self.path.startswith("/index"):
            data = HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        elif self.path == "/api/state":
            data = json.dumps(infer_live_phase(), ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        elif self.path.startswith("/img/") and self.path.endswith(".png"):
            fname = os.path.basename(self.path)
            fpath = os.path.join(ASSET_DIR, fname)
            if os.path.isfile(fpath):
                with open(fpath, "rb") as f:
                    data = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "image/png")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            else:
                self.send_error(404)
        else:
            self.send_error(404)

    def log_message(self, format, *args):
        return


def main():
    socketserver.TCPServer.allow_reuse_address = True
    print(f"K230 录屏镜像页已启动: http://127.0.0.1:{PORT}", flush=True)
    print("将此网页窗口摆在终端旁边，按 Ubuntu 快捷键 Ctrl+Alt+Shift+R（或 PrintScreen 选录屏）即可双画面同屏录制！", flush=True)
    with socketserver.TCPServer(("127.0.0.1", PORT), Handler) as httpd:
        httpd.serve_forever()


if __name__ == "__main__":
    main()
