#!/usr/bin/env python3
"""One-shot browser live: MQTT → H.264 pipe → ffmpeg HLS → HTTP :8765

Fixes prior failures:
- HTML loaded before index.m3u8 existed → manifestLoadError
- FIFO mid-NAL reads → green/corrupt video
- RTSP packetization bugs

Usage (phone V380 Pro closed):
  export V380_EMAIL=… V380_PASSWORD=… V380_DID=… V380_RK=… V380_MQSL=…
  .venv/bin/python scripts/browser_live.py
  # open http://127.0.0.1:8765/
"""

from __future__ import annotations

import http.server
import logging
import os
import signal
import subprocess
import sys
import threading
import time
from functools import partial
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from v380_cloud.mqtt_live import close_session, open_live_session, pump_live, start_live

ROOT = Path(__file__).resolve().parents[1] / ".hls_browser"
PORT = int(os.environ.get("V380_BROWSER_PORT", "8765"))
HTML = """<!DOCTYPE html>
<html lang="pl"><head>
<meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>V380 Live</title>
<script src="https://cdn.jsdelivr.net/npm/hls.js@1.5.17/dist/hls.min.js"></script>
<style>
:root{color-scheme:dark}*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;font-family:Segoe UI,system-ui,sans-serif;
background:radial-gradient(1200px 600px at 50% -10%,#1a2a22,#0b0d0c 55%);color:#e8eee9}
.wrap{width:min(960px,96vw)}h1{margin:0 0 .35rem;font-size:1.35rem}
p{margin:0 0 1rem;opacity:.7}video{width:100%;aspect-ratio:640/720;background:#000;border-radius:8px}
#status{margin-top:.75rem;font-size:.85rem;opacity:.75}
</style></head><body>
<div class="wrap">
<h1>V380 Live</h1>
<p>DID __DID__ · MQTT → HLS</p>
<video id="v" controls autoplay muted playsinline></video>
<div id="status">Czekam na playlistę…</div>
</div>
<script>
const video=document.getElementById('v'), status=document.getElementById('status');
function set(m){status.textContent=m}
async function waitManifest(){
  for(let i=1;;i++){
    try{
      const r=await fetch('index.m3u8?t='+Date.now(),{cache:'no-store'});
      if(r.ok && (await r.text()).includes('#EXTINF')){set('Playlist OK');return}
      set('Brak playlisty (HTTP '+r.status+'), próba '+i+'…');
    }catch(e){set('Fetch: '+e+' #'+i)}
    await new Promise(r=>setTimeout(r,700));
  }
}
function play(){
  if(Hls.isSupported()){
    const hls=new Hls({lowLatencyMode:true,liveSyncDurationCount:3,
      manifestLoadingMaxRetry:40,levelLoadingMaxRetry:20,fragLoadingMaxRetry:20});
    hls.loadSource('index.m3u8?t='+Date.now()); hls.attachMedia(video);
    hls.on(Hls.Events.MANIFEST_PARSED,()=>{set('HLS OK — odtwarzanie');video.play().catch(()=>{});});
    hls.on(Hls.Events.ERROR,(_,d)=>{
      set('HLS: '+d.type+' / '+d.details);
      if(d.fatal){ if(d.type===Hls.ErrorTypes.NETWORK_ERROR) setTimeout(()=>hls.startLoad(),800);
        else if(d.type===Hls.ErrorTypes.MEDIA_ERROR) hls.recoverMediaError(); }
    });
  } else if(video.canPlayType('application/vnd.apple.mpegurl')){
    video.src='index.m3u8'; video.addEventListener('loadedmetadata',()=>{set('Native HLS');video.play().catch(()=>{});});
  } else set('Brak HLS');
}
waitManifest().then(play);
</script></body></html>
"""

MIME = {
    ".m3u8": "application/vnd.apple.mpegurl",
    ".ts": "video/mp2t",
    ".html": "text/html; charset=utf-8",
    ".jpg": "image/jpeg",
}


class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, directory=None, **k):
        super().__init__(*a, directory=str(directory or ROOT), **k)

    def end_headers(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def guess_type(self, path):
        for ext, mime in MIME.items():
            if path.endswith(ext):
                return mime
        return super().guess_type(path)

    def log_message(self, fmt, *args):
        if args and str(args[0]).startswith("GET"):
            logging.getLogger("v380.http").debug(fmt, *args)


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
        stream=sys.stderr,
    )
    log = logging.getLogger("v380")

    email = os.environ.get("V380_EMAIL", "")
    password = os.environ.get("V380_PASSWORD", "")
    did = int(os.environ.get("V380_DID", "0") or 0)
    rk = os.environ.get("V380_RK", "")
    mqsl = os.environ.get("V380_MQSL", "")
    pt = os.environ.get("V380_PHONETOKEN", "200")
    missing = [n for n, v in [
        ("V380_EMAIL", email), ("V380_PASSWORD", password),
        ("V380_DID", did), ("V380_RK", rk), ("V380_MQSL", mqsl),
    ] if not v]
    if missing:
        log.error("Set env: %s", ", ".join(missing))
        return 2

    ROOT.mkdir(parents=True, exist_ok=True)
    for p in ROOT.glob("seg_*.ts"):
        p.unlink(missing_ok=True)
    (ROOT / "index.m3u8").unlink(missing_ok=True)
    (ROOT / "index.html").write_text(HTML.replace("__DID__", str(did)), encoding="utf-8")

    stop = threading.Event()

    def _stop(*_a):
        log.info("stopping…")
        stop.set()

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    # HTTP first so page can wait for playlist
    httpd = http.server.ThreadingHTTPServer(
        ("127.0.0.1", PORT),
        partial(Handler, directory=ROOT),
    )
    threading.Thread(target=httpd.serve_forever, daemon=True, name="http").start()
    log.info("HTTP http://127.0.0.1:%s/", PORT)

    # ffmpeg reads Annex-B from stdin — avoids FIFO mid-NAL corruption
    ff_cmd = [
        "ffmpeg", "-hide_banner", "-loglevel", "warning",
        "-fflags", "+genpts+discardcorrupt",
        "-f", "h264", "-framerate", "15", "-i", "pipe:0",
        "-an",
        "-c:v", "libx264", "-preset", "ultrafast", "-tune", "zerolatency",
        "-pix_fmt", "yuv420p", "-profile:v", "baseline",
        "-g", "30", "-keyint_min", "30", "-sc_threshold", "0",
        "-f", "hls", "-hls_time", "1", "-hls_list_size", "6",
        "-hls_flags", "delete_segments+append_list+omit_endlist+independent_segments+temp_file",
        "-hls_segment_filename", str(ROOT / "seg_%03d.ts"),
        str(ROOT / "index.m3u8"),
    ]
    log.info("starting ffmpeg HLS encoder")
    ff = subprocess.Popen(ff_cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    assert ff.stdin is not None

    def _ff_err():
        assert ff.stderr is not None
        for line in iter(ff.stderr.readline, b""):
            if not line:
                break
            logging.getLogger("ffmpeg").warning("%s", line.decode(errors="replace").rstrip())

    threading.Thread(target=_ff_err, daemon=True).start()

    log.info("Handoff: phone V380 Pro must stay CLOSED")
    session = open_live_session(
        email=email, password=password, device_id=did, rk=rk, mqsl=mqsl, phonetoken=pt,
    )
    frames = 0
    bytes_out = 0
    try:
        start_live(session, quality=1)

        def on_video(frame: dict) -> None:
            nonlocal frames, bytes_out
            if stop.is_set() or ff.poll() is not None:
                stop.set()
                return
            payload = frame["payload"]
            try:
                ff.stdin.write(payload)
                ff.stdin.flush()
            except BrokenPipeError:
                stop.set()
                return
            frames += 1
            bytes_out += len(payload)
            if frames == 1 or frames % 90 == 0:
                log.info("piped frames=%s bytes=%s type=%s", frames, bytes_out, frame["type"])

        log.info("Open browser: http://127.0.0.1:%s/", PORT)
        try:
            subprocess.Popen(["open", f"http://127.0.0.1:{PORT}/"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            pass

        pump_live(session, on_video=on_video, stop_flag=stop.is_set)
    finally:
        stop.set()
        try:
            if ff.stdin:
                ff.stdin.close()
        except Exception:
            pass
        try:
            ff.wait(timeout=3)
        except Exception:
            ff.kill()
        close_session(session)
        httpd.shutdown()
        log.info("done frames=%s — MQTT disconnected", frames)
    return 0 if frames else 1


if __name__ == "__main__":
    raise SystemExit(main())
