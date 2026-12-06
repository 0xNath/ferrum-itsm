#!/usr/bin/env python3
"""Start an ephemeral `ferrum-itsm --seed-demo` instance, run headless Chromium QA,
and refresh all 12 screenshots in `docs/img/` using Python stdlib + Chrome DevTools Protocol.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import pathlib
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def find_chromium() -> str:
    for candidate in ("chromium", "chromium-browser", "google-chrome"):
        found = shutil.which(candidate)
        if found:
            return found
    raise RuntimeError("No Chromium/Chrome binary found in PATH")


def http_json(url: str, method: str = "GET", payload: dict | None = None, cookie: str | None = None) -> tuple[int, dict, object]:
    headers = {"Accept": "application/json"}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if cookie:
        headers["Cookie"] = cookie
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=10) as resp:
        resp_headers = {k.lower(): v for k, v in resp.headers.items()}
        body = resp.read().decode("utf-8")
        return resp.status, resp_headers, json.loads(body) if body else {}


def login_session(base_url: str, username: str, password: str) -> str:
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    data = json.dumps({"username": username, "password": password}).encode("utf-8")
    req = urllib.request.Request(f"{base_url}/api/v1/auth/login", data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=10) as resp:
        for k, v in resp.headers.items():
            if k.lower() == "set-cookie" and "ferrum_session=" in v:
                return v.split(";", 1)[0].split("=", 1)[1]
    raise RuntimeError(f"Login failed for {username}: missing ferrum_session cookie")


class CdpClient:
    """Minimal RFC 6455 WebSocket client for Chrome DevTools Protocol (stdlib only)."""

    def __init__(self, ws_url: str) -> None:
        parsed = urllib.parse.urlparse(ws_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 80
        path = parsed.path + (f"?{parsed.query}" if parsed.query else "")

        self.sock = socket.create_connection((host, port), timeout=20)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        handshake = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(handshake.encode("ascii"))

        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("CDP WebSocket handshake EOF")
            buf += chunk
        head, extra = buf.split(b"\r\n\r\n", 1)
        if b"101 " not in head.split(b"\r\n", 1)[0]:
            raise RuntimeError(f"CDP handshake rejected: {head!r}")
        expected_accept = base64.b64encode(
            hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
        ).decode("ascii")
        if expected_accept.encode("ascii") not in head:
            raise RuntimeError("Invalid Sec-WebSocket-Accept from CDP")

        self.buf = bytearray(extra)
        self.next_id = 1
        self.exceptions: list[str] = []

    def _read_exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError("CDP socket closed")
            self.buf.extend(chunk)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        mask = os.urandom(4)
        length = len(payload)
        header = bytearray([0x80 | opcode])
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def _recv_frame(self) -> tuple[int, bytes]:
        b1, b2 = self._read_exact(2)
        opcode = b1 & 0x0F
        masked = bool(b2 & 0x80)
        length = b2 & 0x7F
        if length == 126:
            length = struct.unpack("!H", self._read_exact(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", self._read_exact(8))[0]
        mask = self._read_exact(4) if masked else b""
        payload = self._read_exact(length)
        if masked:
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        return opcode, payload

    def recv_json(self) -> dict:
        msg_chunks = bytearray()
        while True:
            opcode, payload = self._recv_frame()
            if opcode == 0x8:
                raise EOFError("CDP closed connection")
            if opcode == 0x9:
                self._send_frame(0xA, payload)
                continue
            if opcode == 0xA:
                continue
            if opcode in (0x1, 0x0):
                msg_chunks.extend(payload)
                # Peek: Chromium sends single-frame or fragmented complete JSON; try decode.
                try:
                    return json.loads(msg_chunks.decode("utf-8"))
                except json.JSONDecodeError:
                    continue

    def call(self, method: str, params: dict | None = None) -> dict:
        cmd_id = self.next_id
        self.next_id += 1
        msg = json.dumps({"id": cmd_id, "method": method, "params": params or {}}).encode("utf-8")
        self._send_frame(0x1, msg)
        while True:
            pkt = self.recv_json()
            if pkt.get("method") == "Runtime.exceptionThrown":
                details = pkt.get("params", {}).get("exceptionDetails", {})
                self.exceptions.append(details.get("text", "JS exception"))
            if pkt.get("id") == cmd_id:
                if "error" in pkt:
                    raise RuntimeError(f"CDP {method} failed: {pkt['error']}")
                return pkt.get("result", {})

    def wait_event(self, event_name: str, timeout_secs: float = 10.0) -> dict:
        deadline = time.monotonic() + timeout_secs
        while time.monotonic() < deadline:
            pkt = self.recv_json()
            if pkt.get("method") == "Runtime.exceptionThrown":
                details = pkt.get("params", {}).get("exceptionDetails", {})
                self.exceptions.append(details.get("text", "JS exception"))
            if pkt.get("method") == event_name:
                return pkt.get("params", {})
        raise TimeoutError(f"Timed out waiting for CDP event {event_name}")

    def close(self) -> None:
        try:
            self._send_frame(0x8, b"")
        except OSError:
            pass
        self.sock.close()


def wait_http_ready(url: str, timeout_secs: float = 20.0) -> None:
    deadline = time.monotonic() + timeout_secs
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1) as resp:
                if resp.status == 200:
                    return
        except Exception:
            time.sleep(0.15)
    raise RuntimeError(f"Server did not become ready at {url}")


def wait_cdp_ws_url(cdp_port: int, timeout_secs: float = 15.0) -> str:
    deadline = time.monotonic() + timeout_secs
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{cdp_port}/json/list", timeout=1) as resp:
                targets = json.loads(resp.read().decode("utf-8"))
                for t in targets:
                    if t.get("type") == "page" and "webSocketDebuggerUrl" in t:
                        return t["webSocketDebuggerUrl"]
        except Exception:
            time.sleep(0.15)
    raise RuntimeError("Chromium DevTools target did not appear")


def set_session_cookie(cdp: CdpClient, base_url: str, token: str) -> None:
    cdp.call(
        "Network.setCookie",
        {
            "name": "ferrum_session",
            "value": token,
            "url": base_url,
            "path": "/",
            "httpOnly": True,
            "sameSite": "Lax",
        },
    )


def navigate_and_wait(cdp: CdpClient, url: str) -> None:
    cdp.call("Page.navigate", {"url": url})
    cdp.wait_event("Page.loadEventFired", timeout_secs=12.0)
    # Allow deferred JS (WebSocket presence, workflow SVG, etc.) to settle.
    time.sleep(0.45)


def eval_js(cdp: CdpClient, expression: str):
    res = cdp.call("Runtime.evaluate", {"expression": expression, "returnByValue": True})
    return res.get("result", {}).get("value")


def main() -> int:
    parser = argparse.ArgumentParser(description="Refresh docs/img screenshots and run headless QA")
    parser.add_argument(
        "--root",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parent.parent,
    )
    args = parser.parse_args()
    root: pathlib.Path = args.root
    img_dir = root / "docs" / "img"
    img_dir.mkdir(parents=True, exist_ok=True)

    binary = root / "target" / "debug" / "ferrum-itsm"
    if not binary.exists():
        binary = root / "target" / "release" / "ferrum-itsm"
    if not binary.exists():
        print("Building ferrum-itsm binary...")
        subprocess.run(["cargo", "build", "--locked", "--bin", "ferrum-itsm"], cwd=root, check=True)
        binary = root / "target" / "debug" / "ferrum-itsm"

    chromium_bin = find_chromium()
    app_port = free_port()
    cdp_port = free_port()
    base_url = f"http://127.0.0.1:{app_port}"

    server_proc = None
    chrome_proc = None
    cdp = None

    with tempfile.TemporaryDirectory(prefix="ferrum-qa-") as tmp:
        tmp_path = pathlib.Path(tmp)
        cfg_path = tmp_path / "qa-config.toml"
        db_path = tmp_path / "qa.db"
        blobs_path = tmp_path / "blobs"
        chrome_profile = tmp_path / "chrome-profile"
        blobs_path.mkdir()
        chrome_profile.mkdir()

        cfg_path.write_text(
            f"""[server]
bind = "127.0.0.1:{app_port}"
cookie_secure = false

[database]
url = "sqlite://{db_path}?mode=rwc"
max_connections = 4

[modules]
tickets = true
webhooks = true
cmdb = true
workflows = true
knowledge_base = true
sovereign_ai = true
vault = true
siem = true

[security]
session_secret = "qa-ephemeral-session-secret-32-chars-minimum"

[storage]
backend = "local"
local_path = "{blobs_path}"
max_upload_bytes = 10485760

[vault]
master_key = "qa-ephemeral-vault-master-key-32chars"
""",
            encoding="utf-8",
        )

        try:
            server_proc = subprocess.Popen(
                [str(binary), "--config", str(cfg_path), "--seed-demo"],
                cwd=root,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
            wait_http_ready(f"{base_url}/readyz")

            admin_tok = login_session(base_url, "admin", "Admin1234!")
            req_tok = login_session(base_url, "req-fr", "Req1234!")

            _, _, tickets = http_json(f"{base_url}/api/v1/tickets", cookie=f"ferrum_session={admin_tok}")
            _, _, cis = http_json(f"{base_url}/api/v1/cmdb/cis", cookie=f"ferrum_session={admin_tok}")
            ticket_id = tickets[0]["id"]
            ci_id = cis[0]["id"]

            chrome_proc = subprocess.Popen(
                [
                    chromium_bin,
                    "--headless=new",
                    "--no-sandbox",
                    "--disable-gpu",
                    "--disable-dev-shm-usage",
                    f"--remote-debugging-port={cdp_port}",
                    "--window-size=1280,800",
                    f"--user-data-dir={chrome_profile}",
                    "about:blank",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

            ws_url = wait_cdp_ws_url(cdp_port)
            cdp = CdpClient(ws_url)
            cdp.call("Page.enable")
            cdp.call("Runtime.enable")
            cdp.call("Network.enable")
            cdp.call(
                "Emulation.setDeviceMetricsOverride",
                {"width": 1280, "height": 800, "deviceScaleFactor": 1, "mobile": False},
            )

            admin_routes = [
                ("/tickets", "technician-console.png"),
                (f"/tickets/{ticket_id}", "ticket-detail.png"),
                ("/admin/audit", "audit-chain.png"),
                ("/cmdb", "cmdb-explorer.png"),
                (f"/cmdb/{ci_id}", "cmdb-detail.png"),
                ("/workflows", "workflow-designer.png"),
                ("/forms", "forms-portal.png"),
                ("/kb", "kb-explorer.png"),
                ("/admin/finops", "finops-dashboard.png"),
                ("/vault", "vault-workbench.png"),
                ("/admin/siem", "siem-compliance.png"),
            ]

            set_session_cookie(cdp, base_url, admin_tok)
            for route, filename in admin_routes:
                navigate_and_wait(cdp, f"{base_url}{route}")
                shot = cdp.call("Page.captureScreenshot", {"format": "png"})
                out_file = img_dir / filename
                out_file.write_bytes(base64.b64decode(shot["data"]))
                print(f"Captured {out_file.relative_to(root)} ({route})")

            # Capture requester Self-Service Portal
            set_session_cookie(cdp, base_url, req_tok)
            navigate_and_wait(cdp, f"{base_url}/portal")
            shot = cdp.call("Page.captureScreenshot", {"format": "png"})
            out_file = img_dir / "self-service-portal.png"
            out_file.write_bytes(base64.b64decode(shot["data"]))
            print(f"Captured {out_file.relative_to(root)} (/portal)")

            # Responsive mobile (390x844) + dark-mode QA checks
            cdp.call(
                "Emulation.setDeviceMetricsOverride",
                {"width": 390, "height": 844, "deviceScaleFactor": 2, "mobile": True},
            )
            set_session_cookie(cdp, base_url, admin_tok)
            for route in ("/tickets", f"/tickets/{ticket_id}", "/cmdb", "/workflows", "/vault", "/admin/siem"):
                navigate_and_wait(cdp, f"{base_url}{route}")
                eval_js(cdp, "document.documentElement.setAttribute('data-theme', 'dark')")
                overflow = eval_js(
                    cdp,
                    "document.documentElement.scrollWidth - window.innerWidth",
                )
                if overflow is None or overflow > 2:
                    raise AssertionError(f"Mobile horizontal overflow on {route}: {overflow}px")
            print("Mobile (390x844) & dark-mode layout QA passed (0px overflow)")

            if cdp.exceptions:
                raise AssertionError(f"Uncaught browser JS exceptions: {cdp.exceptions}")
            print("Headless Chromium JS runtime QA passed (0 exceptions)")
            return 0
        finally:
            if cdp is not None:
                cdp.close()
            if chrome_proc is not None:
                chrome_proc.terminate()
                try:
                    chrome_proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    chrome_proc.kill()
            if server_proc is not None:
                server_proc.terminate()
                try:
                    server_proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server_proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
