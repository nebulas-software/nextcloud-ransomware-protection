"""Exercise a disposable Nextcloud server with real DAV requests and SQLite."""
import base64
import hashlib
import html
import http.client
import http.cookiejar
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError
from urllib.parse import quote, urlencode
from urllib.request import build_opener, HTTPCookieProcessor, Request

VERSION = "35.0.4"
SHA256 = "512ba61a58aa033d42c1fe672637c26c3826b78684e18260f1447a55d3d1d5ec"
APP = "ransomware_protection"
SOURCE = Path(__file__).resolve().parents[2]
PASSWORD = secrets.token_urlsafe(24)
FILES = "/remote.php/dav/files/admin/"


def occ(*args):
    subprocess.run(["php", "occ", *args], check=True)


def request(method, path, expected, data=None, user="admin", **headers):
    token = base64.b64encode(f"{user}:{PASSWORD}".encode()).decode()
    connection = http.client.HTTPConnection("127.0.0.1", PORT, timeout=20)
    try:
        connection.request(method, quote(path, safe="/?=&"), data,
                           {"Authorization": f"Basic {token}", **headers})
        response = connection.getresponse()
        body = response.read()
        if response.status != expected:
            raise AssertionError(f"{method} {path}: expected {expected}, got {response.status} {body[:350]!r}")
        return body
    finally:
        connection.close()


def test_files():
    request("PUT", FILES + "before.locked", 201, b"original")
    occ("config:app:set", APP, "extension_additions", '--value=[".legacy"]')
    occ("config:app:set", APP, "notefile_exclusions", '--value=["files_back.txt"]')
    occ("app:enable", APP)
    request("PUT", FILES + "report.txt", 201, b"safe")
    request("PUT", FILES + "FILES_BACK.txt", 201, b"allowed")
    request("PUT", FILES + "report.legacy", 403, b"test")
    request("PUT", FILES + "before.locked", 403, b"replacement")
    assert request("GET", FILES + "before.locked", 200) == b"original"
    for _ in range(5):
        request("PUT", FILES + "duplicate.LOCKED", 403, b"test")
    request("PUT", FILES + "still-safe.txt", 201, b"safe")
    for method in ("MOVE", "COPY"):
        target = f"http://127.0.0.1:{PORT}{FILES}{method}.akira"
        request(method, FILES + "report.txt", 403, Destination=target)
        request("GET", FILES + method + ".akira", 404)
    assert request("GET", FILES + "report.txt", 200) == b"safe"
    request("PUT", FILES + "paused.txt", 403, b"test")
    request("DELETE", FILES + "report.txt", 403)
    request("MKCOL", FILES + "paused-folder", 403)
    request("PUT", "/remote.php/dav/files/other/ok.txt", 201, b"safe", user="other")
    occ("ransomware_protection:block", "admin", "--clear")
    request("DELETE", FILES + "report.txt", 204)
    request("PUT", "/remote.php/webdav/legacy% name.locked", 403, b"test")
    request("PUT", "/remote.php/webdav/legacy.txt", 201, b"test")
    occ("ransomware_protection:block", "admin")
    request("PUT", FILES + "manually-paused.txt", 403, b"test")
    occ("ransomware_protection:block", "admin", "--clear")


def test_bulk():
    parts = b""
    for name in ["bulk.txt", "bulk.akira"]:
        parts += (f"--batch\r\nX-File-Path: {name}\r\nContent-Length: 2\r\n"
                  f"OC-Checksum: SHA256:{hashlib.sha256(b'ok').hexdigest()}\r\n\r\nok\r\n").encode()
    result = json.loads(request("POST", "/remote.php/dav/bulk", 200, parts + b"--batch--\r\n",
                                **{"Content-Type": "multipart/related; boundary=batch"}))
    assert not result["bulk.txt"]["error"], result
    assert result["bulk.akira"]["error"], result
    request("GET", FILES + "bulk.akira", 404)


def test_chunks():
    upload = "/remote.php/dav/uploads/admin/rp-test"
    dest = f"http://127.0.0.1:{PORT}{FILES}assembled.locked"
    request("MKCOL", upload, 201, Destination=dest)
    request("PUT", upload + "/00001", 201, b"part", Destination=dest)
    request("MOVE", upload + "/.file", 403, Destination=dest, **{"OC-Total-Length": "4"})
    request("GET", FILES + "assembled.locked", 404)
    request("DELETE", upload, 204)


def alerts():
    notices = json.loads(request("GET", "/ocs/v2.php/apps/notifications/api/v2/notifications?format=json",
                                 200, **{"OCS-APIRequest": "true"}))["ocs"]["data"]
    return [notice for notice in notices if notice["app"] == APP]


def test_notifications():
    ours = alerts()
    assert any("paused" in notice["subject"] for notice in ours), "Missing pause notification"
    assert "before.locked" not in json.dumps(ours)


def session(user, page):
    client = build_opener(HTTPCookieProcessor(http.cookiejar.CookieJar()))
    origin = f"http://127.0.0.1:{PORT}"
    client.addheaders = [("Origin", origin), ("Accept", "text/html")]
    base = origin + "/index.php"
    login = client.open(base + "/login").read().decode()
    form = urlencode({"user": user, "password": PASSWORD, "requesttoken": attr(login, "requesttoken")})
    with client.open(base + "/login", data=form.encode()) as response:
        assert "/login" not in response.url, "Nextcloud did not accept the test login"
    body = client.open(base + page).read().decode()
    return client, body


def attr(page, name):
    match = re.search(r'data-' + name + r'="([^"]+)"', page)
    assert match, f"Missing data-{name} in rendered settings"
    return html.unescape(match[1])


def post(client, url, payload, token, expected=200):
    req = Request(f"http://127.0.0.1:{PORT}" + url, data=json.dumps(payload).encode(),
                  headers={"Content-Type": "application/json", "Accept": "application/json",
                           "requesttoken": token, "X-Requested-With": "XMLHttpRequest"})
    try:
        response = client.open(req)
    except HTTPError as error:
        response = error
    body = response.read()
    assert response.code == expected, (url, expected, response.code, body[:160])
    return json.loads(body) if expected == 200 else None


def test_settings():
    client, page = session("admin", "/settings/admin/" + APP)
    assert "Nebulas Software" in page and ".legacy" in page
    token, revision = attr(page, "requesttoken"), attr(page, "revision")
    save, preview = attr(page, "save-url"), attr(page, "preview-url")
    other, personal = session("other", "/settings/user/security")
    assert "Ransomware protection" in personal and "data-save-url" not in personal
    policy = {"mode": "monitor", "extensions": [".studio"], "threshold": 2, "notify": True,
              "notifyAdmins": True, "windowMinutes": 30, "holdMinutes": 15, "notes": [],
              "excludedExtensions": [".locked"], "excludedNotes": [], "includeCommon": False}
    changes = {"policy": policy, "revision": revision}
    post(other, save, changes, attr(personal, "requesttoken"), 403)
    post(other, preview, {"policy": policy, "filename": "test.txt"}, attr(personal, "requesttoken"), 403)
    post(client, save, changes, "", 412)
    post(client, save, {**changes, "policy": {**policy, "threshold": -1}}, token, 422)
    post(client, preview, {"policy": policy, "filename": "/dir/name.txt"}, token, 422)
    result = post(client, preview, {"policy": policy, "filename": "example.STUDIO"}, token)
    assert result["match"] == {"kind": "extension", "rule": ".studio"}
    request("PUT", FILES + "preview.studio", 201, b"safe")
    saved = post(client, save, changes, token)
    request("PUT", FILES + "monitor.akira", 201, b"safe")
    post(client, save, changes, token, 409)
    policy["mode"] = "block"
    changes["revision"] = saved["revision"]
    post(client, save, changes, token)
    request("PUT", FILES + "approved.locked", 201, b"safe")
    request("PUT", FILES + "blocked.studio", 403, b"test")
    request("PUT", FILES + "note.akira", 403, b"test")
    request("PUT", FILES + "paused.txt", 403, b"test")


def test_admin_alert_and_persistence():
    other = "/remote.php/dav/files/other/"
    request("PUT", other + "approved.locked", 201, b"test", user="other")
    request("PUT", other + "one.studio", 403, b"test", user="other")
    request("PUT", other + "two.akira", 403, b"test", user="other")
    notices = alerts()
    assert any("other" in notice["subject"] and "15 minutes" in notice["subject"] for notice in notices)
    assert "one.studio" not in json.dumps(notices)
    occ("app:disable", APP)
    occ("app:enable", APP)
    request("PUT", other + "paused.txt", 403, b"test", user="other")
    occ("ransomware_protection:block", "other", "--clear")
    request("PUT", other + "resumed.txt", 201, b"test", user="other")
    request("PUT", other + "three.studio", 403, b"test", user="other")


def install():
    archive = Path("nextcloud.tar.bz2")
    subprocess.run(["curl", "-fsSL", "--connect-timeout", "20", "--max-time", "300", "--retry", "2", "-o", str(archive),
                    f"https://download.nextcloud.com/server/releases/nextcloud-{VERSION}.tar.bz2"], check=True)
    with archive.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != SHA256:
            raise RuntimeError("Nextcloud release checksum mismatch")
    subprocess.run(["tar", "-xf", archive], check=True)
    os.chdir("nextcloud")
    occ("maintenance:install", "--database=sqlite", "--admin-user=admin", f"--admin-pass={PASSWORD}")
    occ("config:system:set", "appstoreenabled", "--type=boolean", "--value=false")
    occ("config:system:set", "trusted_domains", "1", "--value=127.0.0.1")
    subprocess.run(["php", "occ", "user:add", "--password-from-env", "other"], check=True,
                   env={**os.environ, "OC_PASS": PASSWORD})
    package = subprocess.check_output([sys.executable, SOURCE / "scripts/package.py", "--output", "../dist"],
                                      text=True).strip()
    subprocess.run(["tar", "-xf", package, "-C", "apps"], check=True)


def run():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        global PORT
        PORT = sock.getsockname()[1]
    server = subprocess.Popen(["php", "-S", f"127.0.0.1:{PORT}"], stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                request("GET", "/status.php", 200)
                break
            except ConnectionRefusedError:
                time.sleep(0.1)
        for test in (test_files, test_bulk, test_chunks, test_notifications, test_settings,
                     test_admin_alert_and_persistence):
            test()
            print(test.__name__, "OK", flush=True)
    except Exception:
        log = Path("data/nextcloud.log")
        if log.exists():
            for line in log.read_text().splitlines()[-6:]:
                item = json.loads(line)
                print(item.get("app"), str(item.get("message"))[:260].replace(PASSWORD, "***"))
        raise
    finally:
        server.terminate()
        server.wait(timeout=10)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as root:
        os.chdir(root)
        install()
        run()
        os.chdir(SOURCE)
