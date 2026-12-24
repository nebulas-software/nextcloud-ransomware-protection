"""Exercise a disposable Nextcloud server with real DAV requests and SQLite."""
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile
import time
from urllib.parse import quote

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


def install():
    archive = Path("nextcloud.tar.bz2")
    subprocess.run(["curl", "-fsSL", "--retry", "3", "-o", str(archive),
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
    app = Path("apps") / APP
    app.mkdir()
    for folder in ("appinfo", "lib", "resources", "img", "css", "js", "templates"):
        if (SOURCE / folder).exists():
            shutil.copytree(SOURCE / folder, app / folder)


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
        for test in (test_files, test_bulk, test_chunks):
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
