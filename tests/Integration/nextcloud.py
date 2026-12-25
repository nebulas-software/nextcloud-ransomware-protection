"""Exercise a disposable Nextcloud server with real DAV requests and SQLite."""
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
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
import threading
import time
from urllib.error import HTTPError
from urllib.parse import quote, urlencode
from urllib.request import build_opener, HTTPCookieProcessor, Request

VERSION = "35.0.4"
SHA256 = "512ba61a58aa033d42c1fe672637c26c3826b78684e18260f1447a55d3d1d5ec"
S3 = "--s3" in sys.argv
APP = "ransomware_protection"
SOURCE = Path(__file__).resolve().parents[2]
PASSWORD = secrets.token_urlsafe(24)
FILES = "/remote.php/dav/files/admin/"
OTHER = "/remote.php/dav/files/other/"


def policy(mode="block", overwrite=3, delete=2, rename=3):
    return {"mode": mode, "extensions": [".studio", ".lock"], "threshold": 2, "notify": True,
            "nameAllowance": 2, "assessIncidents": True,
            "allowedNames": ["composer.lock", "cargo.lock", "yarn.lock", "custom.studio"],
            "notifyAdmins": True, "windowMinutes": 30, "holdMinutes": 15, "notes": [],
            "excludedExtensions": [".locked"], "excludedNotes": [], "includeCommon": False,
            "activity": {"overwrite": {"threshold": overwrite, "windowMinutes": 4},
                         "delete": {"threshold": delete, "windowMinutes": 5},
                         "rename": {"threshold": rename, "windowMinutes": 6}}}


def occ(*args):
    subprocess.run(["php", "occ", *args], check=True)


def send(method, path, data=None, user="admin", port=None, **headers):
    token = base64.b64encode(f"{user}:{PASSWORD}".encode()).decode()
    connection = http.client.HTTPConnection("127.0.0.1", port or PORT, timeout=20)
    try:
        connection.request(method, quote(path, safe="/?=&"), data,
                           {"Authorization": f"Basic {token}", **headers})
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def request(method, path, expected, data=None, user="admin", **headers):
    status, body = send(method, path, data, user, **headers)
    if status != expected:
        raise AssertionError(f"{method} {path}: expected {expected}, got {status} {body[:350]!r}")
    return body


def test_files():
    request("PUT", FILES + "before.locked", 201, b"original")
    occ("config:app:set", APP, "extension_additions", '--value=[".legacy",".lock"]')
    occ("config:app:set", APP, "notefile_exclusions", '--value=["files_back.txt"]')
    occ("app:enable", APP)
    request("PUT", FILES + "composer.lock", 201, b"manifest")
    request("COPY", FILES + "composer.lock", 201, Destination=f"http://127.0.0.1:{PORT}{FILES}Yarn.lock")
    request("MOVE", FILES + "Yarn.lock", 201, Destination=f"http://127.0.0.1:{PORT}{FILES}Cargo.lock")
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


def bulk(names, user):
    return bulk_parts([(name, b"ok") for name in names], user)


def bulk_parts(files, user):
    parts = b""
    for name, body in files:
        parts += (f"--batch\r\nX-File-Path: {name}\r\nContent-Length: {len(body)}\r\n"
                  f"OC-Checksum: SHA256:{hashlib.sha256(body).hexdigest()}\r\n\r\n").encode() + body + b"\r\n"
    return json.loads(request("POST", "/remote.php/dav/bulk", 200, parts + b"--batch--\r\n", user=user,
                              **{"Content-Type": "multipart/related; boundary=batch"}))


def test_bulk():
    result = bulk(["bulk.txt", "bulk.akira"], "admin")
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


def alerts(user="admin"):
    notices = json.loads(request("GET", "/ocs/v2.php/apps/notifications/api/v2/notifications?format=json",
                                 200, user=user, **{"OCS-APIRequest": "true"}))["ocs"]["data"]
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
    assert 'name="allowedNames"' in page and "composer.lock" in page and 'name="nameAllowance"' in page
    assert "Detect repeated name matches" in page and "ransomware_protection:block alice --clear-uploads" in page
    assert 'href="https://nebulas-software.com/en/docs/nextcloud-ransomware-protection/#configure"' in page
    for operation in ("overwrite", "delete", "rename"):
        assert f'name="{operation}Threshold"' in page and f'name="{operation}Window"' in page
    token, revision = attr(page, "requesttoken"), attr(page, "revision")
    save, preview = attr(page, "save-url"), attr(page, "preview-url")
    other, personal = session("other", "/settings/user/security")
    assert "Ransomware protection" in personal and "data-save-url" not in personal
    assert 'href="https://nebulas-software.com/en/docs/nextcloud-ransomware-protection/#respond"' in personal
    draft = policy("monitor")
    changes = {"policy": draft, "revision": revision}
    post(other, save, changes, attr(personal, "requesttoken"), 403)
    post(other, preview, {"policy": draft, "filename": "test.txt"}, attr(personal, "requesttoken"), 403)
    post(client, save, changes, "", 412)
    post(client, save, {**changes, "policy": {**draft, "threshold": -1}}, token, 422)
    post(client, save, {**changes, "policy": {**draft, "nameAllowance": -1}}, token, 422)
    post(client, save, {**changes, "policy": policy(rename=251)}, token, 422)
    post(client, preview, {"policy": draft, "filename": "/dir/name.txt"}, token, 422)
    result = post(client, preview, {"policy": draft, "filename": "example.STUDIO"}, token)
    assert result["match"] == {"kind": "extension", "rule": ".studio"}
    result = post(client, preview, {"policy": draft, "filename": "COMPOSER.lock"}, token)
    assert result["match"] is None and result["allowedName"]
    result = post(client, preview, {"policy": draft, "filename": "backup.lock"}, token)
    assert result["match"]["ambiguous"] and not result["allowedName"]
    request("PUT", FILES + "preview.studio", 201, b"safe")
    saved = post(client, save, changes, token)
    request("PUT", FILES + "monitor.akira", 201, b"safe")
    post(client, save, changes, token, 409)
    draft["mode"] = "block"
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


def other_file(method, name, status, data=None, destination=None, legacy=False):
    base = "/remote.php/webdav/" if legacy else OTHER
    headers = {"Destination": f"http://127.0.0.1:{PORT}{base}{destination}"} if destination else {}
    return request(method, base + name, status, data, user="other", **headers)


def clear_activity():
    occ("ransomware_protection:block", "other", "--clear")


def activity_alert(kind, count, minutes, monitor=False):
    notices = [n for n in alerts() if "other" in n["subject"] and kind in n["message"]]
    assert notices, f"Missing {kind} alert for other"
    notice = notices[0]
    assert f"{count} files" in notice["message"] and f"{minutes} minutes" in notice["message"], notice
    if monitor:
        assert "paused" not in notice["subject"] and "monitor" in notice["subject"].lower(), notice
    else:
        assert "paused" in notice["subject"] and "15 minutes" in notice["subject"], notice
    assert "private-" not in json.dumps(notice)
    return notices


def parallel_puts(names):
    ready = threading.Barrier(len(names), timeout=10)

    def edit(name, port):
        ready.wait()
        return send("PUT", OTHER + name, b"changed", user="other", port=port)[0]

    # The built-in PHP server handles only one request at a time per process.
    with ExitStack() as workers:
        ports = [PORT] + [workers.enter_context(server()) for _ in names[1:]]
        with ThreadPoolExecutor(max_workers=len(ports)) as pool:
            return list(pool.map(edit, names, ports))


def test_filename_allowance():
    clear_activity()
    before = alerts("other")
    other_file("MKCOL", "nested", 201)
    other_file("PUT", "nested/composer.lock", 201, b"manifest")
    other_file("PUT", "project.lock", 201, b"first")
    other_file("PUT", "project.lock", 204, b"retry")
    other_file("COPY", "project.lock", 201, destination="nested/project.lock", legacy=True)
    assert alerts("other") == before, "An allowed name triggered a warning"
    other_file("PUT", "third.lock", 403, b"third")
    other_file("GET", "third.lock", 404)
    assert alerts("other") != before, "The first blocked name should warn the user"
    request("PUT", FILES + "third.lock", 201, b"independent")
    other_file("PUT", "fourth.CRAB", 403, b"test")
    other_file("PUT", "still-allowed.txt", 201, b"ok")
    other_file("PUT", "CRAB-DECRYPT.txt", 403, b"test")
    other_file("PUT", "uv.lock", 403, b"paused")
    assert other_file("GET", "nested/project.lock", 200) == b"retry"
    clear_activity()
    names = [f"concurrent-{i}.lock" for i in range(4)]
    assert sorted(parallel_puts(names)) == [201, 201, 403, 403]
    clear_activity()


def test_ambiguous_upload_burst():
    clear_activity()
    other_file("PUT", "private-first.lock", 201, b"first")
    other_file("PUT", "private-first.lock", 204, b"retry")
    other_file("PUT", "private-second.lock", 201, b"second", legacy=True)
    other_file("PUT", "private-third.lock", 403, b"third")
    for _ in range(3):
        other_file("PUT", "private-third.lock", 403, b"retry", legacy=True)
    fourth = "private-fourth.lock"
    assert bulk([fourth], "other")[fourth]["error"]
    before = alerts()
    upload = "/remote.php/dav/uploads/other/ambiguous-batch"
    dest = f"http://127.0.0.1:{PORT}{OTHER}private-fifth.lock"
    request("MKCOL", upload, 201, user="other", Destination=dest)
    request("PUT", upload + "/00001", 201, b"part", user="other", Destination=dest)
    request("MOVE", upload + "/.file", 403, user="other", Destination=dest, **{"OC-Total-Length": "4"})
    other_file("GET", "private-fifth.lock", 404)
    request("DELETE", upload, 204, user="other")
    notices = alerts()
    incident = [n for n in notices if n not in before and "other" in n["subject"]]
    assert len(incident) == 1 and "ambiguous" in incident[0]["subject"].lower(), incident
    assert "private-" not in json.dumps(incident)
    assert any("ambiguous" in n["subject"].lower() for n in alerts("other"))
    occ("ransomware_protection:block", "other")
    other_file("PUT", "paused-before-expiry.txt", 403, b"paused")
    occ("app:disable", APP)
    occ("app:enable", APP)
    # Run the real expiry job past every temporary window in this disposable server.
    subprocess.run(["php", "-r", r"""
        define("OC_CONSOLE", true);
        require "lib/base.php";
        \OCP\Server::get(\OCA\RansomwareProtection\IncidentStore::class)->expire(time() + 86400);
    """], check=True)
    normal = [f"photo-{i}.jpg" for i in range(100)] + ["COMPOSER.LOCK", "Cargo.lock"]
    blocked = [f"private-retry-{i}.lock" for i in range(100)]
    result = bulk(blocked + normal, "other")
    assert all(result[name]["error"] for name in blocked)
    assert all(not result[name]["error"] for name in normal)
    assert alerts() == notices, "Retries must not send more administrator alerts"
    other_file("PUT", "private-third.lock", 403, b"again")
    other_file("PUT", "another.txt", 201, b"safe")
    other_file("PUT", "new-project.lock", 403, b"test", legacy=True)
    other_file("GET", "private-retry-99.lock", 404)
    request("PUT", FILES + "other-account.lock", 201, b"ok")
    _, personal = session("other", "/settings/user/security")
    assert "New uploads with ambiguous" in personal
    occ("ransomware_protection:block", "other")
    occ("ransomware_protection:block", "other", "--clear-uploads")
    other_file("PUT", "paused-after-review.txt", 403, b"still paused")
    clear_activity()
    other_file("PUT", "private-third.lock", 201, b"reviewed")
    clear_activity()


def test_concurrent_ambiguous_uploads():
    clear_activity()
    names = [f"burst-{n}.lock" for n in range(6)]
    assert sorted(parallel_puts(names)) == [201, 201, 403, 403, 403, 403]
    other_file("PUT", "ordinary-after-burst.txt", 201, b"safe")
    other_file("PUT", "another-burst.lock", 403, b"retry")
    occ("ransomware_protection:block", "other", "--clear-uploads")
    other_file("PUT", "another-burst.lock", 201, b"reviewed")
    clear_activity()


def test_recreated_user_does_not_inherit_upload_restrictions():
    user = "disposable"
    add = ["php", "occ", "user:add", "--password-from-env", user]
    subprocess.run(add, check=True, env={**os.environ, "OC_PASS": PASSWORD})
    for i in range(5):
        request("PUT", f"/remote.php/dav/files/{user}/private-{i}.lock",
                201 if i < 2 else 403, b"sample", user=user)
    occ("user:delete", user)
    subprocess.run(add, check=True, env={**os.environ, "OC_PASS": PASSWORD})
    request("PUT", f"/remote.php/dav/files/{user}/fresh.lock", 201, b"ok", user=user)
    occ("user:delete", user)


def test_parallel_overwrites():
    clear_activity()
    names = [f"private-parallel-{i}" for i in range(4)]
    for name in names:
        other_file("PUT", name, 201, b"original")
    statuses = parallel_puts(names)
    assert sorted(statuses) == [204, 204, 403, 403], statuses
    for name, status in zip(names, statuses):
        assert other_file("GET", name, 200) == (b"changed" if status == 204 else b"original")
    assert len(activity_alert("Overwrites", 3, 4)) == 1
    other_file("PUT", "private-after-parallel", 403, b"new")


def test_overwrites():
    clear_activity()
    occ("ransomware_protection:block", "admin", "--clear")
    names = ["private-one", "private-two.txt", "private-three.locked", "private-four"]
    for name in names:
        other_file("PUT", name, 201, b"original")
    before = alerts()
    for _ in range(4):
        other_file("PUT", names[0], 204, b"edited")
    other_file("MOVE", names[0], 201, destination="private-new")
    other_file("PUT", "private-new", 204, b"edited again")
    other_file("PUT", names[1], 204, b"legacy", legacy=True)
    request("PUT", FILES + "approved.locked", 204, b"independent")
    assert before == alerts(), "Ordinary edits sent an alert"
    # The excluded suffix must have no effect on behavioral detection.
    other_file("PUT", names[2], 403, b"replacement")
    assert other_file("GET", names[2], 200) == b"original"
    notices = activity_alert("Overwrites", 3, 4)
    occ("app:disable", APP)
    occ("app:enable", APP)
    other_file("DELETE", names[3], 403)
    other_file("PUT", "new-file.txt", 403, b"new")
    other_file("MOVE", names[2], 403, destination="private-moved")
    assert notices == activity_alert("Overwrites", 3, 4)
    request("PUT", FILES + "unaffected.txt", 201, b"ok")
    clear_activity()
    other_file("PUT", names[2], 204, b"resumed")


def test_deletions():
    clear_activity()
    other_file("DELETE", "private-new", 204)
    other_file("DELETE", "private-two.txt", 403, legacy=True)
    assert other_file("GET", "private-two.txt", 200) == b"legacy"
    activity_alert("Deletions", 2, 5)
    clear_activity()
    other_file("MKCOL", "private-folder", 201)
    other_file("MKCOL", "private-folder/sub", 201)
    other_file("PUT", "private-folder/a", 201, b"a")
    other_file("PUT", "private-folder/sub/b", 201, b"b")
    other_file("DELETE", "private-folder", 403)
    assert other_file("GET", "private-folder/sub/b", 200) == b"b"


def test_allowed_names_still_count_as_overwrites():
    clear_activity()
    other_file("PUT", "first-burst.lock", 201, b"first")
    other_file("PUT", "second-burst.lock", 403, b"restricted")
    names = ["composer.lock", "Yarn.lock", "custom.studio"]
    for name in names:
        other_file("PUT", name, 201, b"manifest")
    for name in names[:2]:
        other_file("PUT", name, 204, b"update")
    occ("ransomware_protection:block", "other", "--clear-uploads")
    other_file("PUT", names[2], 403, b"update")
    assert other_file("GET", names[2], 200) == b"manifest"
    other_file("PUT", "cargo.lock", 403, b"paused")
    activity_alert("Overwrites", 3, 4)


def test_folder_names():
    clear_activity()
    other_file("MKCOL", "private-source", 201)
    other_file("PUT", "private-source/report.txt", 201, b"original")
    other_file("MOVE", "private-source", 201, destination="private.locky")
    other_file("COPY", "private.locky", 201, destination="CRAB-DECRYPT.txt", legacy=True)
    assert other_file("GET", "CRAB-DECRYPT.txt/report.txt", 200) == b"original"
    other_file("PUT", "private.locky/report.CRAB", 403, b"test")
    other_file("MOVE", "CRAB-DECRYPT.txt", 201, destination="private.studio")
    other_file("MKCOL", "private-third", 201)
    other_file("MOVE", "private-third", 403, destination="private-third-moved")
    activity_alert("Renames", 3, 6)
    other_file("COPY", "private.locky", 403, destination="private-paused")


def test_folder_replacement():
    clear_activity()
    other_file("MKCOL", "private-empty", 201)
    other_file("MKCOL", "private-target.locky", 201)
    for i in range(3):
        other_file("PUT", f"private-target.locky/{i}", 201, b"original")
    other_file("COPY", "private-empty", 403, destination="private-target.locky")
    assert other_file("GET", "private-target.locky/0", 200) == b"original"
    other_file("PUT", "private-after-replacement", 403, b"new")
    activity_alert("Overwrites", 3, 4)


def test_renames():
    clear_activity()
    for i in range(4):
        other_file("COPY", "private-four", 201, destination=f"private-copy-{i}")
    for source, target in [("private-copy-0", "private-x"), ("private-x", "private-y"),
                           ("private-y", "private-z"), ("private-copy-1", "private-copy-2")]:
        other_file("MOVE", source, 204 if target == "private-copy-2" else 201, destination=target)
    other_file("MOVE", "private-copy-3", 403, destination="private-last")
    assert other_file("GET", "private-copy-3", 200) == b"original"
    other_file("GET", "private-last", 404)
    activity_alert("Renames", 3, 6)


def test_replacements_and_bulk():
    clear_activity()
    other_file("COPY", "private-four", 204, destination="private-z")
    other_file("MOVE", "private-copy-2", 204, destination="private-copy-3")
    upload = "/remote.php/dav/uploads/other/replacement"
    dest = f"http://127.0.0.1:{PORT}{OTHER}private-four"
    request("MKCOL", upload, 201, user="other", Destination=dest)
    request("PUT", upload + "/00001", 201, b"part", user="other", Destination=dest)
    request("MOVE", upload + "/.file", 403, user="other", Destination=dest, **{"OC-Total-Length": "4"})
    assert other_file("GET", "private-four", 200) == b"original"
    request("DELETE", upload, 204, user="other")
    clear_activity()
    names = [f"private-bulk-{i}" for i in range(4)]
    for name in names:
        other_file("PUT", name, 201, b"original")
    result = bulk(["private-fresh", *names], "other")
    assert not result["private-fresh"]["error"], result
    assert [result[name]["error"] for name in names] == [False, False, True, True], result
    assert other_file("GET", names[1], 200) == b"ok"
    assert other_file("GET", names[2], 200) == b"original"


def test_activity_settings():
    clear_activity()
    client, page = session("admin", "/settings/admin/" + APP)
    revision = attr(page, "revision")

    def configure(settings):
        nonlocal revision
        payload = {"policy": settings, "revision": revision}
        revision = post(client, attr(page, "save-url"), payload, attr(page, "requesttoken"))["revision"]

    configure(policy("monitor", overwrite=2))
    for i in range(2):
        other_file("PUT", f"private-monitored-{i}.lock", 201, b"allowed")
    reports = activity_alert("New uploads with ambiguous extensions", 2, 30, monitor=True)
    other_file("PUT", "private-monitored-2.lock", 201, b"allowed")
    assert reports == activity_alert("New uploads with ambiguous extensions", 2, 30, monitor=True)
    for i in range(2):
        other_file("PUT", f"private-bulk-{i}", 204, b"allowed")
    reports = activity_alert("Overwrites", 2, 4, monitor=True)
    for i in range(2, 4):
        other_file("PUT", f"private-bulk-{i}", 204, b"allowed")
    assert reports == activity_alert("Overwrites", 2, 4, monitor=True)
    configure({**policy(overwrite=0), "threshold": 3})
    for i in range(3):
        other_file("PUT", f"new-{i}.lock", 201 if i < 2 else 403, b"new")
    # A restriction applies only to new destinations, even with overwrite detection disabled.
    result = bulk(["new-3.lock", "private-monitored-0.lock"], "other")
    assert result["new-3.lock"]["error"] and not result["private-monitored-0.lock"]["error"], result
    upload = "/remote.php/dav/uploads/other/replace-lock"
    dest = f"http://127.0.0.1:{PORT}{OTHER}private-monitored-1.lock"
    request("MKCOL", upload, 201, user="other", Destination=dest)
    request("PUT", upload + "/00001", 201, b"part", user="other", Destination=dest)
    request("MOVE", upload + "/.file", 204, user="other", Destination=dest, **{"OC-Total-Length": "4"})
    assert other_file("GET", "private-monitored-1.lock", 200) == b"part"
    clear_activity()
    configure({**policy(overwrite=0, delete=1), "threshold": 0, "nameAllowance": 0, "notifyAdmins": False})
    for i in range(4):
        other_file("PUT", f"private-bulk-{i}", 204, b"allowed")
    other_file("PUT", "still-blocked.studio", 403, b"test")
    other_file("PUT", "strict.lock", 403, b"test")
    before = alerts()
    other_file("DELETE", "private-four", 403)
    assert other_file("GET", "private-four", 200) == b"original"
    assert before == alerts(), "Unexpected notification to administrators"
    clear_activity()
    single = {**policy(delete=1), "holdMinutes": 1, "threshold": 0, "notify": False}
    single["activity"]["delete"]["windowMinutes"] = 1
    configure(single)
    before = alerts("other")
    other_file("DELETE", "private-four", 403)
    assert before == alerts("other"), "Unexpected notification to the affected user"
    assert any("other" in n["subject"] and n["subject"].endswith("for 1 minute")
               and "1 file in 1 minute." in n["message"] for n in alerts())


def test_incident_assessment():
    clear_activity()
    client, page = session("admin", "/settings/admin/" + APP)
    assert re.search(r'name="assessIncidents"\s+checked', page)
    revision = attr(page, "revision")

    def configure(settings):
        nonlocal revision
        payload = {"policy": settings, "revision": revision}
        revision = post(client, attr(page, "save-url"), payload, attr(page, "requesttoken"))["revision"]

    def measurements(series):
        return b"time,pressure,level\n" + f"{series},10.32,-2\n".encode() * (2000 + series)

    def manifest(release):
        return "".join(f"package-{i}=={release}.2.3\n" for i in range(18)).encode()

    configure({**policy(), "extensions": [], "assessIncidents": False})
    template = b"build = stable\n" * 100
    occ("group:add", "review-team")
    occ("group:adduser", "review-team", "other")
    for uid in ("peer-a", "peer-b", "other"):
        if uid != "other":
            subprocess.run(["php", "occ", "user:add", "--password-from-env", uid], check=True,
                           env={**os.environ, "OC_PASS": PASSWORD})
            occ("group:adduser", "review-team", uid)
        # A fresh S3 fixture has no earlier test files competing for the indexed window.
        count = 6 if S3 else 16
        for i in range(48 if not S3 and uid == "other" else count):
            request("PUT", f"/remote.php/dav/files/{uid}/history-{i}.lock", 201, template, user=uid)
        for i in range(count):
            request("PUT", f"/remote.php/dav/files/{uid}/history-{i}.info", 201, manifest(1), user=uid)
        for i in range(count):
            request("PUT", f"/remote.php/dav/files/{uid}/history-{i}.xyz", 201, measurements(0), user=uid)
    # Backdate only these fixtures on the disposable SQLite instance.
    subprocess.run(["php", "-r", r"""
        define("OC_CONSOLE", true);
        require "lib/base.php";
        $db = \OCP\Server::get(\OCP\IDBConnection::class);
        $old = time() - 172800;
        $where = "path LIKE 'files/history-%.lock' OR path LIKE 'files/history-%.info' OR path LIKE 'files/history-%.xyz'";
        $db->executeStatement("UPDATE *PREFIX*filecache SET mtime = ? WHERE $where", [$old]);
        $db->executeStatement("UPDATE *PREFIX*filecache_extended SET upload_time = ?
            WHERE fileid IN (SELECT fileid FROM *PREFIX*filecache WHERE $where)", [$old]);
    """], check=True)
    def assemble(name, body, expected):
        path = "/remote.php/dav/uploads/other/" + name.replace(".", "-")
        dest = f"http://127.0.0.1:{PORT}{OTHER}{name}"
        request("MKCOL", path, 201, user="other", Destination=dest)
        # Deliver chunks out of order. Split the column header and a data row.
        pieces = [body[:7], body[7:23], body[23:]]
        for number in (3, 1, 2):
            request("PUT", f"{path}/{number:05}", 201, pieces[number - 1], user="other", Destination=dest)
        request("MOVE", path + "/.file", expected, user="other", Destination=dest,
                **{"OC-Total-Length": str(len(body))})
        if expected == 201:
            assert other_file("GET", name, 200) == body
        else:
            other_file("GET", name, 404)
            request("DELETE", path, 204, user="other")

    clear_activity()
    configure({**policy(), "extensions": [".xyz"], "threshold": 5})
    other_file("PUT", "start.xyz", 201, measurements(1))
    assert not bulk_parts([("second.xyz", measurements(2))], "other")["second.xyz"]["error"]
    assemble("assembled.xyz", measurements(3), 201)
    result = bulk_parts([("fourth.xyz", measurements(4)), ("fifth.xyz", measurements(5)),
                         ("after-limit.txt", b"normal")], "other")
    assert [item["error"] for item in result.values()] == [False, True, False], result
    assert other_file("GET", "fourth.xyz", 200) == measurements(4)
    other_file("GET", "fifth.xyz", 404)
    assemble("restricted.xyz", measurements(6), 403)

    if S3:
        print("S3 standard assembly, bulk and shared limit OK", flush=True)
        occ("config:system:set", "memcache.distributed", r"--value=\OC\Memcache\Redis")
        # A non-final S3 part must be at least 5 MiB. Split a record between parts.
        for valid in (True, False):
            clear_activity()
            key = "multipart-ok" if valid else "multipart-bad"
            for i in (1, 2):
                other_file("PUT", f"{key}-{i}.xyz", 201, measurements(i))
            name = key + ".xyz"
            dest = f"http://127.0.0.1:{PORT}{OTHER}{name}"
            path = "/remote.php/dav/uploads/other/" + key
            request("MKCOL", path, 201, user="other", Destination=dest)
            body = b"time,pressure,level\n" + b"7,10.32,-2\n" * 510000
            if not valid:
                body = body[:5250000] + b"\x00" + body[5250001:]
            split = 5 * 1024 * 1024 + 3
            for number, part in ((2, body[split:]), (1, body[:split])):
                # ChunkingV2Plugin terminates beforeMethod:PUT. Sabre returns before sending
                # its response object, so the PHP test server emits an empty HTTP 200.
                assert request("PUT", f"{path}/{number:05}", 200, part, user="other", Destination=dest) == b""
            # Verify that this really exercised the private native target.
            listing = request("PROPFIND", path, 207, user="other", Depth="1")
            assert b".target" in listing, listing[:400]
            request("MOVE", path + "/.file", 201 if valid else 403, user="other",
                    Destination=dest, **{"OC-Total-Length": str(len(body))})
            if valid:
                assert other_file("GET", name, 200) == body
            else:
                other_file("GET", name, 404)
                other_file("PUT", "retry-invalid.xyz", 403, measurements(6))
        occ("config:system:delete", "memcache.distributed")
        print("S3 native assembly and malformed tail OK", flush=True)

    for transport in ("bulk", "chunks"):
        clear_activity()
        first = [(f"{transport}-first-{i}.xyz", measurements(i)) for i in (1, 2)]
        assert all(not part["error"] for part in bulk_parts(first, "other").values())
        data = measurements(3)
        broken = data[:7811] + b"\x00" + data[7812:]
        name = f"{transport}-invalid.xyz"
        if transport == "chunks":
            assemble(name, broken, 403)
        else:
            assert bulk_parts([(name, broken)], "other")[name]["error"]
            other_file("GET", name, 404)
        other_file("PUT", f"{transport}-after.xyz", 403, data)

    clear_activity()
    for i in range(1, 5):
        other_file("PUT", f"measure-{i}.xyz", 201, measurements(i))
        assert other_file("GET", f"measure-{i}.xyz", 200) == measurements(i)
    other_file("PUT", "measure-5.xyz", 403, measurements(5))
    other_file("GET", "measure-5.xyz", 404)
    clear_activity()
    for i in (6, 7):
        other_file("PUT", f"measure-{i}.xyz", 201, measurements(i))
    # Damage a byte outside all three history sample regions. The pending body must be checked in full.
    body = measurements(8)
    damaged = body[:7251] + b"\x00" + body[7252:]
    other_file("PUT", "measure-bad.xyz", 403, damaged)
    other_file("GET", "measure-bad.xyz", 404)
    other_file("PUT", "measure-after.xyz", 403, measurements(9))

    for enabled in (False, True):
        clear_activity()
        configure({**policy(), "extensions": [".info"], "assessIncidents": enabled, "threshold": 5})
        prefix = "profile" if enabled else "unprofiled"
        for release in (2, 3):
            other_file("PUT", f"{prefix}-{release}.info", 201, manifest(release))
        other_file("PUT", f"{prefix}-15.info", 201 if enabled else 403, manifest(15))
        if enabled:
            assert other_file("GET", "profile-15.info", 200) == manifest(15)
            other_file("PUT", "profile-4.info", 201, manifest(4))
            assert other_file("GET", "profile-4.info", 200) == manifest(4)
            other_file("PUT", "profile-5.info", 403, manifest(5))
            other_file("GET", "profile-5.info", 404)
        else:
            other_file("GET", "unprofiled-15.info", 404)
    clear_activity()
    for i in (1, 2):
        other_file("PUT", f"small-{i}.info", 201, manifest(i))
    assemble("small-assembled.info", manifest(3), 201)
    result = bulk_parts([("small-bulk.info", manifest(4)), ("small-last.info", manifest(5))], "other")
    assert not result["small-bulk.info"]["error"] and result["small-last.info"]["error"], result
    assert other_file("GET", "small-bulk.info", 200) == manifest(4)
    clear_activity()
    for release in (6, 7):
        other_file("PUT", f"check-{release}.info", 201, manifest(release))
    other_file("PUT", "changed.info", 403, manifest(8).replace(b"package-7", b"unknown-7"))
    other_file("GET", "changed.info", 404)

    # Same profile, real bytes, same hard threshold. Verification must change the PUT result.
    for enabled in (False, True):
        clear_activity()
        configure({**policy(), "assessIncidents": enabled, "threshold": 5})
        prefix = "verified" if enabled else "disabled"
        for i in range(2):
            other_file("PUT", f"{prefix}-{i}.lock", 201, b"readable text\n" * 500)
        other_file("PUT", f"{prefix}-copy.lock", 201 if enabled else 403, template)
        if enabled:
            assert other_file("GET", "verified-copy.lock", 200) == template
            other_file("PUT", "verified-legacy.lock", 201, template, legacy=True)
            assert other_file("GET", "verified-legacy.lock", 200) == template
            other_file("PUT", "verified-copy.lock", 403, b"replacement")
            assert other_file("GET", "verified-copy.lock", 200) == template
            other_file("PUT", "verified-limit.lock", 403, template)
            other_file("GET", "verified-limit.lock", 404)
            other_file("PUT", "verified-retry.lock", 403, template)
        else:
            other_file("GET", "disabled-copy.lock", 404)
    clear_activity()
    for i in range(2):
        other_file("PUT", f"compare-{i}.lock", 201, b"readable text\n" * 500)
    changed = template[:500] + b"!" + template[501:]
    other_file("PUT", "different.lock", 403, changed)
    other_file("GET", "different.lock", 404)
    other_file("PUT", "later.lock", 403, template)
    clear_activity()
    configure({**policy(), "assessIncidents": True, "threshold": 3})
    for i in range(3):
        other_file("PUT", f"private-text-{i}.lock", 201 if i < 2 else 403, b"readable text\n" * 500)
    notices = alerts()
    assert any("this account and its group" in n["message"] and "appear routine" in n["subject"]
               for n in notices), notices[:1]
    assert all(value not in json.dumps(notices) for value in ("private-text-", "peer-a", "review-team"))
    assert "appear routine" not in json.dumps(alerts("other"))
    other_file("PUT", "private-retry.lock", 403, b"retry")
    clear_activity()
    for i in range(3):
        other_file("PUT", f"private-check-{i}.txt", 201, b"original")
    for i in range(3):
        other_file("PUT", f"private-check-{i}.txt", 204 if i < 2 else 403, bytes(range(256)) * 30)
    assert any("Possible encryption" in n["subject"] for n in alerts())
    assert "Possible encryption" not in json.dumps(alerts("other"))
    assert other_file("GET", "private-check-2.txt", 200) == b"original"
    clear_activity()
    configure(policy())


def install():
    archive = Path("nextcloud.tar.bz2")
    subprocess.run(["curl", "-fsSL", "--connect-timeout", "20", "--max-time", "300", "--retry", "2", "-o", str(archive),
                    f"https://download.nextcloud.com/server/releases/nextcloud-{VERSION}.tar.bz2"], check=True)
    with archive.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != SHA256:
            raise RuntimeError("Nextcloud release checksum mismatch")
    subprocess.run(["tar", "-xf", archive], check=True)
    os.chdir("nextcloud")
    if S3:
        # Only the disposable loopback S3 emulator. No developer or cloud credentials.
        Path("config/fixture.config.php").write_text(r"""<?php
$CONFIG = [
    'objectstore' => ['class' => '\\OC\\Files\\ObjectStore\\S3', 'arguments' => [
        'bucket' => 'rp-fixture', 'key' => 'fixture', 'secret' => 'fixture',
        'hostname' => '127.0.0.1', 'port' => 15000, 'use_ssl' => false,
        'use_path_style' => true, 'region' => 'us-east-1', 'autocreate' => true,
    ]],
    'skeletondirectory' => '',
    'redis' => ['host' => '127.0.0.1', 'port' => 16379],
];
""")
    occ("maintenance:install", "--database=sqlite", "--admin-user=admin", f"--admin-pass={PASSWORD}")
    occ("config:system:set", "appstoreenabled", "--type=boolean", "--value=false")
    occ("config:system:set", "trusted_domains", "1", "--value=127.0.0.1")
    subprocess.run(["php", "occ", "user:add", "--password-from-env", "other"], check=True,
                   env={**os.environ, "OC_PASS": PASSWORD})
    package = subprocess.check_output([sys.executable, SOURCE / "scripts/package.py", "--output", "../dist"],
                                      text=True).strip()
    subprocess.run(["tar", "-xf", package, "-C", "apps"], check=True)


@contextmanager
def server():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    process = subprocess.Popen(["php", "-S", f"127.0.0.1:{port}"], stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                request("GET", "/status.php", 200, port=port)
                break
            except ConnectionRefusedError:
                time.sleep(0.1)
        else:
            raise RuntimeError("Nextcloud server did not start")
        yield port
    finally:
        process.terminate()
        process.wait(timeout=10)


def test_localized_manual():
    occ("user:setting", "other", "core", "lang", "it")
    try:
        _, page = session("other", "/settings/user/security")
        assert 'href="https://nebulas-software.com/it/documentazione/protezione-ransomware-nextcloud/#respond"' in page
    finally:
        occ("user:setting", "other", "core", "lang", "--delete")


def run():
    try:
        if S3:
            occ("app:enable", APP)
            test_incident_assessment()
            print("S3 profile checks OK", flush=True)
            return
        for test in (test_files, test_bulk, test_chunks, test_notifications, test_filename_allowance,
                     test_ambiguous_upload_burst, test_concurrent_ambiguous_uploads,
                     test_recreated_user_does_not_inherit_upload_restrictions, test_settings,
                     test_admin_alert_and_persistence, test_parallel_overwrites, test_overwrites, test_deletions,
                     test_allowed_names_still_count_as_overwrites, test_folder_names, test_folder_replacement,
                     test_renames, test_replacements_and_bulk,
                     test_activity_settings, test_localized_manual, test_incident_assessment):
            test()
            print(test.__name__, "OK", flush=True)
    except Exception:
        log = Path("data/nextcloud.log")
        if log.exists():
            for line in log.read_text().splitlines()[-6:]:
                item = json.loads(line)
                print(item.get("app"), str(item.get("message"))[:260].replace(PASSWORD, "***"))
        raise


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as root:
        os.chdir(root)
        install()
        with server() as PORT:
            run()
        os.chdir(SOURCE)
