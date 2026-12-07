"""Regression tests for Render public-HTTPS deploy, /healthz (GET+HEAD), security headers, and zero-localhost frontend."""

from __future__ import annotations

import http.client
import json
import os
import re
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from veribench.server import create_server

REPO_ROOT = Path(__file__).resolve().parents[1]
FRONTEND_DIR = REPO_ROOT / "frontend"


def test_healthz_get_head_and_static_serving(tmp_path: Path) -> None:
    os.environ["VERIBENCH_QUIET_HTTP"] = "1"
    (tmp_path / "index.html").write_text("<!doctype html><html><body>VeriBench</body></html>", encoding="utf-8")
    (tmp_path / "app.js").write_text("console.log('veribench');", encoding="utf-8")

    srv = create_server(host="127.0.0.1", port=0, static_dir=tmp_path)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"

        # GET /healthz
        with urllib.request.urlopen(f"{base}/healthz", timeout=3.0) as r:
            assert r.status == 200
            assert r.headers.get("X-Content-Type-Options") == "nosniff"
            assert r.headers.get("X-Frame-Options") == "SAMEORIGIN"
            assert r.headers.get("Cache-Control") == "no-store"
            data = json.loads(r.read().decode("utf-8"))
        assert data["status"] == "ok"
        assert data["service"] == "veribench-subnet"
        assert data["jurisdiction"] == "Singapore"
        assert data["github"] == "Qidianyan"
        assert data["static_ui_ready"] is True

        # HEAD /healthz (Render probe)
        head_req = urllib.request.Request(f"{base}/healthz", method="HEAD")
        with urllib.request.urlopen(head_req, timeout=3.0) as r:
            assert r.status == 200
            assert int(r.headers.get("Content-Length", "0")) > 0
            assert r.read() == b""

        # HEAD /api/health
        head_api = urllib.request.Request(f"{base}/api/health", method="HEAD")
        with urllib.request.urlopen(head_api, timeout=3.0) as r:
            assert r.status == 200
            assert r.read() == b""

        # HEAD / (static index)
        head_root = urllib.request.Request(f"{base}/", method="HEAD")
        with urllib.request.urlopen(head_root, timeout=3.0) as r:
            assert r.status == 200
            assert "text/html" in (r.headers.get("Content-Type") or "")
            assert r.read() == b""

        # Unknown /api/* must return 404 JSON, never index.html
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(f"{base}/api/does-not-exist", timeout=3.0)
        try:
            assert exc_info.value.code == 404
            err_body = json.loads(exc_info.value.read().decode("utf-8"))
            assert err_body["error"] == "Not found"
        finally:
            exc_info.value.close()

        # Directory traversal blocked (send raw unnormalized path)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
        try:
            conn.request("GET", "/../../etc/passwd")
            trav_resp = conn.getresponse()
            trav_body = trav_resp.read().decode("utf-8")
            assert trav_resp.status == 404
            assert "root:" not in trav_body
        finally:
            conn.close()

        # Invalid POST JSON returns 400 cleanly
        bad_req = urllib.request.Request(
            f"{base}/api/arena/run",
            data=b"{not-json",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as bad_exc:
            urllib.request.urlopen(bad_req, timeout=3.0)
        try:
            assert bad_exc.value.code == 400
            bad_exc.value.read()
        finally:
            bad_exc.value.close()
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2.0)


def test_render_docker_blueprint_and_mit_license_present() -> None:
    dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    dockerignore = (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8")
    render_yaml = (REPO_ROOT / "render.yaml").read_text(encoding="utf-8")
    license_text = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")

    assert "FROM node:" in dockerfile
    assert "FROM python:" in dockerfile
    assert "/healthz" in dockerfile
    assert "USER veribench" in dockerfile
    assert "npm run build" in dockerfile

    assert "*.mp4" in dockerignore
    assert ".git" in dockerignore

    assert "region: singapore" in render_yaml
    assert "runtime: docker" in render_yaml
    assert "healthCheckPath: /healthz" in render_yaml
    assert "dockerfilePath: ./Dockerfile" in render_yaml

    assert "MIT License" in license_text
    assert "Singapore" in license_text


def test_frontend_has_zero_localhost_hardcoding_for_public_origin() -> None:
    assert FRONTEND_DIR.is_dir(), "code/frontend must be bundled inside repo for self-contained Render deploy"
    forbidden = re.compile(r"https?://(?:127\.0\.0\.1|localhost)(?::\d+)?", re.IGNORECASE)
    checked = 0
    for path in list((FRONTEND_DIR / "src").glob("*.ts")) + [FRONTEND_DIR / "index.html"]:
        content = path.read_text(encoding="utf-8")
        assert not forbidden.search(content), f"Hardcoded localhost URL found in {path}"
        checked += 1
    assert checked >= 4

    # Also verify built bundle if present
    dist_assets = FRONTEND_DIR / "dist" / "assets"
    if dist_assets.is_dir():
        for js_file in dist_assets.glob("*.js"):
            content = js_file.read_text(encoding="utf-8")
            assert not forbidden.search(content), f"Hardcoded localhost URL found in built {js_file}"
