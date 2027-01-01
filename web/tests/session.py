"""Production auth smoke test. Uses only loopback services and a missing identity fixture."""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import secrets
import subprocess
import time
from urllib.request import Request, urlopen

from playwright.sync_api import sync_playwright

root = Path(__file__).resolve().parents[2]
viewer = secrets.token_hex(24)
operator = secrets.token_hex(24)
admin = secrets.token_hex(24)
api = "http://127.0.0.1:18080"
web = "http://127.0.0.1:15173"
env = dict(os.environ, KEYPATH_AUTH_MODE="apikey", KEYPATH_ENV="production",
           KEYPATH_API_KEYS=f"viewer:{viewer},admin:{admin},operator:{operator}", KEYPATH_STORAGE_MODE="postgres" if os.getenv("TEST_SESSION_DB") else "memory",
           KEYPATH_HTTP_ADDR="127.0.0.1:18080", KEYPATH_API_METRICS_ADDR="127.0.0.1:19092")


if os.getenv("TEST_SESSION_DB"):
    env["DATABASE_URL"] = os.environ["TEST_SESSION_DB"]


def wait_ready(url):
    for _ in range(100):
        try:
            with urlopen(url, timeout=1) as response:
                if response.status == 200:
                    return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError(f"Not ready: {url}")


def post(path, body):
    req = Request(api + "/api/v1/" + path, data=json.dumps(body).encode(),
                  headers={"Authorization": "Bearer " + admin, "Content-Type": "application/json"})
    with urlopen(req, timeout=10) as response:
        return json.load(response)


def run(browser):
    page = browser.new_page(timezone_id="UTC", viewport={"width": 1440, "height": 1000})
    page.set_default_timeout(20000)
    requests, errors = [], []
    page.on("pageerror", lambda err: errors.append(str(err)))
    page.on("request", lambda req: requests.append((req.url, req.headers.get("authorization"))))
    page.goto(web, wait_until="domcontentloaded")
    page.get_by_label("API key or JWT").fill(viewer)
    page.get_by_role("button", name="Connect").click()
    page.get_by_text("Live PG Event Stream").wait_for()
    assert page.request.get(web + "/api/v1/dashboard").status == 401
    assert page.request.post(web + "/api/v1/ca-bundles", data={},
                             headers={"Authorization": "Bearer " + viewer}).status == 403
    profile = post("mtls-profiles", dict(name="unavailable", cert_source="env:KEYPATH_MTLS_FIXTURE_CERT",
                                         key_source="env:KEYPATH_MTLS_FIXTURE_KEY", verify_now=False))
    # Fail before DNS, persist the failure, and observe the SSE-triggered browser refresh.
    with page.expect_response(lambda r: r.url.endswith("/api/v1/dashboard") and r.status == 200):
        run = post("scans/instant", dict(hostname="fixture.invalid", exposure="internal", save_target=True,
                                         mtls_profile_id=profile["id"]))
        assert run["status"] == "failed" and "mTLS" in run["error_message"]
        assert run["pqc_assessment"]["coverage"]["unknown"] == 2
    page.get_by_role("button", name="Services & rehearsals").click()
    page.get_by_text("Register a service").wait_for()
    page.get_by_text("fixture.invalid:443 · tcp_tls").wait_for()
    page.get_by_role("button", name="CBOM (CycloneDX)").click()
    with page.expect_download() as download:
        page.get_by_text("Download .cbom.json").click()
    with open(download.value.path(), encoding="utf-8") as f:
        assert json.load(f)["specVersion"] == "1.6"
    assert all(viewer not in url for url, _ in requests)
    for path in ["events/stream", "cbom/export?download=true", "/api/v1/services"]:
        assert any(path in url and h == "Bearer " + viewer for url, h in requests), path
    assert viewer not in page.evaluate("JSON.stringify([localStorage,sessionStorage])")
    page.get_by_role("button", name="Sign out").click()
    page.get_by_label("API key or JWT").wait_for()

    def signin(token):
        page.get_by_label("API key or JWT").fill(token)
        page.get_by_role("button", name="Connect").click()
        page.get_by_role("button", name="Services & rehearsals").click()

    signin(operator)
    page.get_by_label("Service name").fill("Payments")
    page.get_by_label("Technical owner").fill("Gateway")
    page.get_by_label("Business owner").fill("Finance")
    page.get_by_label("Confidentiality period").fill("3650")
    page.get_by_label("fixture.invalid:443 · tcp_tls").check()
    page.get_by_label("fixture.invalid:443 · quic_http3").check()
    page.get_by_role("button", name="Save service").click()
    page.get_by_text("Payments · investigate").wait_for()
    page.get_by_text("Observed 0/2").wait_for()
    page.get_by_text("Plan a staging rehearsal").click()
    page.get_by_label("Change ticket").fill("CHG-2026")
    page.get_by_label("Canary configuration").fill("candidate")
    page.get_by_label("Recovery configuration").fill("stable")
    for name,minutes in [("start", -20), ("end", 60)]:
        page.get_by_label("Window "+name).fill((datetime.now(timezone.utc)+timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M"))
    page.get_by_role("button", name="Submit for approval").click()
    page.get_by_text("CHG-2026 · hybrid_kex X25519MLKEM768 · planned").wait_for()
    page.get_by_role("button", name="Sign out").click()
    signin(admin)
    page.get_by_role("button", name="Approve plan and recovery").click()
    page.get_by_text("Record baseline").wait_for()
    with page.expect_download() as download:
        page.get_by_role("button", name="Export service evidence").click()
    with open(download.value.path()) as data:
        service=json.load(data)
    assert service['revision'] == 3 and service['changes'][0]['status'] == 'approved'
    page.get_by_role("button", name="Migration governance").click()
    page.get_by_text("Service priorities").wait_for()
    page.get_by_text("Edit service policy").click()
    page.get_by_label("Evidence age in minutes").fill("30")
    page.get_by_role("button", name="Publish version 2").click()
    page.get_by_text("KP-PQC-001/v1/service-2", exact=False).wait_for()
    with page.expect_download() as download:
        page.get_by_role("button", name="Export portfolio").click()
    with open(download.value.path()) as data:
        report=json.load(data)
    assert report["totals"]["unknown"] == 2 and report["totals"]["observed"] == 0
    assert report["services"][0]["controls"]["max_age_minutes"] == 30
    print("PASS migration governance, policy revision and executive export")
    print("PASS service creation, two paths, operator plan, admin approval and JSON export")
    assert not errors, errors


if __name__ == "__main__":
    backend = subprocess.Popen([os.environ.get("TEST_API", str(root / "bin/keypath-api"))], env=env)
    frontend = None
    try:
        frontend = subprocess.Popen(["node_modules/.bin/vite", "--host", "127.0.0.1",
                                     "--port", "15173", "--strictPort"], cwd=root / "web",
                                    env=dict(os.environ, VITE_API_PROXY=api))
        wait_ready(api + "/healthz")
        wait_ready("http://127.0.0.1:19092/metrics")
        wait_ready(web)
        with sync_playwright() as pw:
            browser = pw.chromium.launch(executable_path=os.getenv("TEST_CHROMIUM"))
            try:
                run(browser)
                print("PASS viewer session, RBAC, missing identity, live event, export and logout")
            finally:
                browser.close()
    finally:
        for process in (frontend, backend):
            if process:
                process.terminate()
                process.wait(timeout=15)
