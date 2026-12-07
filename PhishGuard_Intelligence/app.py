import ipaddress
import json
import os
import socket
import sqlite3
import ssl
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import requests
from flask import Flask, jsonify, render_template, request

from detector import analyze_url

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "phishguard.db"
URLSCAN_API = "https://urlscan.io/api/v1"
URLSCAN_KEY = os.environ.get("URLSCAN_API_KEY", "").strip()
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024
app.config["JSON_SORT_KEYS"] = False
MAX_URL_LENGTH = 2048


def db_connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with db_connect() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT NOT NULL,
            label TEXT,
            score INTEGER,
            scan_uuid TEXT,
            scanned_at TEXT NOT NULL
        )""")


def normalize_url(raw):
    if not isinstance(raw, str):
        raise ValueError("URL must be text.")
    raw = raw.strip()
    if not raw or len(raw) > MAX_URL_LENGTH:
        raise ValueError("Enter a URL up to 2048 characters.")
    if any(ord(c) < 32 or c.isspace() for c in raw):
        raise ValueError("URL must not contain spaces or control characters.")
    if "://" not in raw:
        raw = "https://" + raw
    try:
        parsed = urlsplit(raw)
        _ = parsed.port
        host = parsed.hostname
    except ValueError:
        raise ValueError("Invalid URL or port.") from None
    if parsed.scheme.lower() not in {"http", "https"} or not host or not parsed.netloc:
        raise ValueError("Only valid HTTP and HTTPS URLs are supported.")
    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded usernames or passwords are not accepted.")
    if host.lower() in {"localhost", "localhost.localdomain"} or host.endswith((".local", ".internal")):
        raise ValueError("Local and internal hostnames cannot be scanned.")
    try:
        host.encode("idna")
    except UnicodeError:
        raise ValueError("Invalid hostname.") from None
    return raw, parsed, host


def resolve_public(host):
    """Resolve host and reject private, loopback, link-local and reserved targets."""
    try:
        records = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        raise ValueError("The domain could not be resolved through DNS.") from None
    addresses = sorted({item[4][0] for item in records})
    if not addresses:
        raise ValueError("No IP address was found for this domain.")
    for address in addresses:
        ip = ipaddress.ip_address(address)
        if not ip.is_global:
            raise ValueError("Private, local, or reserved IP destinations are blocked for safety.")
    return addresses


def tls_details(host, port=443):
    info = {"checked": False, "valid": None, "issuer": None, "subject": None,
            "not_before": None, "not_after": None, "protocol": None, "error": None}
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=5) as raw_sock:
            with context.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert()
                info.update({
                    "checked": True,
                    "valid": True,
                    "issuer": ", ".join("=".join(x) for group in cert.get("issuer", []) for x in group),
                    "subject": ", ".join("=".join(x) for group in cert.get("subject", []) for x in group),
                    "not_before": cert.get("notBefore"),
                    "not_after": cert.get("notAfter"),
                    "protocol": tls_sock.version(),
                })
    except ssl.SSLCertVerificationError as exc:
        info.update({"checked": True, "valid": False, "error": str(exc)[:220]})
    except Exception as exc:
        info["error"] = str(exc)[:220]
    return info


def local_intelligence(parsed, host, addresses):
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    tls = tls_details(host, port) if parsed.scheme == "https" else {
        "checked": False, "valid": None, "issuer": None, "subject": None,
        "not_before": None, "not_after": None, "protocol": None,
        "error": "URL uses HTTP; no TLS certificate was checked."}
    return {
        "domain": host,
        "scheme": parsed.scheme.lower(),
        "port": port,
        "ip_addresses": addresses,
        "https": parsed.scheme.lower() == "https",
        "tls": tls,
    }


def submit_urlscan(url, visibility):
    if not URLSCAN_KEY:
        return {"configured": False, "message": "Add URLSCAN_API_KEY to enable remote browser scanning."}
    if visibility not in {"private", "unlisted", "public"}:
        visibility = "private"
    response = requests.post(
        f"{URLSCAN_API}/scan",
        headers={"API-Key": URLSCAN_KEY, "Content-Type": "application/json"},
        json={"url": url, "visibility": visibility, "tags": ["phishguard"]},
        timeout=20,
    )
    if response.status_code == 429:
        raise RuntimeError("urlscan.io rate limit reached. Please wait and try again.")
    if response.status_code in (401, 403):
        raise RuntimeError("urlscan.io rejected the API key. Check URLSCAN_API_KEY.")
    response.raise_for_status()
    data = response.json()
    return {"configured": True, "uuid": data.get("uuid"),
            "visibility": data.get("visibility", visibility),
            "result_url": data.get("result") or f"https://urlscan.io/result/{data.get('uuid')}/"}


def save_history(domain, label, score, scan_uuid):
    with db_connect() as conn:
        conn.execute(
            "INSERT INTO scans(domain,label,score,scan_uuid,scanned_at) VALUES(?,?,?,?,?)",
            (domain, label, score, scan_uuid, datetime.now(timezone.utc).isoformat())
        )


def compact_result(data):
    page = data.get("page") or {}
    task = data.get("task") or {}
    stats = data.get("stats") or {}
    verdicts = data.get("verdicts") or {}
    urlscan_verdict = verdicts.get("urlscan") or {}
    engines = verdicts.get("engines") or {}
    lists = data.get("lists") or {}
    requests_list = (data.get("data") or {}).get("requests") or []
    technologies = []
    for item in (data.get("meta") or {}).get("processors", {}).get("wappa", {}).get("data", {}).get("app", []):
        name = item.get("name") if isinstance(item, dict) else str(item)
        if name and name not in technologies:
            technologies.append(name)
    return {
        "status": "complete",
        "page": {"url": page.get("url"), "domain": page.get("domain"),
                 "title": page.get("title"), "ip": page.get("ip"),
                 "country": page.get("country"), "server": page.get("server"),
                 "status": page.get("status"), "mime_type": page.get("mimeType"),
                 "asn": page.get("asn"), "asnname": page.get("asnname"),
                 "apex_domain": page.get("apexDomain"), "redirected": page.get("redirected")},
        "stats": {"requests": stats.get("requests"), "unique_ips": stats.get("uniqIPs"),
                  "unique_countries": stats.get("uniqCountries"),
                  "protocols": stats.get("protocols"), "resource_types": stats.get("resourceTypes")},
        "verdict": {"malicious": urlscan_verdict.get("malicious"),
                    "score": urlscan_verdict.get("score"),
                    "categories": urlscan_verdict.get("categories", []),
                    "brands": urlscan_verdict.get("brands", []),
                    "engines": engines},
        "lists": {"domains": (lists.get("domains") or [])[:30],
                  "ips": (lists.get("ips") or [])[:30],
                  "urls": (lists.get("urls") or [])[:30]},
        "request_count": len(requests_list),
        "technologies": technologies,
        "task": {"uuid": task.get("uuid"), "visibility": task.get("visibility"), "time": task.get("time")},
    }


@app.get("/")
def home():
    return render_template("index.html")


@app.post("/api/scan")
def api_scan():
    if not request.is_json:
        return jsonify({"error": "Send JSON containing url."}), 415
    body = request.get_json(silent=True) or {}
    try:
        url, parsed, host = normalize_url(body.get("url", ""))
        addresses = resolve_public(host)
        local = local_intelligence(parsed, host, addresses)
        ml = analyze_url(url)
        remote = submit_urlscan(url, body.get("visibility", "private"))
        scan_uuid = remote.get("uuid") if remote.get("configured") else None
        save_history(host, ml.get("label"), ml.get("score"), scan_uuid)
        return jsonify({"url": url, "local": local, "ml": ml, "urlscan": remote})
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except requests.RequestException as exc:
        app.logger.warning("urlscan request failed: %s", exc.__class__.__name__)
        return jsonify({"error": "Could not contact urlscan.io. Check your connection and API settings."}), 502
    except RuntimeError as exc:
        return jsonify({"error": str(exc)}), 502
    except Exception:
        app.logger.exception("Scan failed")
        return jsonify({"error": "Scan failed unexpectedly. Check server logs."}), 500


@app.get("/api/result/<scan_uuid>")
def api_result(scan_uuid):
    if not URLSCAN_KEY:
        return jsonify({"error": "URLSCAN_API_KEY is not configured."}), 503
    if len(scan_uuid) > 64 or not all(c.isalnum() or c == "-" for c in scan_uuid):
        return jsonify({"error": "Invalid scan ID."}), 400
    response = requests.get(f"{URLSCAN_API}/result/{scan_uuid}/",
                            headers={"API-Key": URLSCAN_KEY}, timeout=15)
    if response.status_code == 404:
        return jsonify({"status": "processing", "message": "Remote scan is still processing."}), 202
    if response.status_code == 410:
        return jsonify({"status": "unavailable", "message": "The remote scan result is no longer available."}), 410
    if response.status_code == 429:
        return jsonify({"error": "urlscan.io rate limit reached."}), 429
    if response.status_code in (401, 403):
        return jsonify({"error": "urlscan.io API key was rejected."}), 502
    response.raise_for_status()
    return jsonify(compact_result(response.json()))


@app.get("/api/history")
def api_history():
    with db_connect() as conn:
        rows = conn.execute("SELECT domain,label,score,scan_uuid,scanned_at FROM scans ORDER BY id DESC LIMIT 20").fetchall()
    return jsonify([dict(row) for row in rows])


@app.get("/api/health")
def health():
    return jsonify({"ok": True, "model": "RandomForestModel.sav", "urlscan_configured": bool(URLSCAN_KEY)})


init_db()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="127.0.0.1", port=port, debug=False)
