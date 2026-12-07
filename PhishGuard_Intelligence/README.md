# PhishGuard Intelligence — URL + Website Scanner

A Flask-based defensive research prototype that combines the supplied Random Forest model with local DNS/TLS inspection and optional urlscan.io remote browser analysis.

## Features

- HTTP and HTTPS URL input.
- Preserves the supplied `RandomForestModel.sav` and original 13-feature pipeline.
- Shows the model's phishing tree-vote percentage and Safe/Suspicious/Risky display category.
- Resolves public DNS addresses and blocks localhost, private, loopback, link-local and reserved destinations before scanning.
- Inspects HTTPS certificate validity, issuer, subject, validity dates and negotiated TLS version.
- Optional urlscan.io API integration for browser-rendered scan results, page metadata, remote IP/country/server, redirects, request statistics, contacted domains/IPs, screenshot/report link and threat verdicts.
- SQLite history stores the domain, model label/score, scan UUID and timestamp. It deliberately does not store the full URL/query string.
- Futuristic responsive frontend with animated scan state.

## Requirements

Python 3.10+ recommended. Install:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

## Run locally

```bash
python app.py
```

Open http://127.0.0.1:5000

## Enable urlscan.io remote analysis

1. Create an account and API key at https://urlscan.io/user/signup.
2. In the same Terminal session, set the key before starting Flask:

```bash
export URLSCAN_API_KEY='paste_your_real_key_here'
python app.py
```

3. Submit a URL. The app creates a remote scan and polls for its result. urlscan.io can take 30 seconds or longer. The API key is used server-side for both submission and result retrieval.

The default scan visibility is **Private**. Users can deliberately choose Unlisted or Public in the UI. Do not submit URLs containing login tokens, session IDs, personal information or confidential paths to any third-party scanner. Check urlscan.io's current visibility and API quota policies.

## What the report shows

- Local: URL scheme, domain, port, DNS IPs, TLS certificate details.
- Model: 13 extracted features, tree vote percentage, number of phishing votes, display category.
- Remote (when API key configured): page title/status, final URL, IP, country, server, ASN, request count, contacted domains, urlscan verdict and full report link.
- History: latest 20 domains and model results.

## Important accuracy limitations

The saved model has 10 decision trees and expects 13 features. Its displayed score is the percentage of trees voting for the phishing class, **not a calibrated probability** and not a measured accuracy score. Safe does not guarantee harmless.

The supplied feature pipeline is preserved to avoid changing the model's training-serving feature semantics. In particular, its `Age_Domain` calculation is based on WHOIS creation/expiration dates rather than true domain age; `DNS_Record` uses WHOIS lookup availability rather than actual DNS record existence; the old Alexa traffic feature is now a fixed legacy fallback. Fixing these requires the original training dataset and retraining/evaluation.

urlscan.io findings are supplied by a third-party remote scanning service and may be incomplete or delayed. A scan submission is not itself a completed result.

## Security notes

- API key is read from the server environment, never exposed to browser JavaScript.
- Local and private IP destinations are blocked before scan submission.
- The app does not directly fetch arbitrary page HTML, reducing SSRF exposure.
- History intentionally omits the full URL to reduce accidental retention of query tokens.
- For a public deployment, add authentication, CSRF protection, per-user quotas, request throttling, HTTPS, and stronger audit/logging controls before exposing it to the internet.

## Endpoints

- `GET /` — frontend
- `POST /api/scan` — local inspection + ML + optional urlscan submission
- `GET /api/result/<uuid>` — remote result polling
- `GET /api/history` — latest local scan history
- `GET /api/health` — health and API-key configured status (never returns the key)
