# PhishGuard — Phishing Website Detector

A defensive, cloud-hosted web app that analyzes the **text of a URL** (it never opens the site) and returns a risk level — **Low Risk / Suspicious / High Risk** — with the reasons, in English and Arabic.

Cloud Computing course project — Sphinx University.

## Run locally

```bash
python -m venv venv
venv\Scripts\activate          # Windows  (Linux/Mac: source venv/bin/activate)
pip install -r requirements.txt
python app.py                  # open http://127.0.0.1:5000
```

## Tests

```bash
pip install -r requirements-dev.txt   # runtime requirements + pytest
python -m pytest -q
```

## Project layout

| Path | Purpose |
|---|---|
| `analyzer.py` | Analysis engine: 7 indicators, weights, thresholds |
| `app.py` | Flask backend: `POST /scan`, `GET /health` |
| `public/` | Frontend (HTML/CSS/JS, EN/AR, mobile-friendly) |
| `tests/` | pytest suite (doc test plan + indicators + API) |
| `vercel.json` | Security headers + bundle settings for Vercel |

## Scoring (tunable in `analyzer.py`)

| Indicator | Points |
|---|---|
| IP address instead of domain (also decimal / hex / octal forms like `3232235777`) | 4 |
| Brand name in a different domain / look-alike (`faceb00k`, `rnicrosoft`, Cyrillic `а`) or before `@` | 4 |
| `@` in the URL | 3 |
| Subdomains: 2 / 3+ | 1 / 2 |
| URL length > 75 / > 120 | 1 / 2 |
| Sensitive keyword (each, max 4) | 1 |
| No HTTPS | 1 |
| 2+ hyphens, 4+ digits in host, `//` in path | 1 each |
| Punycode (`xn--`) or non-English look-alike letters | 2 |

**0–2 → Low Risk · 3–5 → Suspicious · 6+ → High Risk**

## Deploy on Vercel

1. Push this folder to a GitHub repository (the folder with `app.py` must be the repo root).
2. Go to vercel.com → **Add New… → Project** → import the repository → **Deploy**.
   Vercel detects Flask from `app.py` and `requirements.txt`; no build settings are needed.
3. Open the `*.vercel.app` URL it gives you.

Or from the command line:

```bash
npm i -g vercel
vercel          # first run: preview deployment
vercel --prod   # promote to production
```

Notes:
- Static files live in `public/` (Vercel serves that folder from its CDN; Flask serves it too when you run locally).
- Security headers for the static files are set in `vercel.json`; the API responses get them from `app.py`.
- Vercel runs the app as a serverless function, so there is no VM, Nginx or systemd here.

## Security notes

- Defensive only: no scanning or attacking of any website.
- Input is validated (length, scheme, host format); only `http`/`https` accepted.
- URLs are analyzed in memory and never stored or logged by the app.
- Limitation: URL-only detection — a well-crafted phishing URL may look clean, and some legitimate URLs may be flagged. A brand name that appears only in the path (e.g. `evil.com/paypal/login`) is not treated as a brand spoof.
