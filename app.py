"""PhishGuard - Flask backend."""
from flask import Flask, jsonify, request, send_from_directory

from analyzer import InvalidURL, analyze

# Static files live in public/: Vercel serves that folder from its CDN, and
# Flask serves the same folder when you run the app locally.
app = Flask(__name__, static_folder="public", static_url_path="")
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024  # a URL never needs more than this

ERRORS = {
    "empty": ("Please enter a URL.", "من فضلك أدخل رابط."),
    "invalid": ("Invalid URL. Example: https://example.com/page", "الرابط غير صالح. مثال: https://example.com/page"),
    "scheme": ("Only http and https links can be analyzed.", "بنحلل روابط http و https بس."),
    "too_long": ("The URL is too long.", "الرابط طويل جداً."),
}


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; "
        "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    )
    return resp


@app.get("/")
def index():
    return send_from_directory(app.static_folder, "index.html")


@app.get("/health")
def health():
    return jsonify(status="ok")


@app.post("/scan")
def scan():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):  # list / string / number / invalid JSON
        data = {}
    raw = data.get("url", "")
    if not isinstance(raw, str):
        raw = ""
    try:
        result = analyze(raw)
    except InvalidURL as e:
        en, ar = ERRORS.get(e.code, ERRORS["invalid"])
        return jsonify(error=e.code, message_en=en, message_ar=ar), 400
    # Nothing is stored or logged: the URL is analysed in memory only.
    return jsonify(result.to_dict())


@app.errorhandler(413)
def too_large(_):
    en, ar = ERRORS["too_long"]
    return jsonify(error="too_long", message_en=en, message_ar=ar), 413


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
