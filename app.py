from flask import Flask, render_template, request
from urllib.parse import urlparse
import re

app = Flask(__name__)

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "update", "secure", "account",
    "banking", "password", "confirm", "signin", "wallet"
]

URL_SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl",
    "ow.ly", "is.gd", "buff.ly", "cutt.ly"
]

def scan_url(url):
    score = 0
    warnings = []

    parsed_url = urlparse(url)
    domain = parsed_url.netloc.lower()
    path = parsed_url.path.lower()

    if not url.startswith("https://"):
        score += 20
        warnings.append("URL does not use HTTPS.")

    ip_pattern = r"(\d{1,3}\.){3}\d{1,3}"
    if re.search(ip_pattern, domain):
        score += 25
        warnings.append("URL contains an IP address instead of a domain name.")

    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword in url.lower():
            score += 10
            warnings.append(f"Suspicious keyword found: {keyword}")

    if domain in URL_SHORTENERS:
        score += 20
        warnings.append("URL uses a known URL shortener.")

    if len(url) > 75:
        score += 15
        warnings.append("URL is unusually long.")

    if "@" in url:
        score += 25
        warnings.append("URL contains '@', which can hide the real destination.")

    if score >= 70:
        risk = "🔴 High Risk"
    elif score >= 35:
        risk = "🟡 Medium Risk"
    else:
        risk = "🟢 Low Risk"

    return {
        "url": url,
        "domain": domain,
        "score": min(score, 100),
        "risk": risk,
        "warnings": warnings if warnings else ["No major suspicious signs found."]
    }

@app.route("/", methods=["GET", "POST"])
def index():
    result = None

    if request.method == "POST":
        url = request.form.get("url")

        if url:
            result = scan_url(url)

    return render_template("index.html", result=result)

if __name__ == "__main__":
    app.run(debug=True)