import re
import os
from flask import Flask, render_template, request

app = Flask(__name__)

def check_phishing(url):
    score = 0
    reasons = []

    if len(url) > 75:
        score += 1
        reasons.append("URL too long")
    if "@" in url:
        score += 1
        reasons.append("Contains '@' symbol")
    if re.search(r'\d+\.\d+\.\d+\.\d+', url):
        score += 1
        reasons.append("Contains IP address instead of domain")
    if url.count("-") > 3:
        score += 1
        reasons.append("Too many hyphens (suspicious)")
    if "login" in url.lower() or "verify" in url.lower():
        score += 1
        reasons.append("Contains sensitive keywords like 'login'")

    if score >= 3:
        return "PHISHING", reasons
    elif score >= 1:
        return "SUSPICIOUS", reasons
    else:
        return "SAFE", ["Looks clean"]

@app.route('/', methods=['GET', 'POST'])
def home():
    result = None
    url = ""
    reasons = []
    if request.method == 'POST':
        url = request.form['url']
        result, reasons = check_phishing(url)
    return render_template('index.html', result=result, url=url, reasons=reasons)
import os

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)

