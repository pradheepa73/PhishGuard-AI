from flask import Flask, render_template, request, send_file
import pickle
import re
import io
import random
from datetime import datetime
from reportlab.pdfgen import canvas
import os

app = Flask(__name__)

app.config["SECRET_KEY"] = os.environ.get(
    "SECRET_KEY",
    "phishguard-development-key"
)

# LOAD MODEL
model = pickle.load(open("model/phishing_model.pkl", "rb"))

# LOAD VECTORIZER
vectorizer = pickle.load(open("model/vectorizer.pkl", "rb"))

analysis_history = []
phishing_count = 0


@app.route("/", methods=["GET", "POST"])
def home():

    global phishing_count

    prediction = None
    confidence = 0
    risk = "LOW"
    risk_color = "green"

    url_warning = []
    header_warnings = []
    detected_words = []
    sender_warnings = []
    credential_warnings = []
    shortener_warnings = []
    subject_warning = []
    urgent_action_warnings = []
    hidden_link_warnings = []
    tld_warnings = []
    risk_summary = []

    attachment_risk = "Safe"

    url_count = 0
    total_links = 0
    email_count = 0
    ip_count = 0
    number_count = 0
    special_char_count = 0
    caps_count = 0
    exclamation_count = 0
    duplicate_links = 0

    email_size = "Short Email"
    priority_level = "Normal"

    domain_name = "Not Found"
    sender_email = "Not Found"

    qr_warning = False
    html_content_detected = False
    filename_warning = False
    large_attachment = False

    file_type = "None"

    readability_score = 0

    recommendation = "No major threats detected."

    analysis_id = f"PG-{random.randint(1000,9999)}"

    analysis_time = datetime.now().strftime(
        "%d-%m-%Y %H:%M:%S"
    )

    if request.method == "POST":

        email_text = request.form.get("email", "")

        uploaded_file = request.files.get("email_file")

        if uploaded_file and uploaded_file.filename:

            file_type = uploaded_file.filename.split(".")[-1].upper()

            uploaded_file.seek(0, 2)
            file_size = uploaded_file.tell()
            uploaded_file.seek(0)

            if file_size > 5 * 1024 * 1024:
                large_attachment = True

            dangerous_extensions = [
                "exe",
                "bat",
                "cmd",
                "scr",
                "js",
                "vbs"
            ]

            extension = uploaded_file.filename.split(".")[-1].lower()

            if extension in dangerous_extensions:
                attachment_risk = "Suspicious"

            suspicious_names = [
                "invoice",
                "payment",
                "bank",
                "security",
                "update"
            ]

            filename = uploaded_file.filename.lower()

            for word in suspicious_names:
                if word in filename:
                    filename_warning = True

            email_text = uploaded_file.read().decode(
                "utf-8",
                errors="ignore"
            )

        email_length = len(email_text.split())

        if email_length > 300:
            email_size = "Long Email"

        elif email_length > 100:
            email_size = "Medium Email"

        urgent_words = [
            "urgent",
            "immediately",
            "asap",
            "action required"
        ]

        for word in urgent_words:
            if word in email_text.lower():
                priority_level = "High"

        phishing_words = [
            "verify",
            "login",
            "password",
            "bank",
            "account",
            "urgent",
            "click",
            "update"
        ]

        for word in phishing_words:
            if word in email_text.lower():
                detected_words.append(word)

        if "spf=fail" in email_text.lower():
            header_warnings.append("SPF Check Failed")

        if "dkim=fail" in email_text.lower():
            header_warnings.append("DKIM Check Failed")

        if "dmarc=fail" in email_text.lower():
            header_warnings.append("DMARC Check Failed")

        suspicious_domains = [
            "fakebank.com",
            "secure-login.net",
            "verify-account.org"
        ]

        for domain in suspicious_domains:
            if domain in email_text.lower():
                sender_warnings.append(
                    f"Suspicious domain detected: {domain}"
                )

        urls = re.findall(
            r'https?://\S+|www\.\S+',
            email_text
        )

        suspicious_keywords = [
            "verify",
            "login",
            "secure",
            "update",
            "bank",
            "account"
        ]

        for url in urls:

            if any(word in url.lower()
                   for word in suspicious_keywords):
                url_warning.append(url)

            if "bit.ly" in url or "tinyurl" in url:
                url_warning.append(url)

        url_count = len(url_warning)
        total_links = len(urls)
        duplicate_links = len(urls) - len(set(urls))

        shorteners = [
            "bit.ly",
            "tinyurl.com",
            "goo.gl"
        ]

        for shortener in shorteners:
            if shortener in email_text.lower():
                shortener_warnings.append(shortener)

        suspicious_subjects = [
            "urgent",
            "verify your account",
            "security alert"
        ]

        for subject in suspicious_subjects:
            if subject in email_text.lower():
                subject_warning.append(subject)

        credential_keywords = [
            "password",
            "otp",
            "pin",
            "credit card",
            "cvv"
        ]

        for keyword in credential_keywords:
            if keyword in email_text.lower():
                credential_warnings.append(keyword)

        urgent_phrases = [
            "act now",
            "verify now",
            "respond immediately"
        ]

        for phrase in urgent_phrases:
            if phrase in email_text.lower():
                urgent_action_warnings.append(phrase)

        qr_keywords = [
            "scan qr",
            "qr code"
        ]

        for keyword in qr_keywords:
            if keyword in email_text.lower():
                qr_warning = True

        html_tags = [
            "<html",
            "<body",
            "<a ",
            "<script"
        ]

        for tag in html_tags:
            if tag in email_text.lower():
                html_content_detected = True

        suspicious_tlds = [
            ".xyz",
            ".top",
            ".click"
        ]

        for url in urls:
            for tld in suspicious_tlds:
                if tld in url.lower():
                    tld_warnings.append(tld)

        email_addresses = re.findall(
            r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}',
            email_text
        )

        email_count = len(email_addresses)

        if email_addresses:
            sender_email = email_addresses[0]

        match = re.search(
            r'@([A-Za-z0-9.-]+\.[A-Za-z]{2,})',
            email_text
        )

        if match:
            domain_name = match.group(1)

        numbers_found = re.findall(r'\d+', email_text)
        number_count = len(numbers_found)

        special_chars = re.findall(
            r'[!@#$%^&*()_+\-=\[\]{};:\'",.<>/?\\|`~]',
            email_text
        )

        special_char_count = len(special_chars)

        capital_words = re.findall(
            r'\b[A-Z]{3,}\b',
            email_text
        )

        caps_count = len(capital_words)

        exclamation_count = email_text.count("!")

        ip_addresses = re.findall(
            r'\b(?:\d{1,3}\.){3}\d{1,3}\b',
            email_text
        )

        ip_count = len(ip_addresses)

        word_count = len(email_text.split())

        sentence_count = max(
            len(re.findall(r'[.!?]+', email_text)),
            1
        )

        readability_score = round(
            word_count / sentence_count,
            2
        )

        threat_score = 0

        threat_score += len(url_warning) * 20
        threat_score += len(header_warnings) * 25
        threat_score += len(detected_words) * 5
        threat_score += len(sender_warnings) * 20

        if threat_score > 100:
            threat_score = 100

        data = vectorizer.transform([email_text])

        result = model.predict(data)[0]

        probabilities = model.predict_proba(data)[0]

        confidence = round(
            max(probabilities) * 100,
            2
        )

        if confidence > 85:
            risk = "HIGH"
            risk_color = "red"

        elif confidence > 60:
            risk = "MEDIUM"
            risk_color = "orange"

        else:
            risk = "LOW"
            risk_color = "green"

        if risk == "HIGH":
            recommendation = (
                "Do not click links or download attachments."
            )

        elif risk == "MEDIUM":
            recommendation = (
                "Proceed carefully and verify sender."
            )

        if result == 1:

            prediction = "⚠️ Phishing Email Detected"

            phishing_count += 1

        else:
            prediction = "✅ Safe Email"

        if header_warnings:
            risk_summary.append(
                "Header authentication issues found"
            )

        if url_warning:
            risk_summary.append(
                "Suspicious URLs detected"
            )

        if sender_warnings:
            risk_summary.append(
                "Suspicious sender/domain detected"
            )

        analysis_history.append({
            "prediction": prediction,
            "confidence": confidence,
            "risk": risk
        })

    return render_template(
        "index.html",
        prediction=prediction,
        confidence=confidence,
        risk=risk,
        risk_color=risk_color,
        total_emails=5421,
        accuracy=96.43,
        url_warning=url_warning,
        header_warnings=header_warnings,
        detected_words=detected_words,
        sender_warnings=sender_warnings,
        email_length=email_length if request.method == "POST" else 0,
        analysis_time=analysis_time,
        phishing_count=phishing_count,
        domain_name=domain_name,
        recommendation=recommendation,
        priority_level=priority_level,
        total_links=total_links,
        email_count=email_count,
        file_type=file_type,
        number_count=number_count,
        special_char_count=special_char_count,
        caps_count=caps_count,
        exclamation_count=exclamation_count,
        attachment_risk=attachment_risk,
        subject_warning=subject_warning,
        shortener_warnings=shortener_warnings,
        credential_warnings=credential_warnings,
        sender_email=sender_email,
        qr_warning=qr_warning,
        urgent_action_warnings=urgent_action_warnings,
        filename_warning=filename_warning,
        risk_summary=risk_summary,
        duplicate_links=duplicate_links,
        html_content_detected=html_content_detected,
        tld_warnings=tld_warnings,
        large_attachment=large_attachment,
        ip_count=ip_count,
        readability_score=readability_score,
        analysis_id=analysis_id,
        url_count=url_count,
        email_size=email_size,
        history=analysis_history
    )


@app.route("/download-report")
def download_report():

    buffer = io.BytesIO()

    pdf = canvas.Canvas(buffer)

    # TITLE
    pdf.setFont("Helvetica-Bold", 18)
    pdf.drawString(180, 800, "PhishGuard AI Report")

    # NORMAL FONT
    pdf.setFont("Helvetica", 12)

    y = 760

    # REPORT CONTENT
    report_lines = [

        f"Prediction: {analysis_history[-1]['prediction'] if analysis_history else 'N/A'}",

        f"Confidence Score: {analysis_history[-1]['confidence'] if analysis_history else 'N/A'}%",

        f"Risk Level: {analysis_history[-1]['risk'] if analysis_history else 'N/A'}",

        f"Generated Time: {datetime.now().strftime('%d-%m-%Y %H:%M:%S')}",

        "",

        "Project: AI Powered Phishing Email Detection System",

        "",

        "Features Included:",

        "- Suspicious URL Detection",

        "- Header Analysis",

        "- Credential Detection",

        "- QR Detection",

        "- Sender Reputation Analysis",

        "- Risk Score Calculation",

        "- Attachment Risk Detection",

        "- PDF Report Generation"

    ]

    # PRINT LINES
    for line in report_lines:

        pdf.drawString(80, y, line)

        y -= 25

    # SAVE PDF
    pdf.save()

    buffer.seek(0)

    return send_file(
        buffer,
        as_attachment=True,
        download_name="PhishGuard_Report.pdf",
        mimetype="application/pdf"
    )


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000)),
        debug=False
    )