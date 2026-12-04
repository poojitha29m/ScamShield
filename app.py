<<<<<<< HEAD

import os
import json
import re
import sqlite3
from datetime import datetime

from flask import (
    Flask, render_template, request,
    redirect, url_for, flash
)
from dotenv import load_dotenv
from groq import Groq


# -----------------------------------------
# 1. APPLICATION CONFIGURATION
# -----------------------------------------

load_dotenv()

app = Flask(__name__)

app.secret_key = os.getenv(
    "FLASK_SECRET_KEY",
    "scamshield-development-secret"
)

DATABASE = "database.db"

GROQ_API_KEY = os.getenv("GROQ_API_KEY")

# Current Groq model
GROQ_MODEL = "openai/gpt-oss-20b"

MAX_CONTENT_LENGTH = 10000


# -----------------------------------------
# 2. DATABASE CONNECTION
# -----------------------------------------

def get_db_connection():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    connection = get_db_connection()

    connection.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            input_type TEXT NOT NULL,
            content TEXT NOT NULL,
            risk TEXT NOT NULL,
            score INTEGER NOT NULL,
            explanation TEXT,
            warning_signs TEXT,
            safety_tips TEXT,
            created_at TEXT NOT NULL
        )
    """)

    connection.commit()
    connection.close()


initialize_database()


# -----------------------------------------
# 3. HELPER FUNCTIONS
# -----------------------------------------

def clean_list(value):
    """Make sure AI list fields are valid lists."""

    if isinstance(value, list):
        return [str(item) for item in value]

    if isinstance(value, str):
        return [value] if value.strip() else []

    return []


def normalize_result(data):
    """Prepare the AI response for the result page."""

    risk = str(
        data.get("risk_level", data.get("risk", "Medium"))
    ).capitalize()

    if risk not in ["Low", "Medium", "High"]:
        risk = "Medium"

    try:
        score = int(
            data.get("risk_score", data.get("score", 50))
        )
    except (ValueError, TypeError):
        score = 50

    score = max(0, min(100, score))

    return {
        "risk": risk,
        "risk_level": risk,
        "score": score,
        "risk_score": score,
        "explanation": str(
            data.get(
                "explanation",
                "The content was analyzed for suspicious patterns."
            )
        ),
        "warning_signs": clean_list(
            data.get("warning_signs", [])
        ),
        "safety_tips": clean_list(
            data.get("safety_tips", [])
        )
    }


# -----------------------------------------
# 4. AI SCAM DETECTION
# -----------------------------------------

def analyze_with_ai(input_type, content):

    if not GROQ_API_KEY:
        raise ValueError(
            "Groq API key is missing. Check your .env file."
        )

    client = Groq(api_key=GROQ_API_KEY)

    system_prompt = """
You are ScamShield AI, a digital safety and scam
risk assessment assistant.

Analyze the submitted SMS, email or website URL.

Look for:
- Phishing attempts
- Fake job and internship offers
- Suspicious payment requests
- OTP, PIN or password requests
- Fake prizes and lottery messages
- Impersonation
- Suspicious links
- Urgent or threatening language
- Requests for sensitive financial information

IMPORTANT:
Do not assume every message is a scam.
Be careful and fair in your assessment.
A URL alone does not prove that a website is malicious.
Do not claim that you visited or verified a website.

Return only a valid JSON object in this format:

{
    "risk_level": "Low, Medium or High",
    "risk_score": 0,
    "explanation": "Simple explanation of the result",
    "warning_signs": [
        "Warning sign 1",
        "Warning sign 2"
    ],
    "safety_tips": [
        "Safety recommendation 1",
        "Safety recommendation 2"
    ]
}

Risk score:
0 means very low apparent risk.
100 means very high apparent risk.

Use simple English.
Do not include Markdown formatting.
"""

    user_prompt = f"""
Input category: {input_type}

Content submitted by the user:
{content}

Analyze this content and return the requested JSON.
"""

    response = client.chat.completions.create(
        model=GROQ_MODEL,
        messages=[
            {
                "role": "system",
                "content": system_prompt
            },
            {
                "role": "user",
                "content": user_prompt
            }
        ],
        response_format={"type": "json_object"},
        max_completion_tokens=1200
    )

    answer = response.choices[0].message.content

    if not answer:
        raise ValueError("The AI returned an empty response.")

    # Remove accidental Markdown code fences
    answer = answer.strip()
    answer = re.sub(r"^```(?:json)?\s*", "", answer)
    answer = re.sub(r"\s*```$", "", answer)

    data = json.loads(answer)

    return normalize_result(data)


# -----------------------------------------
# 5. HOME PAGE
# -----------------------------------------

@app.route("/")
def home():
    return render_template("index.html")


# -----------------------------------------
# 6. SMS DETECTION PAGE
# -----------------------------------------

@app.route("/sms")
def sms():
    return render_template("sms.html")


# -----------------------------------------
# 7. EMAIL ANALYSIS PAGE
# -----------------------------------------

@app.route("/email")
def email():
    return render_template("email.html")


# -----------------------------------------
# 8. WEBSITE URL ANALYSIS PAGE
# -----------------------------------------

@app.route("/url")
def url():
    return render_template("url.html")


# -----------------------------------------
# 9. MAIN ANALYSIS ROUTE
# -----------------------------------------

@app.route("/analyze", methods=["POST"])
def analyze():

    input_type = request.form.get(
        "input_type", ""
    ).strip().upper()

    content = request.form.get(
        "content", ""
    ).strip()

    allowed_types = ["SMS", "EMAIL", "URL"]

    # Validate input type
    if input_type not in allowed_types:
        flash("Please select a valid scan type.", "error")
        return redirect(url_for("home"))

    # Validate content
    if not content:
        flash("Please enter content to analyze.", "error")
        return redirect(url_for("home"))

    if len(content) > MAX_CONTENT_LENGTH:
        flash("Your input is too long.", "error")
        return redirect(url_for("home"))

    if input_type == "URL":
        if not re.match(r"^https?://", content, re.IGNORECASE):
            flash(
                "Please enter a complete URL starting with http:// or https://.",
                "error"
            )
            return redirect(url_for("url"))

    try:

        # Call Groq AI
        result = analyze_with_ai(input_type, content)

        created_at = datetime.now().strftime(
            "%d-%m-%Y %I:%M %p"
        )

        # Save scan to database
        connection = get_db_connection()

        cursor = connection.execute("""
            INSERT INTO scans (
                input_type,
                content,
                risk,
                score,
                explanation,
                warning_signs,
                safety_tips,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            input_type,
            content,
            result["risk"],
            result["score"],
            result["explanation"],
            json.dumps(result["warning_signs"]),
            json.dumps(result["safety_tips"]),
            created_at
        ))

        scan_id = cursor.lastrowid

        connection.commit()
        connection.close()

        # Send all information to result.html
        scan = {
            "id": scan_id,
            "input_type": input_type,
            "content": content,
            "created_at": created_at,
            **result
        }

        return render_template(
            "result.html",
            result=result,
            scan=scan,
            input_type=input_type,
            content=content,
            scan_id=scan_id
        )

    except Exception as error:

        app.logger.exception(
            "SCAMSHIELD ANALYSIS FAILED"
        )

        # Keep detailed technical errors in the terminal.
        # Show a safe message in the browser.
        if isinstance(error, ValueError):
            message = str(error)
        else:
            message = (
                "AI analysis could not be completed. "
                "Check your internet connection, API key, "
                "model availability and Groq usage limits."
            )

        flash(
            f"Analysis failed: {message}",
            "error"
        )

        return redirect(url_for("home"))


# -----------------------------------------
# 10. SCAN HISTORY PAGE
# -----------------------------------------

@app.route("/history")
def history():

    connection = get_db_connection()

    rows = connection.execute("""
        SELECT * FROM scans
        ORDER BY id DESC
    """).fetchall()

    connection.close()

    scans = []

    for row in rows:

        item = dict(row)

        try:
            item["warning_signs"] = json.loads(
                item["warning_signs"] or "[]"
            )
        except (ValueError, TypeError):
            item["warning_signs"] = []

        try:
            item["safety_tips"] = json.loads(
                item["safety_tips"] or "[]"
            )
        except (ValueError, TypeError):
            item["safety_tips"] = []

        # Compatibility with different history templates
        item["risk_level"] = item["risk"]
        item["risk_score"] = item["score"]

        scans.append(item)

    return render_template(
        "history.html",
        scans=scans,
        history=scans
    )
import json

@app.route("/view-scan/<int:scan_id>")
def view_scan(scan_id):

    connection = get_db_connection()

    scan = connection.execute(
        "SELECT * FROM scans WHERE id = ?",
        (scan_id,)
    ).fetchone()

    connection.close()

    if scan is None:
        return "Scan not found", 404

    scan = dict(scan)

    result = {
        "risk": scan["risk"],
        "score": scan["score"],
        "explanation": scan["explanation"],
        "warning_signs": scan["warning_signs"],
        "safety_tips": scan["safety_tips"]
    }

    try:
        result["warning_signs"] = json.loads(
            result["warning_signs"] or "[]"
        )
    except (TypeError, ValueError):
        result["warning_signs"] = []

    try:
        result["safety_tips"] = json.loads(
            result["safety_tips"] or "[]"
        )
    except (TypeError, ValueError):
        result["safety_tips"] = []

    return render_template(
        "result.html",
        result=result,
        scan=scan
    )


# -----------------------------------------
# RISK ASSESSMENT DASHBOARD
# -----------------------------------------

@app.route("/risk")
def risk():

    connection = get_db_connection()

    rows = connection.execute("""
        SELECT * FROM scans
        ORDER BY id DESC
    """).fetchall()

    connection.close()

    scans = [dict(row) for row in rows]

    total_scans = len(scans)

    low_count = sum(
        1 for s in scans if s["risk"].lower() == "low"
    )

    medium_count = sum(
        1 for s in scans if s["risk"].lower() == "medium"
    )

    high_count = sum(
        1 for s in scans if s["risk"].lower() == "high"
    )

    risk_data = []

    for label, count, css in [
        ("Low Risk", low_count, "low-fill"),
        ("Medium Risk", medium_count, "medium-fill"),
        ("High Risk", high_count, "high-fill")
    ]:

        percentage = (
            round(count / total_scans * 100)
            if total_scans else 0
        )

        risk_data.append({
            "label": label,
            "count": count,
            "percentage": percentage,
            "css": css
        })

    return render_template(
        "risk.html",
        scans=scans[:10],
        total_scans=total_scans,
        low_count=low_count,
        medium_count=medium_count,
        high_count=high_count,
        risk_data=risk_data
    )


# -----------------------------------------
# SAFETY GUIDANCE
# -----------------------------------------

@app.route("/guidance")
def guidance():

    return render_template("guidance.html")


# -----------------------------------------
# 11. CLEAR SCAN HISTORY
# -----------------------------------------

@app.route("/clear-history", methods=["POST", "GET"])
def clear_history():

    connection = get_db_connection()

    connection.execute("DELETE FROM scans")

    connection.commit()
    connection.close()

    flash("Your scan history has been cleared.", "success")

    return redirect(url_for("history"))


# -----------------------------------------
# 12. ERROR HANDLING
# -----------------------------------------

@app.errorhandler(404)
def page_not_found(error):
    return """
        <h1>404 - Page Not Found</h1>
        <p>The requested page does not exist.</p>
        <a href="/">Return to Home</a>
    """, 404


@app.errorhandler(413)
def file_too_large(error):
    return "The submitted content is too large.", 413


# -----------------------------------------
# 13. RUN APPLICATION
# -----------------------------------------

if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
=======

import os
import json
import re
import sqlite3
from datetime import datetime

from flask import (
    Flask, render_template, request,
    redirect, url_for, flash
)
from dotenv import load_dotenv
from groq import Groq


# -----------------------------------------
# 1. APPLICATION CONFIGURATION
# -----------------------------------------

load_dotenv()

app = Flask(__name__)

app.secret_key = os.getenv(
    "FLASK_SECRET_KEY",
    "scamshield-development-secret"
)

DATABASE = "database.db"

GROQ_API_KEY = os.getenv("GROQ_API_KEY")

# Current Groq model
GROQ_MODEL = "openai/gpt-oss-20b"

MAX_CONTENT_LENGTH = 10000


# -----------------------------------------
# 2. DATABASE CONNECTION
# -----------------------------------------

def get_db_connection():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    connection = get_db_connection()

    connection.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            input_type TEXT NOT NULL,
            content TEXT NOT NULL,
            risk TEXT NOT NULL,
            score INTEGER NOT NULL,
            explanation TEXT,
            warning_signs TEXT,
            safety_tips TEXT,
            created_at TEXT NOT NULL
        )
    """)

    connection.commit()
    connection.close()


initialize_database()


# -----------------------------------------
# 3. HELPER FUNCTIONS
# -----------------------------------------

def clean_list(value):
    """Make sure AI list fields are valid lists."""

    if isinstance(value, list):
        return [str(item) for item in value]

    if isinstance(value, str):
        return [value] if value.strip() else []

    return []


def normalize_result(data):
    """Prepare the AI response for the result page."""

    risk = str(
        data.get("risk_level", data.get("risk", "Medium"))
    ).capitalize()

    if risk not in ["Low", "Medium", "High"]:
        risk = "Medium"

    try:
        score = int(
            data.get("risk_score", data.get("score", 50))
        )
    except (ValueError, TypeError):
        score = 50

    score = max(0, min(100, score))

    return {
        "risk": risk,
        "risk_level": risk,
        "score": score,
        "risk_score": score,
        "explanation": str(
            data.get(
                "explanation",
                "The content was analyzed for suspicious patterns."
            )
        ),
        "warning_signs": clean_list(
            data.get("warning_signs", [])
        ),
        "safety_tips": clean_list(
            data.get("safety_tips", [])
        )
    }


# -----------------------------------------
# 4. AI SCAM DETECTION
# -----------------------------------------

def analyze_with_ai(input_type, content):

    if not GROQ_API_KEY:
        raise ValueError(
            "Groq API key is missing. Check your .env file."
        )

    client = Groq(api_key=GROQ_API_KEY)

    system_prompt = """
You are ScamShield AI, a digital safety and scam
risk assessment assistant.

Analyze the submitted SMS, email or website URL.

Look for:
- Phishing attempts
- Fake job and internship offers
- Suspicious payment requests
- OTP, PIN or password requests
- Fake prizes and lottery messages
- Impersonation
- Suspicious links
- Urgent or threatening language
- Requests for sensitive financial information

IMPORTANT:
Do not assume every message is a scam.
Be careful and fair in your assessment.
A URL alone does not prove that a website is malicious.
Do not claim that you visited or verified a website.

Return only a valid JSON object in this format:

{
    "risk_level": "Low, Medium or High",
    "risk_score": 0,
    "explanation": "Simple explanation of the result",
    "warning_signs": [
        "Warning sign 1",
        "Warning sign 2"
    ],
    "safety_tips": [
        "Safety recommendation 1",
        "Safety recommendation 2"
    ]
}

Risk score:
0 means very low apparent risk.
100 means very high apparent risk.

Use simple English.
Do not include Markdown formatting.
"""

    user_prompt = f"""
Input category: {input_type}

Content submitted by the user:
{content}

Analyze this content and return the requested JSON.
"""

    response = client.chat.completions.create(
        model=GROQ_MODEL,
        messages=[
            {
                "role": "system",
                "content": system_prompt
            },
            {
                "role": "user",
                "content": user_prompt
            }
        ],
        response_format={"type": "json_object"},
        max_completion_tokens=1200
    )

    answer = response.choices[0].message.content

    if not answer:
        raise ValueError("The AI returned an empty response.")

    # Remove accidental Markdown code fences
    answer = answer.strip()
    answer = re.sub(r"^```(?:json)?\s*", "", answer)
    answer = re.sub(r"\s*```$", "", answer)

    data = json.loads(answer)

    return normalize_result(data)


# -----------------------------------------
# 5. HOME PAGE
# -----------------------------------------

@app.route("/")
def home():
    return render_template("index.html")


# -----------------------------------------
# 6. SMS DETECTION PAGE
# -----------------------------------------

@app.route("/sms")
def sms():
    return render_template("sms.html")


# -----------------------------------------
# 7. EMAIL ANALYSIS PAGE
# -----------------------------------------

@app.route("/email")
def email():
    return render_template("email.html")


# -----------------------------------------
# 8. WEBSITE URL ANALYSIS PAGE
# -----------------------------------------

@app.route("/url")
def url():
    return render_template("url.html")


# -----------------------------------------
# 9. MAIN ANALYSIS ROUTE
# -----------------------------------------

@app.route("/analyze", methods=["POST"])
def analyze():

    input_type = request.form.get(
        "input_type", ""
    ).strip().upper()

    content = request.form.get(
        "content", ""
    ).strip()

    allowed_types = ["SMS", "EMAIL", "URL"]

    # Validate input type
    if input_type not in allowed_types:
        flash("Please select a valid scan type.", "error")
        return redirect(url_for("home"))

    # Validate content
    if not content:
        flash("Please enter content to analyze.", "error")
        return redirect(url_for("home"))

    if len(content) > MAX_CONTENT_LENGTH:
        flash("Your input is too long.", "error")
        return redirect(url_for("home"))

    if input_type == "URL":
        if not re.match(r"^https?://", content, re.IGNORECASE):
            flash(
                "Please enter a complete URL starting with http:// or https://.",
                "error"
            )
            return redirect(url_for("url"))

    try:

        # Call Groq AI
        result = analyze_with_ai(input_type, content)

        created_at = datetime.now().strftime(
            "%d-%m-%Y %I:%M %p"
        )

        # Save scan to database
        connection = get_db_connection()

        cursor = connection.execute("""
            INSERT INTO scans (
                input_type,
                content,
                risk,
                score,
                explanation,
                warning_signs,
                safety_tips,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            input_type,
            content,
            result["risk"],
            result["score"],
            result["explanation"],
            json.dumps(result["warning_signs"]),
            json.dumps(result["safety_tips"]),
            created_at
        ))

        scan_id = cursor.lastrowid

        connection.commit()
        connection.close()

        # Send all information to result.html
        scan = {
            "id": scan_id,
            "input_type": input_type,
            "content": content,
            "created_at": created_at,
            **result
        }

        return render_template(
            "result.html",
            result=result,
            scan=scan,
            input_type=input_type,
            content=content,
            scan_id=scan_id
        )

    except Exception as error:

        app.logger.exception(
            "SCAMSHIELD ANALYSIS FAILED"
        )

        # Keep detailed technical errors in the terminal.
        # Show a safe message in the browser.
        if isinstance(error, ValueError):
            message = str(error)
        else:
            message = (
                "AI analysis could not be completed. "
                "Check your internet connection, API key, "
                "model availability and Groq usage limits."
            )

        flash(
            f"Analysis failed: {message}",
            "error"
        )

        return redirect(url_for("home"))


# -----------------------------------------
# 10. SCAN HISTORY PAGE
# -----------------------------------------

@app.route("/history")
def history():

    connection = get_db_connection()

    rows = connection.execute("""
        SELECT * FROM scans
        ORDER BY id DESC
    """).fetchall()

    connection.close()

    scans = []

    for row in rows:

        item = dict(row)

        try:
            item["warning_signs"] = json.loads(
                item["warning_signs"] or "[]"
            )
        except (ValueError, TypeError):
            item["warning_signs"] = []

        try:
            item["safety_tips"] = json.loads(
                item["safety_tips"] or "[]"
            )
        except (ValueError, TypeError):
            item["safety_tips"] = []

        # Compatibility with different history templates
        item["risk_level"] = item["risk"]
        item["risk_score"] = item["score"]

        scans.append(item)

    return render_template(
        "history.html",
        scans=scans,
        history=scans
    )
import json

@app.route("/view-scan/<int:scan_id>")
def view_scan(scan_id):

    connection = get_db_connection()

    scan = connection.execute(
        "SELECT * FROM scans WHERE id = ?",
        (scan_id,)
    ).fetchone()

    connection.close()

    if scan is None:
        return "Scan not found", 404

    scan = dict(scan)

    result = {
        "risk": scan["risk"],
        "score": scan["score"],
        "explanation": scan["explanation"],
        "warning_signs": scan["warning_signs"],
        "safety_tips": scan["safety_tips"]
    }

    try:
        result["warning_signs"] = json.loads(
            result["warning_signs"] or "[]"
        )
    except (TypeError, ValueError):
        result["warning_signs"] = []

    try:
        result["safety_tips"] = json.loads(
            result["safety_tips"] or "[]"
        )
    except (TypeError, ValueError):
        result["safety_tips"] = []

    return render_template(
        "result.html",
        result=result,
        scan=scan
    )


# -----------------------------------------
# RISK ASSESSMENT DASHBOARD
# -----------------------------------------

@app.route("/risk")
def risk():

    connection = get_db_connection()

    rows = connection.execute("""
        SELECT * FROM scans
        ORDER BY id DESC
    """).fetchall()

    connection.close()

    scans = [dict(row) for row in rows]

    total_scans = len(scans)

    low_count = sum(
        1 for s in scans if s["risk"].lower() == "low"
    )

    medium_count = sum(
        1 for s in scans if s["risk"].lower() == "medium"
    )

    high_count = sum(
        1 for s in scans if s["risk"].lower() == "high"
    )

    risk_data = []

    for label, count, css in [
        ("Low Risk", low_count, "low-fill"),
        ("Medium Risk", medium_count, "medium-fill"),
        ("High Risk", high_count, "high-fill")
    ]:

        percentage = (
            round(count / total_scans * 100)
            if total_scans else 0
        )

        risk_data.append({
            "label": label,
            "count": count,
            "percentage": percentage,
            "css": css
        })

    return render_template(
        "risk.html",
        scans=scans[:10],
        total_scans=total_scans,
        low_count=low_count,
        medium_count=medium_count,
        high_count=high_count,
        risk_data=risk_data
    )


# -----------------------------------------
# SAFETY GUIDANCE
# -----------------------------------------

@app.route("/guidance")
def guidance():

    return render_template("guidance.html")


# -----------------------------------------
# 11. CLEAR SCAN HISTORY
# -----------------------------------------

@app.route("/clear-history", methods=["POST", "GET"])
def clear_history():

    connection = get_db_connection()

    connection.execute("DELETE FROM scans")

    connection.commit()
    connection.close()

    flash("Your scan history has been cleared.", "success")

    return redirect(url_for("history"))


# -----------------------------------------
# 12. ERROR HANDLING
# -----------------------------------------

@app.errorhandler(404)
def page_not_found(error):
    return """
        <h1>404 - Page Not Found</h1>
        <p>The requested page does not exist.</p>
        <a href="/">Return to Home</a>
    """, 404


@app.errorhandler(413)
def file_too_large(error):
    return "The submitted content is too large.", 413


# -----------------------------------------
# 13. RUN APPLICATION
# -----------------------------------------

if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
>>>>>>> 50afe2b67ed049afc9e9bee4c4e9dfe91590d7af
