"""Web pages for the phishing email analyzer."""

from flask import Blueprint, current_app, render_template, request

from .analyzer import NotAnEmailError, analyze_email

blueprint = Blueprint("phishing_analyzer", __name__, template_folder="templates")


@blueprint.get("/")
def index():
    return render_template("phishing_analyzer/index.html")


@blueprint.post("/analyze")
def analyze():
    upload = request.files.get("emailfile")
    if upload is None or not upload.filename:
        return error("Choose an .eml file first.")
    if not upload.filename.lower().endswith(".eml"):
        return error("That is not an .eml file.")

    # The email is only read in memory; it is never saved to disk.
    try:
        report = analyze_email(upload.read())
    except NotAnEmailError:
        return error("That file has no email headers, so it can't be analyzed.")
    except Exception:  # hostile emails can be malformed in ways the parser rejects
        current_app.logger.exception("Could not parse upload")
        return error("That email is malformed and could not be read.")
    return render_template("phishing_analyzer/report.html", report=report, filename=upload.filename)


@blueprint.errorhandler(413)
def too_large(_):
    return error("That file is larger than 25 MB.", 413)


def error(message, status=400):
    return render_template("phishing_analyzer/index.html", error=message), status
