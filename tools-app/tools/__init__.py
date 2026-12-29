"""Every tool in the app. To add one, import its blueprint and add an entry."""

from tools.phishing_analyzer import blueprint as phishing_analyzer

TOOLS = [
    {
        "name": "Phishing Email Analyzer",
        "description": "Score an .eml file for phishing indicators.",
        "blueprint": phishing_analyzer,
    },
]
