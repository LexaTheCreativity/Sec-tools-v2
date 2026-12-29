# Sec Tools

One local Flask app holding several security tools, each in its own folder under `tools/`.

## Setup (Python 3.10+)

    python -m venv .venv
    source .venv/bin/activate      # Windows: .venv\Scripts\activate
    pip install -r requirements.txt
    python app.py

Open http://127.0.0.1:5000. Press Ctrl+C to stop.

## Tests

    python -m unittest

## Adding a tool

Example: a tool called `url_scanner`. Use underscores in folder names; Python can't import
names with hyphens.

1. Create `tools/url_scanner/__init__.py`. The start page must be a function named `index`:

       from flask import Blueprint, render_template

       blueprint = Blueprint("url_scanner", __name__, template_folder="templates")

       @blueprint.get("/")
       def index():
           return render_template("url_scanner/index.html")

2. Create `tools/url_scanner/templates/url_scanner/index.html`. The repeated folder name stops
   two tools' `index.html` files from clashing:

       {% extends "base.html" %}
       {% block content %}<h1>URL Scanner</h1>{% endblock %}

3. Register it in `tools/__init__.py`:

       from tools.url_scanner import blueprint as url_scanner

   and add to `TOOLS`:

       {
           "name": "URL Scanner",
           "description": "Check a link.",
           "blueprint": url_scanner,
       },

Restart the app. The tool is on the home page and at `/url_scanner/`.
In templates, link to a tool's own pages with `url_for('url_scanner.index')`.

## Tools

- **Phishing Email Analyzer**: detection rules based on
  [phishing-email-analyzer](https://github.com/SankethSubhas/phishing-email-analyzer) by Sanketh Subhas.
