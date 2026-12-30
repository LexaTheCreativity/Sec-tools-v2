from flask import Flask, render_template

from tools import TOOLS

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024  # 25 MB upload limit, all tools

# Each tool lives at /<its blueprint name>/
for tool in TOOLS:
    app.register_blueprint(tool["blueprint"], url_prefix=f"/{tool['blueprint'].name}")


@app.context_processor
def add_tools():
    """Make the tool list available to every page, for the navigation bar."""
    return {"tools": TOOLS}


@app.get("/")
def home():
    return render_template("home.html")

if __name__ == "__main__":
    # 127.0.0.1 means only this computer can reach the app.
    app.run(host="127.0.0.1", port=5000)
