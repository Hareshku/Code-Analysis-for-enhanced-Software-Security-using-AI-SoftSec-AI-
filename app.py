"""Web server. Run:  python app.py   then open http://127.0.0.1:5000"""
from flask import Flask, jsonify, render_template, request

from scanner.extractor import extract_features
from scanner.ml_model import MODEL_PATH, predict_vulnerability, train_model
from scanner.parser import parse_content
from scanner.reasons import build_reasons

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024   # 2 MB per upload


def scan_one(filename, raw_bytes):
    """parse -> find patterns -> model verdict -> reasons"""
    try:
        text = raw_bytes.decode("utf-8-sig")
        features = extract_features(parse_content(filename, text))
        result = predict_vulnerability(features)
        return {
            "filename": filename,
            "verdict": result["prediction"],
            "probability": result["probability"],
            "reasons": build_reasons(features),
        }
    except Exception:
        # never report an unread file as SAFE
        app.logger.info("Not scanned: %s", filename, exc_info=True)
        return {"filename": filename, "verdict": "NOT_SCANNED"}


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/scan", methods=["POST"])
def scan():
    files = [f for f in request.files.getlist("files") if f.filename]
    if not files:
        return jsonify({"error": "No files uploaded"}), 400
    # files are read in memory only: nothing is saved or executed
    return jsonify({"results": [scan_one(f.filename, f.read()) for f in files]})


@app.errorhandler(413)
def too_large(_error):
    return jsonify({"error": "Upload is too large (limit 2 MB)"}), 413


if __name__ == "__main__":
    if not MODEL_PATH.exists():
        train_model()          # first run only
    app.run(debug=False)
