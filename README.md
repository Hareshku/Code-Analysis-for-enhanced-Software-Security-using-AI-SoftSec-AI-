# AISoftSec

Scans Python files and CI/CD pipelines for known risky patterns and classifies
each file as SAFE or VULNERABLE.

## Run (Windows, in the VS Code terminal)

    python -m venv venv
    venv\Scripts\activate
    pip install -r requirements.txt
    python train.py
    python app.py

On macOS/Linux use `source venv/bin/activate`.
Open http://127.0.0.1:5000 and upload the files in `data/samples/`.

If PowerShell blocks activation, use the Command Prompt terminal instead.

## How it works

    upload -> parser.py -> extractor.py -> ml_model.py -> reasons.py -> web page

## Expected results for the samples

| File          | Expected   |
|---------------|------------|
| account.py    | VULNERABLE |
| settings.py   | SAFE       |
| bad_code.py   | VULNERABLE |
| good_code.py  | SAFE       |
| pipeline.yml  | VULNERABLE |

## Limitations

- The training data is synthetic and labelled by rules (see generate_data.py),
  so the accuracy score does not measure real-world detection.
- Only predefined patterns are found. SQL injection and path traversal are
  not detected. SAFE does not guarantee that a file is secure.
- Pipelines must use the GitHub Actions `jobs:` layout.
