"""Step 1: turn the text of an uploaded file into something we can inspect."""
import ast
import os

import yaml

ALLOWED_EXTENSIONS = {".py", ".yml", ".yaml"}


def parse_content(filename, text):
    """Returns a dict. Raises ValueError with a readable message if it cannot."""
    extension = os.path.splitext(filename)[1].lower()

    if extension == ".py":
        try:
            tree = ast.parse(text)
        except SyntaxError as e:
            raise ValueError(f"Python syntax error on line {e.lineno}: {e.msg}")
        return {"file_type": "python", "filepath": filename,
                "source": text, "ast_tree": tree}

    if extension in (".yml", ".yaml"):
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError:
            raise ValueError("Invalid YAML: check indentation and quotes")
        return {"file_type": "pipeline", "filepath": filename,
                "stages": _read_stages(data)}

    raise ValueError("Unsupported file type (use .py, .yml or .yaml)")


def _read_stages(data):
    """Reads GitHub Actions style files: jobs -> steps -> run."""
    if not isinstance(data, dict) or not isinstance(data.get("jobs"), dict):
        raise ValueError("Not a supported pipeline: a 'jobs:' section is required")

    stages = []
    for job_name, job in data["jobs"].items():
        steps = job.get("steps") if isinstance(job, dict) else None
        commands = [str(step["run"]) for step in steps or []
                    if isinstance(step, dict) and "run" in step]
        stages.append({"stage": str(job_name), "commands": commands})
    return stages
