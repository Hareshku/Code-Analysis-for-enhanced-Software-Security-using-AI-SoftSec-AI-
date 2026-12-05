import ast
import re

DANGEROUS_FUNCTIONS = {
    "eval", "exec", "compile", "__import__", "os.system",
    "subprocess.call", "subprocess.run", "subprocess.Popen",
}
DANGEROUS_IMPORTS = {"subprocess", "pickle", "shelve", "ctypes", "socket", "pty"}
NETWORK_CALLS = {
    "requests.get", "requests.post", "requests.put", "requests.patch",
    "requests.delete", "urllib.request.urlopen", "socket.connect",
}
FILE_OPERATIONS = {"open", "os.remove", "os.unlink", "shutil.rmtree", "os.rmdir"}

SECRET_NAME = re.compile(r"password|passwd|api_?key|secret|token|private_key", re.I)
NOT_SECRET_SUFFIX = re.compile(r"_(url|uri|path|file|name|field)$", re.I)

# Whole words only, so "push", "rsync" and "script.sh" do not match "sh" or "nc"
COMMAND_PATTERNS = {
    name: re.compile(rf"(?<![\w.-]){name}(?![\w.-])", re.I)
    for name in ["curl", "wget", "bash", "sh", "nc", "netcat", "base64", "eval"]
}
COMMAND_PATTERNS["python -c"] = re.compile(r"\bpython3? -c\b")
COMMAND_PATTERNS["chmod +x"] = re.compile(r"\bchmod \+x\b")

SENSITIVE_VAR = r"\$\{?\{?\s*[\w.]*(KEY|SECRET|PASSWORD|TOKEN)"
CREDENTIAL_LEAK_PATTERNS = [
    rf"\b(echo|printf)\b.*{SENSITIVE_VAR}",
    rf"\bcurl\b.*\s(--data[\w-]*|-d|-F|--form)[\s=].*{SENSITIVE_VAR}",
    r"\bwget\b.*--post-(data|file)",
]
EXTERNAL_EXEC = re.compile(
    r"\b(curl|wget)\b[^\n]*\|\s*(sudo\s+)?(bash|sh)\b|\b(bash|sh)\s+<\(\s*(curl|wget)\b")


def _dotted_name(node, aliases):
    """Full call name, following aliases such as `from os import system`."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(aliases.get(node.id, node.id))
    return ".".join(reversed(parts))


def _target_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Subscript):
        node = node.slice
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return ""


def _secret_pairs(node):
    """(name, value) pairs from assignments, keyword arguments and dict entries."""
    if isinstance(node, ast.Assign):
        return [(_target_name(t), node.value) for t in node.targets]
    if isinstance(node, ast.AnnAssign):
        return [(_target_name(node.target), node.value)]
    if isinstance(node, ast.keyword):
        return [(node.arg or "", node.value)]
    if isinstance(node, ast.Dict):
        return [(_target_name(k), v) for k, v in zip(node.keys, node.values)]
    return []


def extract_python_features(parse_result):
    source = parse_result["source"]
    nodes = list(ast.walk(parse_result["ast_tree"]))
    features = {
        "filepath": parse_result["filepath"],
        "file_type": "python",
        "dangerous_functions": [],
        "dangerous_imports": [],
        "hardcoded_secrets": [],
        "network_calls": [],
        "file_operations": [],
        "total_functions": 0,
        "total_lines": len(source.splitlines()),
    }

    aliases = {}
    for node in nodes:
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    aliases[a.asname] = a.name
                root = a.name.split(".")[0]
                if root in DANGEROUS_IMPORTS:
                    features["dangerous_imports"].append(root)
        elif isinstance(node, ast.ImportFrom) and node.module:
            for a in node.names:
                aliases[a.asname or a.name] = f"{node.module}.{a.name}"
            root = node.module.split(".")[0]
            if root in DANGEROUS_IMPORTS:
                features["dangerous_imports"].append(root)

    for node in nodes:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            features["total_functions"] += 1
        if isinstance(node, ast.Call):
            name = _dotted_name(node.func, aliases)
            for key, wanted in (("dangerous_functions", DANGEROUS_FUNCTIONS),
                                ("network_calls", NETWORK_CALLS),
                                ("file_operations", FILE_OPERATIONS)):
                if name in wanted:
                    features[key].append(name)
        for name, value in _secret_pairs(node):
            if (SECRET_NAME.search(name) and not NOT_SECRET_SUFFIX.search(name)
                    and isinstance(value, ast.Constant)
                    and isinstance(value.value, str) and value.value):
                features["hardcoded_secrets"].append(name)

    return features


def extract_pipeline_features(parse_result):
    stages = parse_result.get("stages", [])
    features = {
        "filepath": parse_result["filepath"],
        "file_type": "pipeline",
        "dangerous_commands": [],
        "credential_leaks": [],
        "external_script_execution": [],
        "total_stages": len(stages),
        "total_commands": 0,
    }

    for index, stage in enumerate(stages):
        stage_name = stage.get("stage") or stage.get("name") or f"stage_{index + 1}"
        commands = stage.get("commands") or []
        if isinstance(commands, str):
            commands = [commands]
        features["total_commands"] += len(commands)

        for block in commands:
            block = str(block)
            if block.startswith("[ACTION]"):
                continue
            # one entry per shell line; backslash continuations are joined
            for line in re.sub(r"\\\r?\n", " ", block).splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                entry = {"stage": stage_name, "command": line}
                for trigger, pattern in COMMAND_PATTERNS.items():
                    if pattern.search(line):
                        features["dangerous_commands"].append({**entry, "trigger": trigger})
                if any(re.search(p, line, re.I) for p in CREDENTIAL_LEAK_PATTERNS):
                    features["credential_leaks"].append(entry)
                if EXTERNAL_EXEC.search(line):
                    features["external_script_execution"].append(entry)

    return features


def extract_features(parse_result):
    if parse_result.get("file_type") == "python":
        return extract_python_features(parse_result)
    if parse_result.get("file_type") == "pipeline":
        return extract_pipeline_features(parse_result)
    return {"error": "Unsupported file type"}
