"""Turns the extracted findings into sentences a person can read."""
from collections import Counter

PYTHON_MESSAGES = {
    "dangerous_functions": "Calls a dangerous function",
    "hardcoded_secrets": "Secret written directly in the code",
    "dangerous_imports": "Imports a risky module",
    "network_calls": "Makes a network call",
    "file_operations": "Works with files",
}


def build_reasons(features):
    reasons = []

    if features["file_type"] == "python":
        for key, message in PYTHON_MESSAGES.items():
            for name, count in Counter(features[key]).items():
                times = f" ({count} times)" if count > 1 else ""
                reasons.append(f"{message}: {name}{times}")
        return reasons

    for item in features["external_script_execution"]:
        reasons.append(f"Downloads and runs a remote script: {item['command']}")
    for item in features["credential_leaks"]:
        reasons.append(f"May leak a credential: {item['command']}")
    for command in dict.fromkeys(i["command"] for i in features["dangerous_commands"]):
        reasons.append(f"Uses a risky command: {command}")
    return reasons
