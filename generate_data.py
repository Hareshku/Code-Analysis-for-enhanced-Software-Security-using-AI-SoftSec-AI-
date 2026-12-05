"""Generates data/training/train_data.csv (1000 synthetic rows). Run from project root."""
import os
import numpy as np
import pandas as pd

COLUMNS = ["dangerous_functions", "dangerous_imports", "hardcoded_secrets",
           "network_calls", "file_operations", "dangerous_commands",
           "credential_leaks", "external_script_exec"]
MAX_REPEAT = 25          # stops one feature pattern from dominating
rng = np.random.default_rng(42)


def pick(probs):
    return int(rng.choice(len(probs), p=probs))


def python_row():
    f = pick([.55, .20, .12, .08, .05])
    i = pick([.50, .30, .15, .05])
    s = pick([.60, .22, .12, .06])
    n = pick([.55, .22, .13, .06, .04])
    o = pick([.35, .25, .18, .12, .06, .04])
    return (f, i, s, n, o, 0, 0, 0)


def pipeline_row():
    d = pick([.22, .24, .20, .14, .10, .06, .04])
    c = pick([.65, .22, .09, .04])
    e = min(pick([.70, .20, .07, .03]), d)   # remote execution is also a dangerous command
    return (0, 0, 0, 0, 0, d, c, e)


# LABELLING POLICY: edit these two functions to change what "vulnerable" means.
def python_label(r):
    funcs, imports, secrets, network, _files = r[:5]
    return int(funcs >= 1 or secrets >= 1 or (imports >= 2 and network >= 1))


def pipeline_label(r):
    commands, leaks, external = r[5:]
    return int(leaks >= 1 or external >= 1 or commands >= 4)


def sample(make, label, quota):
    rows, seen, left = [], {}, dict(quota)
    while any(left.values()):
        r = make()
        y = label(r)
        if left[y] and seen.get(r, 0) < MAX_REPEAT:
            rows.append((*r, y))
            seen[r] = seen.get(r, 0) + 1
            left[y] -= 1
    return rows


rows = (sample(python_row, python_label, {0: 350, 1: 350}) +
        sample(pipeline_row, pipeline_label, {0: 100, 1: 200}))
df = pd.DataFrame(rows, columns=COLUMNS + ["label"]).sample(frac=1, random_state=42)
os.makedirs("data/training", exist_ok=True)
df.to_csv("data/training/train_data.csv", index=False)
print(len(df), "rows |", df.label.value_counts().to_dict(),
      "| unique patterns:", len(df.drop_duplicates(COLUMNS)))
