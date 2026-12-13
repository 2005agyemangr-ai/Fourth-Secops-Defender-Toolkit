"""DELIBERATELY INSECURE demo code - never deploy. Excluded from the real scan; run
`python tools/run_local.py --demo` to see the pipeline fail on it."""
import hashlib
import pickle
import subprocess

DB_PASSWORD = "SuperSecret123!"


def run(user_input):
    return subprocess.run("ls " + user_input, shell=True)


def load(blob):
    return pickle.loads(blob)


def token(s):
    return hashlib.md5(s.encode()).hexdigest()
