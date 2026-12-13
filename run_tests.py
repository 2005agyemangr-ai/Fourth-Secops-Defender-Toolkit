#!/usr/bin/env python3
"""run_tests.py - run every project's unit tests, on any OS (Windows, macOS, Linux).

    python run_tests.py            # one line per project
    python run_tests.py -v         # show every test

Any top-level folder that contains a `tests/` directory is treated as a project.
Exit code is non-zero if any project fails.
"""
import os
import re
import subprocess  # nosec B404
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))


def main(argv=None):
    verbose = "-v" in (argv if argv is not None else sys.argv[1:])
    projects = sorted(d for d in os.listdir(ROOT)
                      if not d.startswith(".") and os.path.isdir(os.path.join(ROOT, d, "tests")))
    total, failed = 0, []
    for proj in projects:
        cmd = [sys.executable, "-m", "unittest", "discover", "-s", "tests"] + (["-v"] if verbose else [])
        proc = subprocess.run(cmd, cwd=os.path.join(ROOT, proj), capture_output=True, text=True)  # nosec B603
        output = proc.stdout + proc.stderr
        ran = re.search(r"Ran (\d+) tests?", output)
        n = int(ran.group(1)) if ran else 0
        total += n
        status = "OK" if proc.returncode == 0 else "FAILED"
        print(f"{status:<7} {proj:<30} {n} tests")
        if verbose or proc.returncode != 0:
            print(output)
        if proc.returncode != 0:
            failed.append(proj)
    print(f"\n{total} tests, {len(projects) - len(failed)}/{len(projects)} projects passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
