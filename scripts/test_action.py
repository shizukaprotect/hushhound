#!/usr/bin/env python3
"""Runs the shell script of action.yml's Scan step with a stand-in for hushhound and checks what
it does with awkward inputs. Usage: python3 scripts/test_action.py"""
import os
import pathlib
import subprocess
import tempfile
import textwrap

ROOT = pathlib.Path(__file__).resolve().parent.parent
text = (ROOT / "action.yml").read_text()
SCRIPT = textwrap.dedent(text[text.index("id: run\n"):].split("run: |\n", 1)[1])

# prints its arguments to a log; one finding unless told otherwise
STUB = """#!/bin/bash
printf '%s\\n' "$*" >> "$LOG"
out=""; prev=""
for a in "$@"; do [ "$prev" = --output ] && out="$a"; prev="$a"; done
[ -n "$out" ] && { echo '{"mine": true}' > "$out"; exit 0; }
case " $* " in *" --exit-zero "*) exit 0 ;; esac
[ "$CODE" = 1 ] && echo '::error file=a::x'
exit "$CODE"
"""


def run(work, code=1, **inputs):
    tmp = pathlib.Path(tempfile.mkdtemp())
    stub = tmp / "hushhound"
    stub.write_text(STUB)
    stub.chmod(0o755)
    env = dict(os.environ, HH=str(stub), HH_MODE="scan", HH_PATH=".", HH_SARIF="hushhound.sarif", HH_FAIL="true",
               HH_ARGS="", RUNNER_TEMP=str(tmp), GITHUB_OUTPUT=str(tmp / "out"), GITHUB_STEP_SUMMARY=str(tmp / "sum"),
               LOG=str(tmp / "log"), CODE=str(code))
    env.update({"HH_" + k.upper(): v for k, v in inputs.items()})
    p = subprocess.run(["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", "-c", SCRIPT], cwd=work, env=env,
                       capture_output=True, text=True)
    log = tmp / "log"
    return p.returncode, p.stdout + p.stderr, log.read_text() if log.exists() else ""


def workspace():
    return pathlib.Path(tempfile.mkdtemp())


failures = []


def check(name, ok, detail=""):
    print("ok  " if ok else "FAIL", name)
    if not ok:
        failures.append(name)
        print(detail)


rc, out, log = run(workspace(), args="--min-severity high\n--config c.json\n")
check("args on several lines all count", "--min-severity high --config c.json -- ." in log, log)
rc, out, log = run(workspace(), args="*")
check("args are not expanded", "github * -- ." in log, log)

for value, want in [("true", 1), ("TRUE", 1), ("false", 0), ("False", 0), ("yes", 2)]:
    rc, out, log = run(workspace(), fail=value)
    check(f"fail-on-findings: {value}", rc == want, f"exit {rc}: {out}")

for code in (2, 137):
    w = workspace()
    (w / "hushhound.sarif").write_text('{"planted": true}')
    rc, out, log = run(w, code=code)
    check(f"a scan that ends with {code} fails the step", rc == code, f"exit {rc}: {out}")
    check("and leaves no planted report", not (w / "hushhound.sarif").exists())

w, outside = workspace(), workspace()
(outside / "r.sarif").write_text("keep")
(w / "reports").symlink_to(outside)
rc, out, log = run(w, sarif="reports/r.sarif")
check("a linked folder for the report is refused", rc == 2 and (outside / "r.sarif").read_text() == "keep", out)
rc, out, log = run(w, sarif=str(w / "reports" / "r.sarif"))
check("also as an absolute path", rc == 2 and (outside / "r.sarif").read_text() == "keep", out)
rc, out, log = run(w, sarif="../r.sarif")
check("so is ..", rc == 2, out)
(w / "sub").mkdir()
rc, out, log = run(w, sarif="sub/r.sarif", code=0)
check("a folder in the workspace is fine", rc == 0 and (w / "sub" / "r.sarif").exists(), out)
rc, out, log = run(w, sarif=str(outside / "r.sarif"), code=0)
check("so is an absolute path elsewhere", rc == 0 and "mine" in (outside / "r.sarif").read_text(), out)
rc, out, log = run(w, sarif="", code=0)
check("no report", rc == 0 and "sarif" not in log, out + log)

raise SystemExit(1 if failures else 0)
