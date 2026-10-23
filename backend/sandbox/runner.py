#!/usr/bin/env python3
import argparse
import subprocess
import tempfile
import os
import json
import shutil
import sys

def run_code(language: str, code: str, timeout: int = 5):
    tmpdir = tempfile.mkdtemp()
    try:
        if language == "py":
            path = os.path.join(tmpdir, "code.py")
            with open(path, "w", encoding="utf-8") as f:
                f.write(code)
            proc = subprocess.run([sys.executable, path], capture_output=True, text=True, timeout=timeout)
        elif language == "js":
            path = os.path.join(tmpdir, "code.js")
            with open(path, "w", encoding="utf-8") as f:
                f.write(code)
            # try node
            proc = subprocess.run(["node", path], capture_output=True, text=True, timeout=timeout)
        else:
            return {"error": "unsupported language"}

        return {"stdout": proc.stdout, "stderr": proc.stderr, "returncode": proc.returncode}
    except subprocess.TimeoutExpired as e:
        return {"stdout": "", "stderr": "Timeout", "returncode": -1}
    except Exception as e:
        return {"stdout": "", "stderr": str(e), "returncode": -2}
    finally:
        try:
            shutil.rmtree(tmpdir)
        except Exception:
            pass

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lang", choices=["py","js"], required=True)
    parser.add_argument("--file", help="path to file (optional)")
    args = parser.parse_args()

    if args.file:
        # run file directly
        lang = "py" if args.file.endswith(".py") else "js"
        with open(args.file, "r", encoding="utf-8") as f:
            code = f.read()
        res = run_code(lang, code)
        print(json.dumps(res))
        return

    # otherwise read code from stdin
    try:
        payload = sys.stdin.read()
        # payload is expected as JSON: {"lang":"py","code":"..."}
        obj = json.loads(payload)
        lang = obj.get("lang")
        code = obj.get("code")
        res = run_code(lang, code)
        print(json.dumps(res))
    except Exception as e:
        print(json.dumps({"error": str(e)}))

if __name__ == "__main__":
    main()

