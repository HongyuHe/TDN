"""Read the interval inside Lean after imported evidence has been elaborated."""

import hashlib
import json
import os
import time
from pathlib import Path
import re
import signal
import subprocess


def typecheck(source, directory, evidence, expected_lines):
    directory.mkdir(parents=True, exist_ok=False)
    target = directory / source.name
    source_lines = source.read_text().splitlines()
    first_load = next((i for i, line in enumerate(source_lines) if line.startswith('load_network_records ')), None)
    if first_load is not None and 'set_option tdn.import.compactRecords true' not in source_lines:
        source_lines.insert(first_load, 'set_option tdn.import.compactRecords true')
    target.write_text('\n'.join(source_lines) + '\n')
    raw = (json.dumps(evidence, sort_keys=True) + "\n").encode()
    (directory / "evidence.json").write_bytes(raw)
    timeout = int(os.environ.get("TDN_BENCHMARK_LEAN_TIMEOUT", "300"))
    if not 1 <= timeout <= 3600:
        raise ValueError("Lean timeout must be between one second and one hour")
    started = time.monotonic()
    from scale.native_runtime import options
    native_options, native_runtime = options()
    command = [
                "lake",
                "env",
                "lean",
                *native_options,
                "-j1",
                "-DElab.async=false",
                "-DmaxRecDepth=100000",
                "-DmaxHeartbeats=10000000",
                "--json",
                str(target.resolve()),
            ]
    try:
        process = subprocess.Popen(
            command,
            cwd=Path(__file__).resolve().parents[3],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        stdout, stderr = process.communicate(timeout=timeout)
        p = subprocess.CompletedProcess(command, process.returncode, stdout, stderr)
    except subprocess.TimeoutExpired as exc:
        os.killpg(process.pid, signal.SIGKILL)
        stdout, stderr = process.communicate()

        def decoded(value):
            return (
                value.decode(errors="replace")
                if isinstance(value, bytes)
                else value or ""
            )

        (directory / "lean.jsonl").write_text(decoded(stdout))
        (directory / "stderr.txt").write_text(decoded(stderr))
        result = {
            "status": "timeout",
            "command": command,
            "native_runtime": native_runtime,
            "typecheck_ns": None,
            "wall_seconds": time.monotonic() - started,
            "limit_seconds": timeout,
            "source_sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
            "evidence_sha256": hashlib.sha256(raw).hexdigest(),
            "failed_obligations": [],
            "returncode": 124,
            "errors": [],
        }
        (directory / "result.json").write_text(json.dumps(result, indent=2) + "\n")
        return result
    (directory / "lean.jsonl").write_text(p.stdout)
    (directory / "stderr.txt").write_text(p.stderr)
    messages = [json.loads(l) for l in p.stdout.splitlines() if l.startswith("{")]
    errors = [m for m in messages if m.get("severity") == "error"]

    def timestamp(name):
        found = [
            int(m["data"].strip().split()[-1])
            for m in messages
            if str(m.get("data", "")).startswith("TDN_" + name + " ")
        ]
        return found[0] if len(found) == 1 else None

    start, stop = timestamp("BEGIN"), timestamp("END")
    lines = target.read_text().splitlines()
    begin_line = next(i for i, l in enumerate(lines, 1) if 'm!"TDN_BEGIN ' in l)
    end_line = next(i for i, l in enumerate(lines, 1) if 'm!"TDN_END ' in l)
    known = {
        i
        for i, l in enumerate(lines, 1)
        if begin_line < i < end_line and l in expected_lines
    }
    failed = [
        e
        for e in errors
        if e.get("pos", {}).get("line") in known
        and "evaluated that the proposition" in str(e.get("data", ""))
        and "is false" in str(e.get("data", ""))
    ]
    status = "checker_error"
    proof_errors = [e for e in errors if begin_line < e.get("pos", {}).get("line", 0) < end_line]
    if start is not None and stop is not None and stop >= start:
        if p.returncode == 0 and not errors:
            status = "pass"
        elif p.returncode and failed and len(failed) == len(errors):
            status = "rejected"
        elif p.returncode and proof_errors and len(proof_errors) == len(errors):
            status = "proof_error"
    if any(str(e.get("data","")).startswith(("cannot decode ", "invalid JSON:", "missing evidence record:")) for e in errors):
        status = "import_error"
    elif errors and all(str(e.get("data", "")).startswith("TDN_INCONCLUSIVE ") for e in errors):
        status = "inconclusive"
    failed_obligations = [
        next((line for line in reversed(lines[:e["pos"]["line"]])
              if re.match(r"^(?:lemma|theorem|example)\b", line)),
             lines[e["pos"]["line"] - 1])
        for e in proof_errors
    ]
    if any(re.match(r"lemma compiled_policy_checked\b", name) for name in failed_obligations):
        status = "checker_error"
    result = {
        "command": command,
        "native_runtime": native_runtime,
        "status": status,
        "wall_seconds": time.monotonic() - started,
        "limit_seconds": timeout,
        "typecheck_ns": stop - start
        if start is not None and stop is not None and stop >= start
        else None,
        "source_sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
        "evidence_sha256": hashlib.sha256(raw).hexdigest(),
        "failed_obligations": failed_obligations,
        "returncode": p.returncode,
        "errors": errors,
    }
    (directory / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    return result
