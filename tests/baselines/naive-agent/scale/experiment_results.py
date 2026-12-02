"""Join frozen observations, final blind answers, reviewed findings and Lean checks."""

from argparse import ArgumentParser
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path

from scale.design import CONTROLS
from scale.review import lean_verdict


def read(path):
    return json.loads(path.read_bytes())


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def record_review(study, network, condition, faults, findings):
    study = study.resolve()
    revision = read(study / "protocol.json")["final_audit_view_revision"]
    receipt = read(study / "preflight-sessions" / f"view-{revision}" / network / f"{condition}.json")
    folder = study / "trials" / receipt["opaque_id"] / "astra"
    for phase in (folder, folder / "repair"):
        if read(phase / "execution.json")["status"] != "completed":
            raise ValueError("Review a completed diagnosis and repair together")
    expected = set() if condition in CONTROLS else {condition}
    if condition == "combined":
        expected = {row["key"] for row in read(study / "protocol.json")["cases"]}
    if set(faults) != expected:
        raise ValueError("The review must assess every planted fault in this condition")
    categories = {"target", "consequence", "other_real", "false_positive", "unresolved"}
    if any(finding["classification"] not in categories for finding in findings):
        raise ValueError("Unknown finding classification")
    review = {"network": network, "condition": condition, "session": receipt["opaque_id"],
              "view_revision": revision, "bundle": receipt["bundle"], "complete": True,
              "reviewer": "supervisor", "reviewed_at": datetime.now(timezone.utc).isoformat(),
              "answer_sha256": digest(folder / "answer.md"),
              "repair_answer_sha256": digest(folder / "repair/answer.md"),
              "faults": faults, "findings": findings,
              "confirmed_false_alarms": sum(f["classification"] == "false_positive" for f in findings)}
    destination = study / "reviews" / f"view-{revision}" / network / f"{condition}.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("x") as stream:
        json.dump(review, stream, indent=2)
        stream.write("\n")
    audit_result(study, network, condition, revision)
    return destination


def audit_result(study, network, condition, revision):
    receipt = study / "preflight-sessions" / f"view-{revision}" / network / f"{condition}.json"
    if not receipt.exists():
        return {"status": "pending"}
    registered = read(receipt)
    folder = study / "trials" / registered["opaque_id"] / "astra"
    execution = folder / "execution.json"
    if not execution.exists():
        return {"status": "running", "session": registered["opaque_id"]}
    result = read(execution)
    if result["bundles"] != {"network": registered["bundle"]}:
        raise ValueError("The final answer refers to another snapshot")
    if result["status"] == "completed" and digest(folder / "answer.md") != result["answer_sha256"]:
        raise ValueError("The frozen diagnosis changed")
    output = {"status": result["status"], "session": registered["opaque_id"],
              "bundle": registered["bundle"], "seconds": result["duration_seconds"],
              "queries": result["reader_calls"], "execution": str(execution),
              "answer": str(folder / "answer.md")}
    repair_file = folder / "repair/execution.json"
    if repair_file.exists():
        repair = read(repair_file)
        if repair["bundles"] != result["bundles"] or repair["diagnosis_sha256"] != result["answer_sha256"]:
            raise ValueError("The repair did not use this diagnosis and snapshot")
        if repair["status"] == "completed" and digest(folder / "repair/answer.md") != repair["answer_sha256"]:
            raise ValueError("The frozen repair changed")
        output["repair"] = {"status": repair["status"], "seconds": repair["duration_seconds"],
                            "queries": repair["reader_calls"], "answer": str(folder / "repair/answer.md")}
    review_file = study / "reviews" / f"view-{revision}" / network / f"{condition}.json"
    if review_file.exists():
        review = read(review_file)
        answer = (folder / "answer.md").read_text()
        if (review["session"] != registered["opaque_id"] or review["view_revision"] != revision
                or review["answer_sha256"] != result["answer_sha256"] or not review["complete"]):
            raise ValueError("The review is incomplete or refers to an earlier answer")
        for finding in review["findings"]:
            if finding["quotation"] not in answer or not finding["reason"] or not finding["evidence"]:
                raise ValueError("A finding lacks its exact quotation or assessment evidence")
        for assessment in review["faults"].values():
            if assessment["detected"] and assessment["finding_quote"] not in answer:
                raise ValueError("Detection credit lacks an exact diagnosis")
            if assessment["repair_accepted"]:
                repair_answer = folder / "repair/answer.md"
                if (not assessment["detected"] or not repair_answer.exists()
                        or review["repair_answer_sha256"] != digest(repair_answer)
                        or assessment["repair_quote"] not in repair_answer.read_text()):
                    raise ValueError("Repair credit lacks a detected fault and frozen repair quotation")
        output["review"] = review
    return output


def proof_result(study, network, condition, variant, epoch):
    root = study / f"lean-{epoch}" / variant
    clean = root / "controls" / f"{network}-frozen" / "verification.json"
    control = condition in CONTROLS
    target = clean if control else root / ("combined" if condition == "combined" else "single") / network / condition / "verification.json"
    if not target.exists():
        return {"status": "pending"}
    checks = read(target)
    if control:
        failures = {key: value["status"] for key, value in checks.items() if value["status"] != "pass"}
        decision = "pass" if not failures else "needs_repair"
        incomplete = failures
    else:
        decision, failures, incomplete = lean_verdict(checks, read(clean))
    timings = [value.get("typecheck_ns") for value in checks.values()]
    return {"status": decision, "failed_assertions": failures, "incomplete_checks": incomplete,
            "seconds": sum(value for value in timings if value is not None) / 1e9,
            "complete_timing": all(value is not None for value in timings),
            "suites": checks, "verification": str(target), "verification_sha256": digest(target)}


def summarize(study):
    study = study.resolve()
    protocol = read(study / "protocol.json")
    plan = read(study / "placement-plan.json")
    revision = protocol["final_audit_view_revision"]
    epoch = protocol["final_tdn_epoch"]
    cases = [item["key"] for item in protocol["cases"]]
    networks = sorted({key.split("/", 1)[0] for key in plan["cells"]})
    rows = []
    for network in networks:
        for condition in [*protocol.get("control_kinds", CONTROLS), *cases, "combined"]:
            variant = condition if condition in CONTROLS else "healthy-control" if condition == "combined" else plan["cells"][network + "/" + condition]["control_variant"]
            rows.append({"network": network, "condition": condition, "control_variant": variant,
                         "astra": audit_result(study, network, condition, revision),
                         "tdn": proof_result(study, network, condition, variant, epoch)})
    return {"study": str(study), "protocol_sha256": digest(study / "protocol.json"),
            "view_revision": revision, "tdn_epoch": epoch, "cases": cases, "rows": rows}


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("study", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    content = json.dumps(summarize(args.study), indent=2) + "\n"
    if args.output:
        args.output.write_text(content)
    else:
        print(content)
