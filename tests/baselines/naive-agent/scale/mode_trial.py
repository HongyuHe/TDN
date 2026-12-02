"""Measure one registered IPsec mode change, retaining the healthy and restored readbacks."""
from datetime import datetime, timezone
import json
from pathlib import Path
import secrets
import time

from capture_stable import capture_stable
from mode_lab import edit, snapshot
from restore_health import verify
from scale.design import control_profile, validate_health
from scale.observation_window import fingerprint, freeze_then_confirm, write_new
from scale.panel import BACKGROUND_PLAN


def now():
    return datetime.now(timezone.utc).isoformat()


def collect(study, network, case, trial):
    role = {"inner-mode":"inner", "outer-mode":"outer"}[case]
    plan = json.loads((study/"placement-plan.json").read_bytes())["cells"][network+"/"+case]
    variant, anchor = plan["control_variant"], plan["anchor"]
    profile = control_profile(network, variant)
    device = next(d for d in profile["topology"]["devices"] if d["id"] == anchor)
    if device["role"] != role or (plan["level"] is not None and device.get("level") != plan["level"]):
        raise ValueError("Assigned IPsec gateway differs from the registered location")
    trial.mkdir(parents=True, exist_ok=False)
    operator = trial/"operator"
    operator.mkdir()
    token = secrets.token_hex(6)
    started = now()

    def modes():
        return {row["device"]:row["mode"] for row in snapshot(profile)}

    before = modes()
    if not before or any(v.upper() != "TUNNEL" for v in before.values()):
        raise ValueError("At least one healthy gateway has a different mode")
    write_new(operator/"before.json", {"utc":now(),"modes":before})
    installed = edit(profile, anchor, "edit", token)
    try:
        write_new(operator/"applied.json", installed)
        def capture():
            record = capture_stable(profile, trial/"capture")
            if not record["converged"]:
                raise ValueError("The mode trial did not converge")
        def confirm(stage="during"):
            observed = modes()
            if observed != {**before,anchor:"TRANSPORT"}:
                raise ValueError("The independent connection listing did not confirm the single changed gateway")
            path = operator/(stage+".json")
            write_new(path, {"utc":now(),"case":case,"anchor":anchor,"modes":observed,
                             "meaning":"The loaded CHILD configuration selects transport mode."})
            return path
        prior = confirm("confirmed-before-capture")
        freeze_then_confirm(trial/"capture",BACKGROUND_PLAN,capture,confirm,prior_observation=prior)
    finally:
        write_new(operator/"rollback.json",edit(profile,anchor,"restore",token))
    restored = modes()
    write_new(operator/"restored.json",{"utc":now(),"modes":restored})
    if restored != before:
        raise ValueError("The original gateway settings did not return")
    healthy = verify(profile,repair=False)
    for _ in range(12):
        if healthy["ready"]:
            break
        time.sleep(5)
        healthy = verify(profile,repair=False)
    write_new(trial/"post-health.json",healthy)
    validate_health(network,healthy)
    write_new(trial/"cell.json",{"network":network,"case":case,"observed":True,
                                 "control_variant":variant,"start":started,"restored_at":now()})
    return {"network":network,"case":case,"anchor":anchor,"level":plan["level"],"control_variant":variant,
            "trial":str(trial.resolve()),"location_evidence":"operator/during.json","location_sha256":fingerprint(operator/"during.json"),
            "pre_capture_observation":"operator/confirmed-before-capture.json","during_sha256":fingerprint(operator/"during.json")}
