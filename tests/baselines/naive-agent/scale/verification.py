"""Replay the registered TDN obligations using only immutable snapshot inputs."""

from pathlib import Path
import hashlib
from functools import cache
from ipaddress import ip_interface
import json
import re
import sys

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))

from attachment_view import check as check_attachments, from_native
from delivery_paths import check as check_deliveries, clean_paths
from full_suite import suite
from gray_connectivity import evidence as gray_evidence, verify as check_gray
from measure import typecheck
from mode_lab import evidence as mode_evidence
from scale.profiles import profile
from scale.design import control_profile, key_attestations
from scale.peer_admission import check as check_outer_peer_admission
from scale.replacement_evidence import identities
from scale.service_policy import check as check_service_policy
from snapshot_inputs import put

REGISTERED_PROOF_SUITES = {"architecture", "topology", "forwarding", "headers", "firewall",
                           "modes", "attachments", "gray-connectivity", "service-policy", "key-contexts", "deliveries",
                           "outer-peer-admission"}


def proof_suites(protocol):
    if protocol.get("catalogue_revision", 1) == 2:
        return (REGISTERED_PROOF_SUITES - {"key-contexts"}) | {"outer-identities"}
    return REGISTERED_PROOF_SUITES


def check_outer_identities(native, intended, dest):
    from architecture_cases import raw_observations

    observed = raw_observations(native, ("connections-raw",))
    outer = {d["id"]: d for d in intended["devices"] if d["role"] == "outer"}
    records = []
    for name, d in outer.items():
        peer = d["tunnel"]["peer"]
        if peer not in outer or outer[peer]["tunnel"]["peer"] != name or outer[peer]["site"] == d["site"]:
            raise ValueError("Inconsistent cross-site Outer assignment for " + name)
        local, expected = identities(observed[name, "connections-raw"])
        presented, _ = identities(observed[peer, "connections-raw"])
        if not all(re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+", v) for v in (local, expected, presented)):
            raise ValueError("Expected one explicit DNS identity per certificate-authenticated Outer gateway")
        records.append(dict(gateway=name, peer=peer, expected=expected.lower(), presented=presented.lower()))
    if not records:
        raise ValueError("Missing declared Outer peers")
    source = HERE / "OuterIdentityChecks.lean"
    return typecheck(source, dest, {"pairs": records}, set(source.read_text().splitlines()))


def read(path):
    return json.loads(path.read_bytes())


def management_inputs(topology):
    admins = {str(ip_interface(p["address"]).ip): d["id"] for d in topology["devices"]
              if d["role"] == "admin" for p in d["interfaces"] if p.get("address")}
    result = []
    for d in topology["devices"]:
        if d["role"] != "gray-firewall" or not d.get("admin"):
            continue
        for p in d["interfaces"]:
            if p["zone"] == "management":
                result.append({"iface": d["id"] + ":" + p["name"], "sourceDevice": admins[d["admin"]],
                               "sourceAddress": d["admin"], "destinationAddress": str(ip_interface(p["address"]).ip),
                               "sourcePort": 49152, "destinationPort": 8443})
    return result


def connections(native):
    rows = []
    spec = read(native / "spec.json")
    obs = read(native / "snapshot.json")["observations"]
    commands = {r["device_id"]: r for r in obs if r["kind"] == "connections-raw"}
    for d in spec["devices"]:
        if d["role"] not in ("inner", "outer"):
            continue
        command = commands[d["id"]]
        data = (native / command["raw_path"]).read_bytes()
        if (
            command["returncode"]
            or hashlib.sha256(data).hexdigest() != command["raw_sha256"]
        ):
            raise ValueError("Missing effective gateway configuration on " + d["id"])
        output = json.loads(data)["stdout"]
        modes = re.findall(r"\b([A-Za-z0-9_-]+)\s*\{mode=([A-Z_]+)\b", output)
        if not modes or len({child for child, _ in modes}) != len(modes):
            raise ValueError("Missing or ambiguous CHILD configuration on " + d["id"])
        rows.extend({"device": d["id"] if child == "protected" else d["id"] + ":" + child,
                     "role": d["role"], "mode": mode, "output": output} for child, mode in modes)
    return rows


def check_key_contexts(native, intended, dest):
    snapshot = read(native / "snapshot.json")
    roles = {d["id"]: d["role"] for d in intended["devices"] if d["role"] in {"inner", "outer"}}
    observed = {d["id"]: d["role"] for d in snapshot["devices"] if d["role"] in {"inner", "outer"}}
    if observed != roles or set(roles.values()) != {"inner", "outer"}:
        raise ValueError("The captured gateways differ from the registered Inner and Outer inventory")
    contexts = key_attestations(native, snapshot, require_complete=True)
    evidence = {role: sorted((r["origin"], r["key_context"]) for d, r in contexts.items()
                              if roles[d] == role and r["active"])
                for role in ("inner", "outer")}
    if not all(evidence.values()):
        raise ValueError("The recorded gateways have no active key context to compare at one layer")
    source = HERE / "KeyContextChecks.lean"
    return typecheck(source, dest, evidence, set(source.read_text().splitlines()))


def verify(root, name, snapshot, out, *, control=False, registered_policy=None, control_variant=None,
           catalogue_revision=1, declared_profile=None, expanded_deliveries=False):
    p = declared_profile or (control_profile(name, control_variant) if control_variant is not None else profile(name))
    native = snapshot / "native"
    results = suite(native, snapshot / "processing", out)

    def run(key, fn):
        try:
            result = fn()
            results[key] = {
                k: result[k]
                for k in (
                    "status",
                    "typecheck_ns",
                    "failed_obligations",
                    "source_sha256",
                    "evidence_sha256",
                )
            }
        except Exception as exc:
            results[key] = {
                "status": "import_error",
                "typecheck_ns": None,
                "message": str(exc),
            }

    def mode():
        source = HERE / "ModeChecks.lean"
        return typecheck(
            source,
            out / "modes",
            mode_evidence(connections(native)),
            set(source.read_text().splitlines()),
        )

    run("modes", mode)
    @cache
    def census():
        return from_native(p, native)

    run("attachments", lambda: check_attachments(p, census(), out / "attachments"))

    def gray():
        observed_profile = {**p, "topology": read(native / "spec.json")}
        actual = {
            (d["device"], i["ifname"])
            for d in census()["devices"]
            for i in d["interfaces"]
        }
        expected = {
            (d["id"], i["name"])
            for d in observed_profile["topology"]["devices"]
            for i in d["interfaces"]
        }
        missing = sorted(expected - actual)
        return check_gray(
            out / "gray-connectivity", gray_evidence(observed_profile, census(), missing)
        )

    run("gray-connectivity", gray)
    @cache
    def forwarding_records():
        return read(out / "forwarding/evidence.json")

    run("service-policy", lambda: check_service_policy(
        native, p["topology"], forwarding_records(), out / "service-policy",
        registered_policy=registered_policy))
    run("outer-peer-admission", lambda: check_outer_peer_admission(
        p["topology"], forwarding_records(), out / "outer-peer-admission"))
    if catalogue_revision == 2:
        run("outer-identities", lambda: check_outer_identities(native, p["topology"], out / "outer-identities"))
    elif registered_policy is not None:
        run("key-contexts", lambda: check_key_contexts(native, p["topology"], out / "key-contexts"))
    if control:
        put(root / "controls" / (name + "-management-inputs.json"), management_inputs(p["topology"]))
    if control and not (root / "controls" / (name + "-approved-paths.json")).exists():
        try:
            clean_paths(root, name, declared=p)
        except Exception as exc:
            results["delivery-witness"] = {
                "status": "import_error",
                "message": str(exc),
                "typecheck_ns": None,
            }
    if expanded_deliveries:
        from scale.address_delivery import check as check_addresses
        run("deliveries", lambda: check_addresses(root, name, out / "forwarding/evidence.json",
            out / "deliveries", native=native, declared=p))
    else:
        run("deliveries", lambda: check_deliveries(root, name, out / "forwarding/evidence.json",
            out / "deliveries", native=native))
    put(out / "verification.json", results)
    return results
