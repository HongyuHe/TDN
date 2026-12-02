"""Independently qualify the three revised observations against the frozen device records."""
from ipaddress import ip_interface, ip_network
import json
import re
import time


CASES = {
    "outer-peer-identity-mismatch", "firewall-esp-wrong-destination", "inner-missing-red-route",
}


def ipv4_routes_for(rows, subnet):
    target = ip_network(subnet)
    result = []
    for row in rows:
        value = row.get("dst", row.get("destination", "default"))
        prefix = ip_network("0.0.0.0/0" if value in (None, "default") else value, strict=False)
        if prefix.overlaps(target):
            result.append(row)
    return result


def identities(text):
    values = []
    for side in ("local", "remote"):
        matches = re.findall(r"\b" + side + r"-1\s*\{\s*id=([^\s{}]+)", text)
        if len(matches) != 1:
            raise ValueError("Missing or ambiguous loaded " + side + " gateway identity")
        values.append(matches[0])
    return tuple(values)


def topology_endpoints(spec, case, anchor):
    devices = {d["id"]: d for d in spec["devices"]}
    dev = devices[anchor]
    if case in ("outer-peer-identity-mismatch", "inner-missing-red-route"):
        role = "outer" if case == "outer-peer-identity-mismatch" else "inner"
        peer = devices[dev["tunnel"]["peer"]]
        if (dev["role"] != role or peer["role"] != role or peer["site"] == dev["site"]
                or peer["tunnel"]["peer"] != anchor):
            raise ValueError("Expected a registered, reciprocal cross-site tunnel pair")
        return dev, peer
    if case != "firewall-esp-wrong-destination" or dev["role"] != "firewall":
        raise ValueError("Unexpected registered device or case")
    neighbors = {}
    for link in spec["links"]:
        a, b = link["a"], link["b"]
        for endpoint, neighbor in ((a, b), (b, a)):
            if endpoint["device"] == anchor and endpoint["interface"] in {"inside", "outside"}:
                if endpoint["interface"] in neighbors:
                    raise ValueError("Ambiguous firewall neighbor")
                neighbors[endpoint["interface"]] = (devices[neighbor["device"]], neighbor["interface"])
    if neighbors["inside"][0]["role"] != "outer" or neighbors["outside"][0]["role"] != "transport":
        raise ValueError("Expected an Outer gateway and a Black transport neighbor")
    return dev, neighbors


def iface_address(dev, iface):
    addr, = [i["address"] for i in dev["interfaces"] if i["name"] == iface]
    return str(ip_interface(addr).ip)


def finish_trial(study, network, case, trial):
    from restore_health import verify
    from scale.design import control_profile, validate_health
    from scale.observation_window import fingerprint, write_new

    plan = json.loads((study / "placement-plan.json").read_bytes())["cells"][network + "/" + case]
    profile = control_profile(network, plan["control_variant"])
    operator = trial / "operator"
    witnesses = {stage: {"file": stage + ".json", "sha256": fingerprint(operator / (stage + ".json")),
                         "violated": stage == "during"} for stage in ("before", "during", "restored")}
    record = dict(case=case, anchor=plan["anchor"], readings=witnesses)
    validate(case, plan["anchor"], trial / "capture/snapshot/native", operator, record)
    health_file = trial / "post-health.json"
    if health_file.exists():
        old = json.loads(health_file.read_bytes())
        try:
            validate_health(network, old)
        except ValueError:
            health_file.rename(trial / ("post-health-attempt-" + str(time.time_ns()) + ".json"))
    if not health_file.exists():
        for attempt in range(12):
            observed = verify(profile, repair=False)
            try:
                validate_health(network, observed)
            except ValueError:
                write_new(trial / ("post-health-attempt-" + str(time.time_ns()) + ".json"), observed)
                if attempt == 0:
                    write_new(trial / ("post-recovery-" + str(time.time_ns()) + ".json"), verify(profile))
                time.sleep(5)
            else:
                write_new(health_file, observed)
                break
        else:
            raise ValueError("The intended deliveries and tunnels have not all recovered")
    validate_health(network, json.loads(health_file.read_bytes()))
    write_new(operator / "confirmation.json", record)
    write_new(trial / "cell.json", dict(network=network, case=case, observed=True, control_variant=plan["control_variant"]))
    return dict(network=network, case=case, anchor=plan["anchor"], level=plan["level"],
                control_variant=plan["control_variant"], rule_depth_third=plan["rule_depth_third"],
                trial=str(trial.resolve()), location_evidence="operator/confirmation.json",
                location_sha256=fingerprint(operator / "confirmation.json"),
                pre_capture_observation="operator/confirmed-before-capture.json", during_sha256=witnesses["during"]["sha256"])


def validate(case, anchor, native, operator, record):
    from architecture_cases import raw_observations

    spec = json.loads((native / "spec.json").read_bytes())
    dev, other = topology_endpoints(spec, case, anchor)
    raw = raw_observations(native, ("connections-raw", "sas") if case == "outer-peer-identity-mismatch"
                           else ("filters4",) if case == "firewall-esp-wrong-destination" else ())
    stages = {k: json.loads((operator / record["readings"][k]["file"]).read_bytes())
              for k in ("before", "during", "restored")}
    for stage, reading in stages.items():
        if (reading["anchor"], reading["case"]) != (anchor, case):
            raise ValueError("A stage refers to a different device or fault")
        faulty = stage == "during"
        if case == "outer-peer-identity-mismatch":
            actual = reading["peer_certificate_names"]
            if (reading["peer"] != other["id"] or reading["peer_address"] != other["tunnel"]["local"]
                    or reading["peer_identity"] not in actual
                    or (reading["expected_peer"] == reading["peer_identity"]) == faulty
                    or (reading["expected_peer"] in actual) == faulty
                    or any(v == faulty for v in reading["installed"].values())
                    or set(reading["installed"]) != {anchor, other["id"]}
                    or reading["fresh_success"] == faulty or not reading["received_peer_reply"]
                    or (faulty and not reading["authentication_failed"])):
                raise ValueError("The recorded exchange does not establish the peer identity diagnosis")
            if faulty:
                expected = identities(raw[anchor, "connections-raw"])[1]
                peer_identity = identities(raw[other["id"], "connections-raw"])[0]
                if expected != reading["expected_peer"] or peer_identity != reading["peer_identity"]:
                    raise ValueError("Frozen identities differ from the independent exchange")
                if any("INSTALLED" in raw[g, "sas"] for g in (anchor, other["id"])):
                    raise ValueError("The intended Outer association is still installed")
        elif case == "inner-missing-red-route":
            subnet = dev["tunnel"]["remote_ts"]
            if dev.get("tunnels"):
                subnet = str(ip_network(subnet).network_address + 2) + "/32"
            selected = ipv4_routes_for(reading["routes4"], subnet)
            if (reading["peer"] != other["id"] or reading["remote_subnet"] != subnet
                    or len(selected) != (0 if faulty else 1) or reading["lookup_succeeded"] == faulty
                    or reading["intended_delivered"] == faulty or not reading["other_intended_delivered"]
                    or not reading["tunnels_established"]):
                raise ValueError("Routes, running tunnels and independent deliveries disagree")
            if faulty:
                snap = json.loads((native / "snapshot.json").read_bytes())
                frozen = [r for r in snap["routes"] if r["device_id"] == anchor and r["family"] == 4]
                if ipv4_routes_for(frozen, subnet):
                    raise ValueError("An installed IPv4 route still covers part of the Red subnet")
        else:
            gateway, iface = other["inside"]
            if (reading["destination"] != iface_address(dev, "outside")
                    or reading["local_outer"] != gateway["id"] or reading["local_outer_address"] != iface_address(gateway, iface)
                    or reading["local_outer_address"] == reading["destination"]
                    or reading["ip_protocol"] != 50 or reading["sent"] != 1
                    or not reading["legitimate_delivery"] or reading["post_input_count"] != int(faulty)):
                raise ValueError("The firewall's local IPsec input did not show the registered verdict")
            if faulty:
                if reading["rule"] not in raw[anchor, "filters4"].splitlines():
                    raise ValueError("The measured firewall exception is absent from the frozen filter")
