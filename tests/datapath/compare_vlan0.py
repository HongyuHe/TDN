"""Compare the executable forwarding trace with independently captured Ethernet frames."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess


def check_capture(record, raw, binary):
    observation = json.loads(raw)
    if hashlib.sha256(raw).hexdigest() != record["captureSha256"]:
        raise ValueError("Capture digest differs from the Lean fixture")
    states = record["input"]
    initial = states["state"]
    names = [f"{n}:{r['ifname']}" for n, d in sorted(observation["devices"].items()) for r in d["ifaces"]]
    frames = observation["transfer"]["frames"]
    confirmed = set()
    limits = {}

    def compare_wire(state):
        name = names[state["iface"]]
        if name not in frames or state["datapathStage"] not in ("received", "egressReady"):
            return
        reading = frames[name]
        wire = bytes.fromhex(reading["wire"])
        body = state["frame"]["body"]
        kind, value = next(iter(body.items()))
        if kind == "ethernet":
            hdr = value["header"]
            ok = reading["kind"] == "ethernet" and wire[:14] == (
                hdr["destination"].to_bytes(6, "big") + hdr["source"].to_bytes(6, "big") + hdr["etherType"].to_bytes(2,"big"))
            ok = ok and state["frame"]["payload"] == int.from_bytes(b"\x01" + wire[14:], "big")
        elif kind == "macsecEncrypted":
            association = value["association"]
            ok = (reading["kind"] == "macsec" and wire[12:14] == b"\x88\xe5" and wire[14] & 0x28 == 0x28
                  and wire[14] & 3 == association["associationNumber"] and int.from_bytes(wire[20:28], "big") == association["sci"])
        elif kind == "ipsec":
            header = state["frame"]["outerHeader"]
            offset = 14 + (wire[14] & 15) * 4
            sa = value["sa"]
            ok = (reading["kind"] == "esp" and wire[12:14] == b"\x08\x00" and wire[23] == 50
                  and int.from_bytes(wire[26:30], "big") == sa["sender"]
                  and int.from_bytes(wire[30:34], "big") == sa["receiver"]
                  and int.from_bytes(wire[offset:offset+4], "big") == sa["spi"] and wire[22] == header["hopLimit"])
            limits[name] = wire[22]
        else:
            raise ValueError(f"Unexpected wire format on {name}: {kind}")
        if not ok:
            raise ValueError(f"Linux bytes disagree with the Lean {kind} frame on {name}")
        confirmed.add(name)

    compare_wire(initial)
    with subprocess.Popen([binary, "step"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as lean:
        for index, (action, iface) in enumerate(record["path"], 1):
            lean.stdin.write(json.dumps(states, separators=(",", ":")) + "\n")
            lean.stdin.flush()
            possible = json.loads(lean.stdout.readline())
            matches = [s for a, s in possible if a == action and s["iface"] == iface]
            if len(matches) != 1:
                raise ValueError(f"Step {index} has {len(matches)} matches for {action} at {names[iface]}")
            states = {**states, "state": matches[0]}
            compare_wire(matches[0])
        lean.stdin.close()
        if lean.wait() != 0:
            raise ValueError("Lean executor failed")
    end = states["state"]
    replay = subprocess.run([binary, "replay"],
                            input=json.dumps({"input": record["input"], "path": record["path"]}) + "\n",
                            capture_output=True, text=True, check=True)
    if json.loads(replay.stdout) != [end]:
        raise ValueError("Full-path replay disagrees with the checked component sequence")
    if end["datapathStage"] != "delivered" or end["iface"] != record["destination"] or end["frame"] != initial["frame"]:
        raise ValueError("The modeled recipient or delivered frame differs")
    if set(frames) != confirmed:
        raise ValueError(f"Capture points missing from the modeled path: {set(frames) - confirmed}")
    return {"actions": len(record["path"]), "matching_interfaces": len(confirmed), "replay_matches": True, "esp_hop_limits": limits}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--binary", default=".lake/build/bin/datapath")
    args = parser.parse_args()
    print(json.dumps(check_capture(json.loads((args.directory / "execution.json").read_bytes()),
                                   (args.directory / "capture.json").read_bytes(), args.binary), indent=2))
