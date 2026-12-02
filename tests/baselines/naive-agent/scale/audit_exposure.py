"""Check which saved device records were actually returned in a blind audit."""

from argparse import ArgumentParser
from collections import defaultdict
import gzip
from hashlib import sha256
import json
from pathlib import Path


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def union_length(intervals):
    end = -1
    covered = 0
    for left, right in sorted(intervals):
        covered += max(0, right - max(left, end))
        end = max(end, right)
    return covered


def exposure(study, network, condition, device, kind, view="raw", needle=None):
    protocol = json.loads((study / "protocol.json").read_bytes())
    revision = protocol["final_audit_view_revision"]
    receipt = json.loads((study / "preflight-sessions" / f"view-{revision}" / network / f"{condition}.json").read_bytes())
    folder = study / "trials" / receipt["opaque_id"] / "astra"
    access_file = folder / "access.jsonl"
    access = [json.loads(line) for line in access_file.read_text().splitlines()]
    bundle_file = study / "raw" / receipt["bundle"]
    if sha256(bundle_file.read_bytes()).hexdigest() != receipt["bundle"].removesuffix(".json.gz"):
        raise ValueError("The frozen input changed")
    with gzip.open(bundle_file, "rt") as stream:
        bundle = json.load(stream)
    groups = defaultdict(list)
    for index, row in enumerate(access):
        args = row["arguments"]
        if row["tool"] == "observe" and row["ok"] and args["view"] == view:
            key = encode({k: v for k, v in args.items() if k not in ("offset", "limit")})
            groups[key].append((index, row))
    targets = []
    for key, requests in groups.items():
        args = json.loads(key)
        devices, kinds = set(args.get("devices", [])), set(args.get("kinds", []))
        fields, filter_text = args.get("fields", []), args.get("filter", "").casefold()
        offset = 0
        selected = []
        records = 0
        for entry in bundle["views"][view]:
            row = entry["record"]
            if devices and not devices.intersection(entry["devices"]):
                continue
            if kinds and row.get("kind") not in kinds:
                continue
            line = encode(row)
            if filter_text and filter_text not in line.casefold():
                continue
            if fields:
                line = encode({k: row[k] for k in fields if k in row})
            if row.get("device_id") == device and row.get("kind") == kind and (not fields or "stdout" in fields):
                if needle is None:
                    selected.append((row.get("id"), offset, offset + len(line)))
                else:
                    encoded_needle=encode(needle)[1:-1]
                    position=line.find(encoded_needle)
                    while position>=0:
                        selected.append((row.get("id"), offset+position, offset+position+len(encoded_needle)))
                        position=line.find(encoded_needle,position+1)
            offset += len(line) + 1
            records += 1
        if any(request["records"] != records for _, request in requests):
            raise ValueError("The reconstructed record selection differs from the audit log")
        for identity, begin, end in selected:
            intervals = []
            calls = []
            for index, request in requests:
                start = max(0, request["arguments"].get("offset", 0))
                finish = start + request["returned_characters"]
                left, right = max(begin, start), min(end, finish)
                if left < right:
                    intervals.append((left, right))
                    calls.append(index + 1)
            count = union_length(intervals)
            targets.append({"record": identity, "selection": args, "record_characters": end - begin,
                            "returned_characters": count, "complete_record_returned": count == end - begin,
                            "access_lines": calls})
    result={"network": network, "condition": condition, "session": receipt["opaque_id"],
            "view_revision": revision, "device": device, "kind": kind, "view": view,
            "access_file": str(access_file.resolve()), "access_sha256": sha256(access_file.read_bytes()).hexdigest(),
            "complete_record_returned": any(row["complete_record_returned"] for row in targets),
            "selections": targets,
            "meaning": "The intervals establish which record text the server returned. They do not establish what the model noticed or retained."}
    if needle is not None:
        result['target_text']=needle
        result['complete_requested_text_returned']=result.pop('complete_record_returned')
        for row in result['selections']:
            row['target_characters']=row.pop('record_characters')
            row['complete_requested_text_returned']=row.pop('complete_record_returned')
    return result


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("study", type=Path)
    parser.add_argument("network")
    parser.add_argument("condition")
    parser.add_argument("device")
    parser.add_argument("kind")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.write_text(json.dumps(exposure(args.study.resolve(), args.network, args.condition,
                                              args.device, args.kind), indent=2) + "\n")
