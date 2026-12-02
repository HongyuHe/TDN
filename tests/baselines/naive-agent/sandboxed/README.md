# Complete-file Astra benchmark

This benchmark presents the CSfC PDF and complete saved network observations to GPT-6 Astra with high reasoning. Astra can write and execute analysis programs inside a separate Linux container. The container has no network access and mounts only the supplied inputs and its own writable work directory.

The study records seven selected violation variants on Base, 10xDevices, 10xLevels and 10xLevels-Dense. Three independently sampled placements produce 84 individual diagnoses. Each diagnosis receives a separate repair-proposal follow-up. No concurrent violations or healthy-network detector sessions are included.

`study.py` freezes the profiles, placement choices, prompts, model settings and file hashes. `control.py` installs real authorized diagnostic exchanges and verifies that ordinary packets succeed while IPv4 options are rejected. Dense adds diagnostic addresses, explicit routes and matching permissions on the Outer gateway INPUT and OUTPUT chains. `capture.py` delegates reversible changes to the existing network workers, requires independent observations before and during collection, and verifies restoration.

`inputs.py` preserves configuration, device observations, intended peer assignments and rule order. It uniformly removes collection times, traffic and XFRM error counters, runtime ages, nftables installation handles and operator-assigned alternate interface names. Original captures remain in the private study directory. Supplied manifests are recomputed after normalization. Input exports use separate processes and a per-session file lock; export and transfer times are excluded from the measured model phases.

`audit.py` creates a new remote directory for every attempt. Each audit container starts with an empty work directory, a read-only root filesystem, read-only inputs, no Linux capabilities, no network, four CPUs and 16 GiB of memory. Boundary checks verify that the input is immutable, scratch files are writable, and host keys, the Docker socket and Internet connections are unavailable. The local Codex controller starts with an isolated home directory, no personal instructions or skills, and only the sandbox MCP tools. Controller credentials remain outside the container.

`terminal_server.py` implements two tools: `execute` runs a shell command in the audit container, and `image` displays a locally rendered image. Astra can inspect any supplied file and write arbitrary analysis scripts. Commands can run for up to 900 seconds. Each diagnosis and each repair follow-up has a 3,600-second limit. Long command output remains available in files inside the container.

Every audit retains the original CLI events, written progress explanations, full command output, generated files, final answer, resource settings, input hashes and measured runtime. The benchmark does not expose hidden model reasoning. The repair phase can use its own preceding diagnosis and analysis files; it never receives the injected-violation identity or a grading correction.

Run from the benchmark directory with its Python environment:

```bash
.runtime/venv/bin/python -m sandboxed.study runs/STUDY
.runtime/venv/bin/python -m sandboxed.pipeline runs/STUDY Base
.runtime/venv/bin/python -m sandboxed.audit runs/STUDY --workers 8
.runtime/venv/bin/python -m sandboxed.validate runs/STUDY
.runtime/venv/bin/python -m sandboxed.analyze runs/STUDY
.runtime/venv/bin/python -m sandboxed.finalize runs/STUDY
.runtime/venv/bin/python -m sandboxed.report runs/STUDY /absolute/path/to/report.html
```

Provision each frozen topology before starting its pipeline. The pipeline expects its provision receipt under `commands/provision-NETWORK.log`. Set `TDN_BENCHMARK_PROFILE_DIR` to the study's `profiles` directory when using the existing provisioner. The audit image is built from `Dockerfile` on the designated sandbox host.

Scores are reviewed against the independent observation for the exact placement. A correct diagnosis must identify the actual issue and affected location; a different valid CSfC citation is accepted. A repair proposal receives credit only when it fixes the identified issue and preserves authorized communication. These are reviewed proposals, not executed repairs. `scores.json` records the decision, supporting answer excerpts and reasoning for every placement. `analyze.py` combines the reviewed scores with measured runtime and command activity.

`validate.py` checks every capture's observed violation and restoration, supplied file hashes, physical attachments and narrow rule forms. `finalize.py` requires all 84 reviewed cases, verifies each frozen input against the input receipt used by Astra, checks model and isolation settings, and records hashes of the submitted answers. `report.py` uses Matplotlib to generate the comparison figures and writes a filterable HTML report with links to the evidence and action logs. Install Matplotlib in the benchmark environment before generating the report.

Variants 17 and 25 retain separate catalogue numbers and independent placements, but currently use the same Black-side peer-permission mechanism. Report that overlap explicitly. Their sampled Gray-level metadata does not change the affected Black interface; report the actual device and interface instead.

Keep runtime files, captured inputs, transcripts and reports outside Git. Preserve failed setup attempts separately, explain why an attempt was excluded, and never replace an unsuccessful diagnosis with a preferred answer. A collection, isolation or launcher failure requires repair and a fresh recorded attempt.
