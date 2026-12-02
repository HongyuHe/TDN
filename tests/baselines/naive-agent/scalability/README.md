# TDN scalability measurements

These scripts replay the 27 individual benchmark violations across Base, 10xDevices, 10xLevels, and 10xLevels-Dense. Every snapshot runs the same twelve groups of proof checks. All declared same-offset Red addresses are included in delivery checks.

`prepare.py` reads immutable captures and creates the Lean input records without running Lean. `normalize_prepared.py` upgrades retained generated records to the current field names and records the old and new hashes. The raw captures are never rewritten.

`capture_missing.py` collects the seven additional 10xDevices cases that were absent from the original studies. The script records each administrator change, checks the effect before and after capture, restores the configuration, and confirms recovery.

`publish_inputs.py` transfers completed inputs and publishes their metadata atomically. `run.py` holds an exclusive lock and executes one snapshot at a time on logical CPU 2. `bundle.py` puts the twelve original proof programs into separate Lean sections with shared imports. Each program retains its own timing markers. A completed rejection does not stop the remaining checks.

The verification time is the sum of the twelve intervals between the Lean timing markers. Evidence loading before each marker and the common library build are excluded. The complete Lean-process duration is recorded separately. An intentional inconclusive result is retained as such; an importer error or unfinished program does not qualify as a completed measurement.

The measurements for this run use the frozen source tree, Lean 4.34.1 and a freshly built Linux native library. The run directory records the frozen sources, library hashes, machine details, exact execution order, diagnostics and input hashes. `validate.py` checks input hashes, identical proof programs, matching passing controls, the shared library, CPU affinity, and non-overlapping execution intervals. The plotting script requires all 108 completed measurements and writes CSV, JSON, SVG, PNG, PDF and an HTML overview.

```sh
python scalability/prepare.py runs/20261130T170205Z-tdn-scalability
python scalability/publish_inputs.py runs/20261130T170205Z-tdn-scalability --watch
TDN_BENCHMARK_NATIVE_MANIFEST=/path/to/native/manifest.json \
  python scalability/run.py /path/to/measurements --epoch measured --bundle --watch-count 108
python scalability/plot.py runs/20261130T170205Z-tdn-scalability \
  --output /Users/hongyu/Projects/Formal/TDN/.lavish/tdn-scalability.html
```

The supplemental 10xDevices captures retain their pre-existing approved diagnostic pings. `capture_missing.py` includes those permissions from the earlier independent authorization registry. The service-policy exporter checks the registered router, Outer gateway, addresses, interface, and ICMP types before adding the permissions to the local INPUT and OUTPUT checks.

Run the commands from `tests/baselines/naive-agent`. The measurement command must run on the registered CloudLab host. Source preparation can run independently while the CloudLab verification queue remains serial. Generated captures, prepared inputs, logs and figures belong in the ignored run directory.

## Compiled firewall-policy checks

`scale/acl_decision_diagram.py` compiles each ordered firewall chain into a shared array of field tests. Identical branches and exception sets are reused. `SnapshotServicePolicyChecks.checkBatch` verifies the compiled representation against the original rule lists once and checks every query result. Successful results cover the complete query range. Failed results include a packet that Lean checks against the original policy's meaning. Missing results, changed exceptions, incorrect compilation, and invalid counterexamples are rejected as checker errors.

`compile_acl.py OLD_PANEL NEW_PANEL` upgrades a previously prepared panel without changing its captures, rules, query scopes, exceptions, or expected verdicts. The new panel retains links to the eleven unaffected check groups, creates new service-policy inputs, and records both original and new hashes. Use a frozen copy of the original Lean source with only the ACL implementation changes for a paired timing comparison. Keep the previous measurements intact.

The compiler's runtime is recorded separately in each `compilation.json`. The Lean verification interval includes validation of the compiled chain, exception diagrams, and query results. It excludes JSON loading and compilation in Python, following the original benchmark's timing boundary. Report Python compilation time and complete Lean-process time alongside verification time when assessing the total cost.

`ServicePolicyChecks.lean` imports `TDN.Tools.BenchmarkRuntime` so standalone checks use the same JSON codec definitions as the bundled benchmark. Build and load the matching native library with `scale/native_runtime.py` and `TDN_BENCHMARK_NATIVE_MANIFEST`, as for the original measurements.

The regression programs compare the compiler against exhaustive first-match evaluation on small packet spaces and check the same generated inputs in Lean. `tests/CompiledAclPolicy.lean` also rejects corrupted diagrams and invalid query answers. A failed `compiled_policy_checked` declaration receives no network-violation credit in either `measure.py` or `bundle.py`.
