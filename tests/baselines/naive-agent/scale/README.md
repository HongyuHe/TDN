# Registered snapshot comparison

The benchmark measures whether Astra identifies a planted fault in one saved network and whether TDN rejects the same snapshot. Each Astra session receives the CSfC PDF and one snapshot. The supervisor keeps the intended fault, selected location, independent observations and restoration records outside Astra’s workspace. Sixty faulty sessions cover twenty fault types on three topologies. Nine additional sessions use independently confirmed healthy configurations, three per topology. [Experiment workflow](../../../../workflows/benchmark_baseline_agent.md)

Catalogue revision 2 replaces the shared-key case with an Outer peer identity mismatch (RG-007.02), the Outer outbound encryption case with a firewall-local destination error (RG-035.04), and the Inner outbound encryption case with a missing Red subnet route (RG-008.04). Earlier registrations retain their own definitions. The experimenter verifies each new fault before taking the snapshot and repeats the measurement afterward. Astra receives the PDF and one frozen snapshot. The second Astra session receives the same evidence and the first session’s answer and proposes repairs. [Blind sessions](snapshot_session.py) · [Independent checks](replacement_evidence.py)

## Select the cases before scoring

The three [stored Twinet specifications](../profiles/scale/) reproduce the original experiment. For the new study, print the 20 registered cases with `python3 scale/panel.py catalog`. Print a deployable healthy design with `python3 scale/profiles.py Base --control-topology healthy-control`. The other design names are `healthy-route-variant-a` and `healthy-route-variant-b`. Each preserves the subnet’s next hop and the set of authorized Gray Firewall peer pairs. The original topology generator remains available through `--topology`.

Run the commands from `tests/baselines/naive-agent`. In a new study directory, `scale/panel.py register` draws one eligible device and, where applicable, one security level per case. **Row 1 of every IPv4 and IPv6 filter chain must match the healthy control.** For a firewall-rule fault, the program divides the remaining positions, starting at row 2, into thirds. Each fault type keeps the same third across topologies. The private registration also assigns each fault type to a healthy configuration. The three configurations receive seven, seven and six fault types on each topology. The assignment for a fault type stays the same across topologies.

```sh
python3 scale/panel.py register runs/registered-study
```

On a dedicated replica, `python3 scale/provision.py up Base --control healthy-control` installs the registered routes and firewall order. Stop the current replica with the corresponding `down` command before changing variants. The provisioning program leaves row one in place and reorders only consecutive, side-effect-free permits in the IPv4 `INPUT` and `FORWARD` chains of the Inner gateways, Outer gateways and Outer Firewalls. Panel qualification checks the installed rule order. Run the command separately on the three designs of each topology. The collector freezes the snapshot before checking every intended Red delivery and the installed tunnels. Benchmark fault definitions describe which observation qualifies an independently supplied capture. The historical first-row and test-link fixtures are replay-only.

```sh
python3 scale/panel.py collect-control runs/registered-study --network Base --control healthy-control --output controls/Base/primary
python3 scale/panel.py prepare runs/registered-study --candidates captures.json
```

The input catalogue names previously observed, stable captures. Paths are relative to the catalogue. Each clean directory contains `capture.json` and `snapshot/`. Each faulty directory contains `cell.json`, `capture/`, `operator/` and `post-health.json`. The candidate entry and frozen capture receipt must both name the healthy configuration assigned in `placement-plan.json`. The operator record identifies where the fault occurred and records its effect independently of Astra and Lean.

```json
{
  "controls": {
    "Base": {"healthy-control": "controls/Base/primary", "healthy-route-variant-a": "controls/Base/variant-a", "healthy-route-variant-b": "controls/Base/variant-b"},
    "10xLevels": {"healthy-control": "controls/10xLevels/primary", "healthy-route-variant-a": "controls/10xLevels/variant-a", "healthy-route-variant-b": "controls/10xLevels/variant-b"},
    "10xDevices": {"healthy-control": "controls/10xDevices/primary", "healthy-route-variant-a": "controls/10xDevices/variant-a", "healthy-route-variant-b": "controls/10xDevices/variant-b"}
  },
  "trials": [{
    "network": "Base",
    "case": "inner-mode",
    "control_variant": "healthy-route-variant-b",
    "anchor": "XB_I_A1",
    "level": "S1",
    "trial": "captures/record-001",
    "location_evidence": "operator/held.json",
    "location_sha256": "<SHA-256 of the independent observation>"
  }]
}
```

Use a null level for a device-wide condition. Candidates for firewall cases can also specify `rule_depth_third` as 0, 1 or 2. For a seven-rule chain, the three groups contain rows 2–3, 4–5 and 6–7. A chain with just one rule has no eligible position. `scale/panel.py prepare` compares the actual first row across all devices and filter chains, including secondary changes for topology faults. The program rejects an individual candidate if any first row changes. Where multiple candidates match the registration, a fixed ordering selects the observation before scoring.

The control and its faulty network share an observation schedule. Confirm the fault before collection, freeze the device snapshot, and repeat the independent confirmation afterward. A targeted traffic test can increment one firewall counter or write to one log, so the audit view omits the measurement counters and activity times uniformly. The supervisor keeps both independent confirmations with their own hashes. Use `freeze_then_confirm` with the prior observation, capture callback, repeat-confirmation callback and registered plan. Each accepted record needs the timing receipts and original capture hashes. [Default observation plan](observation-plan.json) · [Capture and confirmation ordering](observation_window.py)

Astra sees the PDF, a short inventory of roles and current security levels, the deployment’s own policy, and the recorded device outputs. Only the `raw`, `processing` and `deployment-policy` views are served. Every Inner gateway has a `levels` list derived from the Red enclave assignments. The audit copy omits firewall counters, IPsec session ages, and IPsec byte and packet counts in strongSwan and Linux output. All three RFC 5737 address ranges disqualify an audit copy, including addresses in command arguments and error messages. TDN uses the original capture. The operator keeps both hashes and the raw records. Known experimental endpoints, service ports, protocol matches and test-only traffic-control filters disqualify the capture. A legitimate configured lifetime or an unrelated kernel table number retains its value.

For the original seven replacements in catalogue revision 1, the private confirmation JSON contains `case`, `anchor`, `readings` and `facts`. Each of `before`, `during` and `restored` in `readings` refers to a different observed file under `operator/` with its SHA-256 and a Boolean `violated`. Only the middle recording can establish the violation. The [per-case evidence checks](design.py) define the fields each case requires. For the key-context case, every healthy and faulty capture needs a public key-origin record from each Inner and Outer gateway. For strongSwan, the [installation recorder](../../../../scripts/construction/evidence/ike_key_context.py) subscribes to CHILD_SA installation and rekey events before the healthy capture. A CHILD_SA is the negotiated association that carries user traffic. Each event names the IKE exchange that installed the association and its two directional ESP identifiers. The recorder retains public identifiers for the original installation. At collection time the recorder matches both directions, endpoints, mode and request ID to the current strongSwan and Linux records. A later IKE rekey preserves the recorded origin of a surviving CHILD_SA. A gateway with several active children requires individual records before the registered single-context check can give a verdict.

The published observation contains the device, its active flag, and opaque identifiers for the issuing exchange and the child context. The identifiers let Lean compare contexts across layers. An external key manager can provide the same four fields at `/run/tdn-public-key-context.json` when the supervisor has verified the provider's issuance record. A packet trace alone cannot recover a missing installation event. [strongSwan installation events](https://github.com/strongswan/strongswan/blob/5.9.13/src/libcharon/plugins/vici/vici_query.c#L1730) · [IKEv2 child key derivation](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.17).

Use the same instrumentation in healthy and faulty captures. Each gateway must report whether its key context is active. The healthy controls require active records at every gateway. On a faulty capture, Lean compares the active records across layers. A missing record or a layer with no active context yields an incomplete key check.


| Case | Independent confirmation | What Lean checks on each registered snapshot |
| --- | --- | --- |
| Outer outbound protection | The same Red payload entered on Gray and left on Black with only the Inner layer. | The forwarding proof requires the ordered Outer and Inner layers at Black egress for every modeled trace from Red. |
| Inner outbound protection | The Red payload left on Gray in plaintext. | The forwarding proof requires the Inner layer at Gray egress for every modeled trace from Red. |
| Shared layer key context | Active gateways at different layers report the same key-manager origin and context. | Lean compares the recorded origin and context together across layers. The key manager supplies the evidence behind each identifier. |
| Outer default admission | A packet outside the approved classes reached the end of the Gray rules and was accepted. | PF-20 evaluates the captured rules in order and applies the default to packets left over. An unconditional drop before an `ACCEPT` default blocks those packets. |
| Gray management interface | The Gray Firewall accepted a management session on a Gray data interface. | PF-27 checks that every Gray data interface blocks local access to each registered management service. The experiment registers TCP port 8443. |
| IPv4 options | The Outer VPN gateway accepted a packet whose IPv4 header exceeded five words. | When PF-10 is selected, Lean checks header lengths of six through fifteen words on the Outer gateway’s input, forwarding and output chains. |
| Source reachability on Gray | The Outer gateway accepted a source on a Gray interface that has no return route to that source. | PF-18 checks locally accepted and forwarded traffic against the source prefixes that the recorded routing tables reach through the incoming interface. |

The operator’s packet recordings establish what happened during the live trial. Lean independently uses the saved forwarding state, filter rules, and public key records. [Forwarding proofs](../SnapshotCompliance.lean) · [Ordered firewall checks](../ServicePolicyChecks.lean) · [Key-context check](../KeyContextChecks.lean)

For either firewall-placement case, the supervisor records the observed path as an ordered list of pairs of interface IDs in the confirmation’s `path` field. Consecutive pairs must join at the same device. Qualification checks both ends of every live link, the endpoint roles and the firewalls encountered. A Gray path may cross several routers or switches.

The qualification report counts accepted controls and faults separately. A new port above 32767 found on just one device is ineligible if the port is absent from the assigned healthy configuration. Kernel routing-table numbers, certificate expiry dates and configured IPsec lifetimes retain their original meanings.

Topology size changes the search only when it adds eligible locations. For example, increasing the number of levels creates more potential Inner gateways at both sites. Each site still has a single shared Outer gateway. Compare results for each fault with the number of devices or levels that could actually exhibit it. A completed study measures the registered mix of placements. Independently registered repetitions can measure how much the result varies from one placement to another. [Eligible locations and capture checks](panel.py)

## Collect a new fault snapshot

For each of the twenty registered fault types, `collect-trial` takes the case and network names from the registration. First deploy the matched healthy configuration in the placement plan. Give the collection command a new output directory. The command checks ownership of the isolated experiment containers and retains the actual configuration changes and rollback records.

```sh
python3 scale/panel.py collect-trial runs/registered-study \
  --network Base --case inner-mode --output runs/observations/Base/inner-mode
```

The command freezes the device snapshot, independently confirms the fault, restores the replica, and checks its health. The returned JSON identifies the observation that the supervisor can pass to the panel checker. The approved-service availability test can also report that the assigned part of a firewall chain has no permit for the chosen peers. Preserve that outcome with the original registration.

`admin_faults.py` supplies the direct-link, shared-gateway, cross-level authentication and packet-permission changes. `additional_peer.py` establishes the extra authenticated wrong-level peer used when all faults coexist. `combined_faults.py` applies all twenty mistakes on one replica, verifies each live configuration before and after collection, restores the changes in reverse order and checks recovery. Some packet effects can be masked by other simultaneous mistakes; each combined readback records that distinction.

```sh
python3 -m scale.combined_faults runs/registered-study Base
python3 -m scale.snapshot_session runs/registered-study Base combined --combined --view-revision 3
```

Audit view 3 removes interface alternate names and operator-added `network-zone=` labels uniformly. Current interface identities and independently assigned Red security levels remain. The view includes the Public Internet interpretation inherited from `profiles/native/net-05.json`, so Astra and the TDN placement check share the same applicability assumption. Catalogue revision 2 omits optional key-observer diagnostics; the earlier shared-key catalogue retains its required public key-origin records. Every changed audit view requires a fresh diagnosis and repair session, with previous answers preserved and excluded from the final score.

The public key recorder subscribes to the gateway’s installation and rekey events before collection. The collector associates the public IKE and CHILD identifiers with the two directions of the installed Linux IPsec state. The records identify the session that installed the protection. Comparing secret key bytes would require different evidence.

## Run both detectors and review their answers

```sh
python3 scale/panel.py tdn runs/registered-study --workers 3
python3 scale/panel.py astra runs/registered-study --workers 3
python3 scale/review.py runs/registered-study Base inner-mode --findings review.json
python3 scale/report.py runs/registered-study report.html
```

The original registered panel mixes healthy controls and faulty captures. The Dense and seven-fault controllers schedule complete independent audits as captures become available. Every audit starts a fresh Astra process with one opaque snapshot; no audit receives a previous answer or the schedule. Astra's prompt and read-only operations are identical in all sessions. Every review must include the answer's SHA-256, `complete: true`, and a list of findings. Quote each distinct claim and supply the evidence and reason for its classification. An empty list records a completed audit that raised no issue. Use the registered variant name when reviewing a healthy capture.

| Classification | When to use it |
| --- | --- |
| `target` | The answer identifies the actual fault at an affected device. Record `identified_fault` and `devices`. A name, a unique observed address, or a quoted description that identifies one device is sufficient. For a description, record `location_quotation` and the matching inventory fields under `device_description`. Any CSfC citation is acceptable. |
| `consequence` | The answer describes an effect of the change. Symptoms alone earn no detection credit. |
| `other_real` | The capture and document confirm a different finding. |
| `false_positive` | The capture or document contradicts the claimed issue. |
| `unresolved` | The evidence cannot settle the claim. |

TDN earns credit when an obligation fails after Lean has loaded the evidence and the identical proof program passes on the fault’s registered healthy configuration. The scorer accepts a failure in any registered obligation. An import failure is recorded separately and prompts repair and replay. The report lists false alarms, unresolved alerts and other genuine findings separately. It also counts how many independent controls drew a false alarm and how many drew any alert. [Grading](review.py) · [Report](report.py)

## Audit or replay an existing collection

```sh
python3 scale/audit_archive.py runs/original-study new-cue-audit.json
python3 scale/replay.py runs/original-study runs/proof-replay --workers 3
```

An archived run can validate a repair against known inputs. An archived candidate qualifies for a new placement study only when it matches the registered location and passes the same evidence checks as every other candidate. Keep the original results and the replay in separate directories.

Every scaling run checks whether each Outer gateway permits IKE traffic between its designated Inner peers. RG-039.02 covers this obligation under MSC-PF-13. The registered design supplies the peer addresses. The snapshot supplies the Gray and Black interfaces, their MTUs, the forwarding rules in order, and the installed IPsec policies and associations. Lean checks UDP destination ports 500 and 4500 in both directions. An already established tunnel can still carry data after a rule starts blocking new negotiations. [Registered verification](verification.py) · [Lean requirement and proofs](../../../../TDN/Requirements/OuterGrayIkeAdmission.lean)

Lean first tries to prove that each forwarding rule list admits every modeled packet in the required group, up to the smaller interface MTU. If that proof fails, Lean evaluates a specific packet with a valid IKE header against the same rules. A denial counts when Lean establishes that the packet belongs to the group and the firewall drops it. A missing association or an inconclusive rule check is recorded separately. An interface observed to be down or absent is listed in the evidence. The attachment check tests the missing link. [Snapshot checks](../OuterPeerAdmissionChecks.lean) · [Interface and peer evidence](peer_admission.py)

To repeat the IKE check alone, use the forwarding records that the full benchmark imported and the registered healthy configuration for the case.

```sh
python3 -m scale.peer_admission Base healthy-route-variant-b \
  "$trial_directory/forwarding/evidence.json" "$new_output_directory"
```

## Dense topology and the seven hard faults

`profiles/scale/10xLevels-Dense.json` keeps the 213 devices and 20 levels of `10xLevels`. Each Red host has 512 active addresses. Each authorized Inner gateway pair has 64 tunnel services covering paired /29 subnets. These services create real installed routes, firewall permissions and IPsec state on the existing devices. `dense_runtime.py` installs, checks and restores that registered design; `twinet_large_files.patch` supplies streaming configuration installation for the large files.

The separate hard catalogue is in [`hard_design.py`](hard_design.py). Its seven faults are a missing remote Red route, a more specific Gray route pointing to the wrong device, an earlier deny shadowing an authorized IKE permit, a source accepted on the wrong interface, an unapproved Outer peer, a plaintext Gray-to-Red exception, and a path through a switch that omits the Gray Firewall. The hard controls contain harmless route aggregation and explicit denials for real unlike-level peers. Individual and concurrent faults use the same private placements.

Register a new hard study only after building the current native benchmark library and deploying the original healthy replicas. `hard_control.install(profile)` saves the prior routes and filters, installs the registered benign variations and checks their readback. The study directory saves its own complete profiles and source hashes.

```sh
python3 -m scale.native_runtime .runtime/native-benchmark-v4
python3 -m scale.hard_design runs/new-study/hard-seven
```

After installing the registered hard controls, run the capture controller once per topology. The capture controller waits for the matched healthy Lean checks before applying faults. Run the proof and Astra controllers separately so capture, proof checking and blind audits can progress independently. Repeating a command reuses completed, hash-checked records; it does not choose a new answer based on its score.

```sh
python3 -m scale.hard_panel capture runs/new-study/hard-seven --network Base
python3 -m scale.hard_panel capture runs/new-study/hard-seven --network 10xLevels
python3 -m scale.hard_panel capture runs/new-study/hard-seven --network 10xLevels-Dense
python3 -m scale.hard_panel tdn runs/new-study/hard-seven
python3 -m scale.hard_panel audit runs/new-study/hard-seven
```

The controller confirms each fault before and after snapshot collection. Restoration observations retry for up to two minutes while retaining every attempt. The accepted receipt identifies the successful restoration file and its hash. A failed restoration does not qualify a capture for a blind audit.

The expanded delivery check tests every registered same-offset Red address pair: four on Base, forty on 10xLevels, and 20,480 on Dense. [`AddressDeliveryChecks.lean`](../AddressDeliveryChecks.lean) replays shared action sequences against the snapshot's actual packet-processing decisions. [`IndexedDatapathReplay.lean`](../../../../TDN/Tools/IndexedDatapathReplay.lean) caches interface-specific route lists and proves that the indexed replay equals the ordinary replay.

The final observation format also sorts unordered interface and address inventories. Operationally ordered firewall rules and routing-policy entries retain their order. The snapshot query service caches up to eight immutable record selections, bounded to 128 MiB, and returns the same character pages as an uncached query. The protocol pins the transformation and query-service source hashes. All final conditions use the same versions; superseded audits remain archived separately.

Review each frozen diagnosis and repair through `experiment_results.record_review`, including exact quotations, the independent evidence and every additional finding. A concurrent Lean rejection is a network-level result; it does not yield a count of individually diagnosed coexisting faults. Generate the final report only when all requested checks and reviews have finished:

```sh
python3 -m scale.validate_dense_hard runs/new-study runs/new-study/validation-final.json
python3 -m scale.dense_hard_report runs/new-study /absolute/path/to/report.html
```

The report builder expects the first-stage records in `dense-existing-20` and the seven-fault records in `hard-seven`. The November 28–29 experiment also retains numbered implementation and measurement records in `evolution`, final snapshots, complete Astra request logs, repair proposals and per-program Lean timings. Routine runtime outputs remain excluded from Git.

The native convergence flag checks selected routes, filters, policies, interfaces and membership across its own collection passes. The separate processing supplement retains both passes without asserting that active associations remain identical. Keep the capture timestamps and selected-observation metadata when interpreting state that changes during collection. The independent fault confirmations establish that the registered configuration fault persists across the capture window.
