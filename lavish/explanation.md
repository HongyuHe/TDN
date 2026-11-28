# Understanding `ForwardingModel` and Core CSfC Requirements in TDN (v3.5)

This guide walks through five core pieces of the refactored TDN v3.5 formalization in plain networking terms—no Lean background required:

1. **`ForwardingModel`**: How it fits into the three-layer architecture (`NetworkSnapshot`, `ForwardingModel`, `SecurityArchitecture`), how packets move through it, and how snapshots relate to symbolic traces.
2. **`nested_layer_protection` (CSfC RG-007)**: How two-layer Inner/Outer encryption and decryption ordering are formalized and proved.
3. **`security_level_connectivity` (CSfC RG-008)**: What it specifies, what it depends on, and how it is proved (both when a deployment passes and when a deployment fails).
4. **`gray_firewall_path_coverage` (CSfC RG-013)** checks which Gray paths cross a firewall and which peers its access rules admit.
5. **`inner_tunnel_no_bypass` (CSfC RG-029)**: How inbound decryption guards and outbound boundary checks prove no Red data bypasses an Inner encryptor.

---

## Part 1: `ForwardingModel` — What It Does and Its Semantics

### 1.1 The Three-Layer Network Representation

In the refactored TDN v3.5 architecture, a network is cleanly separated into three layers:

1. **[`NetworkSnapshot`](../TDN/Models/NetworkSnapshot.lean#L87)** — the **concrete imported snapshot** (zero CSfC-specific concepts). It holds raw device and interface inventories ([`DeviceInventory`](../TDN/Models/NetworkSnapshot.lean#L5), [`InterfaceInventory`](../TDN/Models/NetworkSnapshot.lean#L11)), the single-source datapath tables (`processing : PacketProcessing.Inventory`), UDP/carrier bindings, services, management logs, authentication flags (`isCertificateAuthenticated`, `isPreSharedCAKAuthenticated`), and [`physicalLink`](../TDN/Models/NetworkSnapshot.lean#L91) (derived directly from `processing`).
2. **[`ForwardingModel`](../TDN/Models/ForwardingModel.lean#L195)** — the **domain-agnostic executable packet state machine + event logger**. It turns the static snapshot tables and crypto associations into a mathematical transition system so Lean can reason over *all* possible packets and paths—similar in spirit to Batfish or Header Space Analysis (HSA).
3. **[`SecurityArchitecture`](../TDN/Requirements/SecurityArchitecture.lean#L143)** (`snap : NetworkSnapshot`) — the **dependent security-policy layer** indexed directly into `snap`. It extends [`MscPolicy`](../TDN/Requirements/SecurityArchitecture.lean#L124) and decorates `snap`'s devices and interfaces with security zones (`.red`, `.gray`, `.black`, `.hostLocal`), Inner/Outer roles, `SecurityLevel`, `Tunnel`s, `RedNetworkIdentity`, and `AuthorityFacts`—with subtype proofs guaranteeing that stripping the security labels recovers `snap.devices` and `snap.interfaces` verbatim.

A concrete CSfC network pairs the snapshot and its architecture into [`MscNetwork`](../TDN/Requirements/SecurityArchitecture.lean#L164) (`{ snapshot, architecture }`), deriving [`MscNetwork.policies`](../TDN/Requirements/SecurityArchitecture.lean#L270) directly from `net.processing`.

A well-formed network names existing devices in its Red networks and tunnels. Its device, interface, and tunnel IDs each identify consistent records. The forwarding model must also execute the captured snapshot and respect the architecture labels. [`MscNetwork.WellFormed`](../TDN/Requirements/SecurityArchitecture.lean#L202) and [`ForwardingModel.AlignWith`](../TDN/Requirements/MscComplianceSchema.lean#L888).

- **Snapshot coverage** ties the model’s executable steps, initial packet sources, key material and setup history to the snapshot. [`model.CoversSnapshot`](../TDN/Models/ForwardingModel.lean#L523).
- **Architecture alignment** ties the model’s Red packet sources, MACsec associations and IPsec associations to the deployment’s zones and declared tunnels. [`net.architecture.AlignedWith model`](../TDN/Requirements/MscComplianceSchema.lean#L855).

### 1.2 Anatomy of `ForwardingModel`

[`ForwardingModel`](../TDN/Models/ForwardingModel.lean#L195) is a record with three logical parts:

1. **The abstract state machine (`lts`, `initial`, `events`)**
   - `lts : Cslib.LTS State Action` is a labeled transition system—a rule saying "from packet state `before`, taking `action` can step to state `after`." Multi-step paths are written [`ForwardsAlongTrace`](../TDN/Models/ForwardingModel.lean#L205).
   - `initial : State → Prop` defines which starting packet states are allowed (packets emitted by protected networks, management devices, or control-plane protocols).
   - `events : Action → List NetworkEvent` attaches observable audit events (`.inject`, `.encrypt`, `.decrypt`, `.transmit`, `.receive`, `.deliver`, etc.) to each step.

2. **The concrete datapath binding (`deviceDataPlane`, `sourceRecord`)**
   - [`DeviceExecutionBinding`](../TDN/Models/ForwardingModel.lean#L106) connects the abstract `State`/`Action` to the concrete multi-protocol datapath [`TunnelForwardingModel`](../TDN/Models/MultiProtocolForwarding.lean#L27) and translates numeric interface/key/domain IDs back into human-readable device, interface, tunnel, and network names.
   - `sourceRecord` records the original host transmission request and encoded datagram for each initial state.

3. **Pre-trace control-plane history (`history`, `macsecInstallationHistory`, `historicalKeyMaterial`)**
   - [`ObservedHistory`](../TDN/Models/ForwardingModel.lean#L146) is a concrete, causally ordered log of setup events that occurred *before* data-plane forwarding began (such as EAP-TLS authentication, CAK derivation, and MACsec SAK issuance/installation).

### 1.3 What a Packet State Looks Like

Under the hood, every state in `ForwardingModel` maps to a [`TunnelForwardingState`](../TDN/Models/MultiProtocolForwarding.lean#L84), representing **one packet in flight at one instant**:

| Field | Networking meaning |
| :--- | :--- |
| `isInitialEntry` | Boolean flag marking a freshly injected packet so `.inject` is emitted only once |
| `iface` | Numeric interface where the packet is currently located |
| `datapathStage` | Current stage in a Linux-like Netfilter/XFRM pipeline (`.received`, `.ingress`, `.routed`, `.filtered`, `.encapsulated`, `.egressReady`, `.localOutput`, `.outputRouted`, `.localInput`, `.delivered`, `.dropped`) |
| `frame` | The packet itself, modeled as a **stack of nested headers and crypto wrappers** (`.datagram` or `.ethernet` wrapped in `.ipsec`, `.carrier`, `.macsec`, or `.macsecPdu`), plus an immutable `payload` ID and `originDomain` |
| `ingressIface` | Ingress interface on the current device (used by Netfilter ACLs) |
| `authenticatedInboundPolicies` | List of inbound IPsec SPD policy IDs that successfully decrypted this packet |
| `conntrackState` | Linux Netfilter connection-tracking state (`"new"`, `"established"`, etc.) |

### 1.4 Forwarding Semantics: How a Packet Moves

Every legal step in `ForwardingModel` must satisfy [`DeviceExecutionBinding.AcceptedStep`](../TDN/Models/ForwardingModel.lean#L375), which combines the core transition rules in [`TunnelForwardingStep`](../TDN/Models/MultiProtocolForwarding.lean#L107) with three extra admission checks.

**Core pipeline ([`TunnelForwardingStep`](../TDN/Models/MultiProtocolForwarding.lean#L107)):**

1. **Ingress & decryption** (starting from `datapathStage = .received`)
   - `decryptMACsec` / `validateMACsec`: Moves a frame from a MACsec physical port to its logical port and pops the MACsec wrapper.
   - `decryptIPsec`: Matches an inbound IPsec SPD policy and installed SA, pops the `.ipsec` wrapper, records `policy.id` in `authenticatedInboundPolicies`, and moves to `.ingress`.
   - `bridge`: Switches an L2 frame to a bridged neighbor port (`.egressReady`).
   - `receive`: Enters the L3 IP stack directly (`.ingress`).

2. **L3 routing & ACL filtering**
   - `route` / `routeLocalOutput`: Selects the matching FIB route (`SelectedFibRoute`), decrements the packet's hop limit (`forwardedFrame`), and moves the packet to the egress interface (`.routed` or `.outputRouted`).
   - `forwardFilter` / `outputFilter` / `inputFilter`: Evaluates Netfilter ACL rules (`AclAllows`) against the visible header, `ingressIface`, `authenticatedInboundPolicies`, and `conntrackState`.

3. **Egress encryption & encapsulation** (from `.filtered` or `.egressReady`)
   - `encryptIPsec`: Matches an egress IPsec SPD policy + SA and pushes an `.ipsec` wrapper (`.encapsulated`), followed by `routeOuterPacket` to route the new outer ESP header (`.egressReady`).
   - `forwardWithoutEncap`: Moves straight to `.egressReady` when no egress IPsec SPD policy matches.
   - `encapsulate` / `decapsulate`: Pushes or pops an L2-over-L3 carrier tunnel header (e.g., VXLAN/GRE/L2TPv3).
   - `encryptMACsec` / `protectMACsec`: Moves a frame from a logical MACsec port to its physical port and pushes a `.macsec` (or `.macsecPdu`) wrapper.

4. **Wire hop, delivery, or drop**
   - `linkTransmit`: Crosses a `physicalLink` to the neighbor's interface, resetting `datapathStage` to `.received` and clearing `authenticatedInboundPolicies`.
   - `deliver` / `deliverEthernet`: Hands a plaintext packet to its destination security domain (`.delivered`).
   - `drop`: Terminates the packet at any point (`.dropped`).

**Extra guards in [`AcceptedStep`](../TDN/Models/ForwardingModel.lean#L375):**
- **Cryptographic key match**: `decryptIPsec`, `decryptMACsec`, and `validateMACsec` verify that sender and receiver actually share identical, valid key material—not just matching SPI/SCI labels.
- **L2 link admission**: [`LinkStepAdmitted`](../TDN/Models/MultiProtocolForwarding.lean#L273) enforces Ethernet framing and L2 link policies on wire hops, bridges, and MACsec ports.
- **TTL / hop-limit check**: [`HeaderStepAdmitted`](../TDN/Models/MultiProtocolForwarding.lean#L295) refuses to route a packet whose `hopLimit ≤ 1`.

**Two-way faithfulness:**
- [`Faithful`](../TDN/Models/ForwardingModel.lean#L403) ensures every transition in `model.lts` is either a real `AcceptedStep` emitting the exact [`RequiredEvents`](../TDN/Models/ForwardingModel.lean#L314) ([`SourceEvents`](../TDN/Models/ForwardingModel.lean#L300) `++` [`OperationEvents`](../TDN/Models/ForwardingModel.lean#L228)) or a silent no-op.
- [`DeviceStepCoverage`](../TDN/Models/ForwardingModel.lean#L415) ensures the reverse: every legal `AcceptedStep` must exist in `model.lts`, so no dangerous forwarding path can be hidden.

### 1.5 Traces: Snapshot vs. Symbolic Execution

A trace in `ForwardingModel` is a **hybrid**, formed by [`TraceEvents`](../TDN/Models/ForwardingModel.lean#L422):

```
TraceEvents actions  =  model.history.Events  ++  actions.flatMap model.events
```

- **Prefix (`model.history.Events`)**: Loaded from a snapshot/log of control-plane setup events that occurred before forwarding started.
- **Suffix (`actions.flatMap model.events`)**: **Not** loaded from pcaps or enumerated by running a simulator. Instead, [`StandardDataPlaneBridge.model`](../TDN/Requirements/StandardDataPlaneBridge.lean#L116) builds the state-machine rules from the static snapshot, and [`AllTraces`](../TDN/Models/ForwardingModel.lean#L447) quantifies universally over *every* valid starting packet `start` and *every* finite step sequence `actions`:

  > "For every `start` satisfying `model.initial` and every finite path `actions` from `start` to `finish`, `TraceEvents actions` satisfies `property`."

Each modeled run follows one packet through a fixed forwarding configuration. [`step_preserves_payload`](../TDN/Models/MultiProtocolForwarding.lean#L235) shows that a packet's `payload` and `originDomain` never change across hops, while headers and crypto wrappers are pushed and popped around it. Lean proves `AllTraces` properties by **induction on the length of `actions`** rather than enumerating paths.

---

## Part 2: `nested_layer_protection` (RG-007) — Formalization, Dependencies, and Proof

### 2.1 What `nested_layer_protection` Means in Plain English

In the CSfC Multi-Site Connectivity (MSC) Capability Package, **Requirement Group 7 (RG-007)** is the core **two-layer nested encryption** requirement:

1. **Two independent layers**: Every protected Red payload crossing an untrusted Black network must be wrapped in two independent encryption tunnels—an **Inner** tunnel and an **Outer** tunnel—using independent key contexts.
2. **Gray vs. Black protection**:
   - On a **Gray** interface, a protected Red payload carries exactly its declared **Inner** tunnel (`[innerTunnel]`) and must already have been Inner-encrypted.
   - On a **Black** interface, it carries **Outer wrapped around Inner** (`[outerTunnel, innerTunnel]`) on both transmit and receive. A Black transmission also requires an earlier Inner encryption followed by an Outer encryption.
3. **Reverse-order decryption before delivery**: If a protected Red payload crosses Black and is later delivered to a Red enclave, it must arrive as plaintext (`layers = []`) at the flow's intended `destinationNetwork`, and Outer decryption must have happened strictly **before** Inner decryption.
4. **Supporting architecture**: Required authentication services (CA / KGS) exist, and if Inner encryptors at different security levels share an Outer encryptor, a Gray firewall is present.

### 2.2 Top-Level Formalization

The whole-network requirement takes the snapshot’s architecture, a forwarding model, the allowed flows, a way to select the flow for each payload, and the relation that states which key contexts are independent. It pairs the snapshot with its labels as an [`MscNetwork`](../TDN/Requirements/SecurityArchitecture.lean#L164) and checks the conditions directly. [`nested_layer_protection`](../TDN/Requirements/MscNetworkRequirements.lean#L58).

<details>
<summary>Read the Lean definition</summary>

```lean
def nested_layer_protection {S A : Type} {snap : NetworkSnapshot} (arch : SecurityArchitecture snap)
    (model : ForwardingModel S A) (flows : List Flow) (flowOf : S → List A → S → PayloadId → Flow)
    (independentKeys : String → String → Prop) : Prop :=
  let net : MscNetwork := ⟨snap, arch⟩
  net.WellFormed ∧
  model.AlignWith net ∧ ArchitectureServices net ∧
  (∀ flow ∈ flows, flow.Valid net independentKeys) ∧
  (∀ start actions finish, model.initial start → model.ForwardsAlongTrace start actions finish →
    let events := model.TraceEvents actions
    let selectedFlow := flowOf start actions finish
    (∀ payload network, .inject payload network ∈ events →
      selectedFlow payload ∈ flows ∧ (selectedFlow payload).sourceNetwork = network) ∧
    (∀ earlier later payload iface layers trafficClass,
      events = earlier ++ [.transmit payload iface layers trafficClass] ++ later →
      model.ProtectedPayload net payload →
      ∀ interface ∈ net.interfaces, interface.id = iface →
      (interface.zone = .gray → selectedFlow payload ∈ flows ∧ layers = [(selectedFlow payload).innerTunnel] ∧
        .encrypt payload (selectedFlow payload).innerTunnel ∈ earlier) ∧
      (interface.zone = .black → selectedFlow payload ∈ flows ∧
        layers = [(selectedFlow payload).outerTunnel, (selectedFlow payload).innerTunnel] ∧
        Before earlier (.encrypt payload (selectedFlow payload).innerTunnel)
          (.encrypt payload (selectedFlow payload).outerTunnel))) ∧
    (∀ payload iface layers trafficClass, .receive payload iface layers trafficClass ∈ events →
      model.ProtectedPayload net payload →
      ∀ interface ∈ net.interfaces, interface.id = iface → interface.zone = .black →
      selectedFlow payload ∈ flows ∧
      layers = [(selectedFlow payload).outerTunnel, (selectedFlow payload).innerTunnel]) ∧
    ∀ earlier later payload network layers,
      events = earlier ++ [.deliver payload network layers] ++ later →
      .inject payload (selectedFlow payload).sourceNetwork ∈ earlier → CrossedBlack net earlier payload →
      selectedFlow payload ∈ flows ∧ network = (selectedFlow payload).destinationNetwork ∧ layers = [] ∧
      Before earlier (.decrypt payload (selectedFlow payload).outerTunnel)
        (.decrypt payload (selectedFlow payload).innerTunnel))
```

</details>

### 2.3 What the proof must establish

1. **[`net.WellFormed`](../TDN/Requirements/SecurityArchitecture.lean#L202) ∧ [`model.AlignWith net`](../TDN/Requirements/MscComplianceSchema.lean#L888)**: the inventory has valid architecture references and consistent identifiers, and `model` covers `net.snapshot` and aligns with `net.architecture`.
2. **[`ArchitectureServices net`](../TDN/Requirements/MscNetworkRequirements.lean#L47)**:
   - [`AuthenticationServices net`](../TDN/Requirements/MscNetworkRequirements.lean#L37): Every certificate-authenticated device has a `certificationAuthority` (`keyManagementCA`), and every pre-shared-CAK device has a `keyGenerationSolution` (`keyManagementGenerator`).
   - **Gray firewall separation**: Whenever two Inner encryptors at different security levels share the same Outer encryptor (`innerUsesOuter`), a `grayFirewall` exists in `net.devices`.
3. **[`Flow.Valid net`](../TDN/Requirements/MscNetworkRequirements.lean#L16)** for every `flow ∈ flows`: Each declared [`Flow`](../TDN/Requirements/MscNetworkRequirements.lean#L10) (`sourceNetwork`, `destinationNetwork`, `innerTunnel`, `outerTunnel`) references real Inner and Outer tunnels in `net.tunnels` with `independentKeys inner.keyContext outer.keyContext`, infrastructure endpoints across distinct sites, matching IPsec/MACsec device kinds, and site-aligned Inner/Outer endpoints.
4. **Four trace clauses** across *every* valid starting state `start` and *every* reachable path `ForwardsAlongTrace start actions finish` (with `events := model.TraceEvents actions` and `selectedFlow := flowOf start actions finish`):
   - **Injection** ([Injection clause](../TDN/Requirements/MscNetworkRequirements.lean#L68)): Whenever `.inject payload network ∈ events`, `selectedFlow payload` is in `flows` and its `sourceNetwork = network`.
   - **Gray & Black transmit** ([Transmit clause](../TDN/Requirements/MscNetworkRequirements.lean#L71)): For any protected Red payload transmitted on an inventoried interface:
     - If `interface.zone = .gray`: `layers = [innerTunnel]` and `.encrypt payload innerTunnel ∈ earlier`.
     - If `interface.zone = .black`: `layers = [outerTunnel, innerTunnel]` and `Before earlier (.encrypt payload innerTunnel) (.encrypt payload outerTunnel)`.
   - **Black receive** ([Black receive clause](../TDN/Requirements/MscNetworkRequirements.lean#L80)): For any protected Red payload received on a `.black` interface, `layers = [outerTunnel, innerTunnel]`.
   - **Cross-Black delivery** ([Delivery after a Black crossing](../TDN/Requirements/MscNetworkRequirements.lean#L86)): Whenever `.deliver payload network layers` occurs after `.inject` and [`CrossedBlack`](../TDN/Requirements/MscNetworkRequirements.lean#L53), `network = destinationNetwork`, `layers = []`, and `Before earlier (.decrypt payload outerTunnel) (.decrypt payload innerTunnel)`.

### 2.4 Dependency Map

- [`MscNetworkRequirements.lean`](../TDN/Requirements/MscNetworkRequirements.lean#L10): [`Flow`](../TDN/Requirements/MscNetworkRequirements.lean#L10), [`Flow.Valid`](../TDN/Requirements/MscNetworkRequirements.lean#L16), [`ArchitectureServices`](../TDN/Requirements/MscNetworkRequirements.lean#L47), [`CrossedBlack`](../TDN/Requirements/MscNetworkRequirements.lean#L53), [`nested_layer_protection`](../TDN/Requirements/MscNetworkRequirements.lean#L58)
- [`NestedFlowChecks.lean`](../TDN/Requirements/NestedFlowChecks.lean#L1): [`NestedFlowEventChecks`](../TDN/Requirements/NestedFlowChecks.lean#L7), [`NestedFlowChecks`](../TDN/Requirements/NestedFlowChecks.lean#L25), [`nested_flow_trace_events_checked`](../TDN/Requirements/NestedFlowChecks.lean#L67)
- [`DeliveredPayloadLayers.lean`](../TDN/Requirements/DeliveredPayloadLayers.lean#L1) + [`NestedProtectionEventOrder.lean`](../TDN/Requirements/NestedProtectionEventOrder.lean#L1): Stack-tracking lemmas ([`deployment_events_follow_delivery_layers`](../TDN/Requirements/DeliveredPayloadLayers.lean#L220), [`nested_tunnel_names_require_ordered_encryptions`](../TDN/Requirements/NestedProtectionEventOrder.lean#L34), [`events_before_black_transmit_deliver_after_outer_then_inner`](../TDN/Requirements/DeliveredPayloadLayers.lean#L253), [`events_before_black_receive_deliver_after_outer_then_inner`](../TDN/Requirements/DeliveredPayloadLayers.lean#L272))
- [`NestedLayerProtection.lean`](../TDN/Requirements/NestedLayerProtection.lean#L6): Main general theorem [`nested_layer_protection_from_local_checks`](../TDN/Requirements/NestedLayerProtection.lean#L6)
- Deployment proofs: Native IPsec ([`NestedProtection_BaselineSources.lean`](../TDN/Deployments/NestedProtection_BaselineSources.lean#L148)) and Hybrid Inner IPsec + Outer MACsec ([`NestedProtection_HybridIpsecMacsec.lean`](../TDN/Deployments/NestedProtection_HybridIpsecMacsec.lean#L75), [`SnapshotProof_NestedProtection.lean`](../TDN/Deployments/SnapshotProof_NestedProtection.lean#L8))

### 2.5 How It Is Proved — Step by Step

The general theorem [`nested_layer_protection_from_local_checks`](../TDN/Requirements/NestedLayerProtection.lean#L6) proves RG-007 for **any** network without mentioning concrete device names by combining **two independent proof pillars**:

1. **Pillar 1 — Per-hop event shapes (`NestedFlowChecks.lean`)**
   - [`NestedFlowEventChecks`](../TDN/Requirements/NestedFlowChecks.lean#L7) checks each individual event in isolation: `.inject` picks a valid flow, Gray `.transmit` carries `[innerTunnel]`, Black `.transmit`/`.receive` carries `[outerTunnel, innerTunnel]` (and marks `remoteDestination`), and `.deliver` lands at `destinationNetwork` with `layers = []`.
   - [`nested_flow_forwarding_events_checked`](../TDN/Requirements/NestedFlowChecks.lean#L38) lifts those single-step checks to all data-plane steps by induction on `ForwardsAlongTrace`, while [`history_events_satisfy_nested_flow_checks`](../TDN/Requirements/NestedFlowChecks.lean#L56) shows `SetupOnly` pre-trace history events vacuously satisfy them. Together, [`nested_flow_trace_events_checked`](../TDN/Requirements/NestedFlowChecks.lean#L67) covers the entire `TraceEvents`.

2. **Pillar 2 — Stack-machine ordering (`DeliveredPayloadLayers.lean` + `NestedProtectionEventOrder.lean`)**
   - Notice that Pillar 1 checks *what tunnel stack is on the wire*, not *which `.encrypt`/`.decrypt` happened first*. Pillar 2 derives temporal ordering purely from **stack discipline**.
   - [`deployment_events_follow_delivery_layers`](../TDN/Requirements/DeliveredPayloadLayers.lean#L220) proves that every trace starts from an empty tunnel stack `[]`, `.encrypt t` pushes `t` onto the top of the stack, and `.decrypt t` pops `t` from the top.
   - **Encryption order**: Because a stack starting at `[]` can only reach `[outer, inner]` by pushing `inner` before `outer`, [`nested_tunnel_names_require_ordered_encryptions`](../TDN/Requirements/NestedProtectionEventOrder.lean#L34) proves `Before earlier (.encrypt inner) (.encrypt outer)` automatically from the Black stack `[outer, inner]`.
   - **Decryption order**: Because a stack at `[outer, inner]` (when crossing Black) can only return to `[]` (at `.deliver`) by popping `outer` before `inner`, [`events_before_black_transmit_deliver_after_outer_then_inner`](../TDN/Requirements/DeliveredPayloadLayers.lean#L253) and [`events_before_black_receive_deliver_after_outer_then_inner`](../TDN/Requirements/DeliveredPayloadLayers.lean#L272) prove `Before earlier (.decrypt outer) (.decrypt inner)` automatically.

3. **Concrete deployment applications**
   - **Native IPsec (Inner IPsec + Outer IPsec)**: [`snapshot_rg007_ipsec_nested_layer_protection`](../TDN/Deployments/NestedProtection_BaselineSources.lean#L148) discharges `NestedFlowChecks` over the 4-network baseline snapshot using `IPsecFlowInvariant` and an explicit `independentKeys` hypothesis (while [`NestedProtection_BaselineSampleTrace.lean#L21`](../TDN/Deployments/NestedProtection_BaselineSampleTrace.lean#L21) shows that dropping key independence makes `nested_layer_protection` provably false).
   - **Hybrid IPsec + MACsec (Inner IPsec + Outer MACsec)**: [`snapshot_rg007_hybrid_ipsec_macsec_nested_layer_protection`](../TDN/Deployments/NestedProtection_HybridIpsecMacsec.lean#L75) applies the exact same general theorem to a mixed IPsec/MACsec deployment (also packaged in [`SnapshotProof_NestedProtection.lean#L8`](../TDN/Deployments/SnapshotProof_NestedProtection.lean#L8)).

---

## Part 3: `security_level_connectivity` (RG-008) — Formalization, Dependencies, and Proof

### 3.1 What `security_level_connectivity` Means in Plain English

In the CSfC Multi-Site Connectivity (MSC) Capability Package, **Requirement Group 8 (RG-008)** governs which Red enclaves are allowed to communicate and how they are isolated by security level:

1. **Dedicated Inner encryptors**: Every Red enclave has at least one Inner encryptor, and two different Red enclaves never share an Inner encryptor.
2. **Same-level alignment**: Every Inner encryptor carries the same `SecurityLevel` (classification, compartments, dissemination, other controls) as its Red enclave, and every authenticated/established Inner-to-Inner peer pair shares the same security level.
3. **No cross-level leaks (safety)**: If a packet is injected from Red enclave A and eventually delivered to Red enclave B, then A and B **must have the exact same security level**.
4. **Required same-level connectivity actually works (liveness)**: Every required same-level pair (A, B) actually has a working end-to-end forwarding path from injection at A to plaintext delivery at B.
5. **Closed solution references**: If this MSC solution references other conforming MSC solutions, those referenced solutions also satisfy all of their applicable CSfC duties.
6. **No "unclassified" loophole**: If any unclassified Red network is included inside the MSC solution, it is *not* exempt from CSfC—it must satisfy **all 76 requirement groups** (e.g., physical separation of Inner and Outer encryptors).

### 3.2 Top-Level Formalization

The top-level definition lives in [`security_level_connectivity`](../TDN/Requirements/MscRequirements.lean#L6):

```lean
def security_level_connectivity {S A : Type} (context : ComplianceContext S A) : Prop :=
  red_network_connectivity context.deployment context.model
    context.authenticatedInnerPairs context.establishedInnerTunnels context.requiredConnectivity
    context.includedUnclassified ∧
  (∃ contexts, context ∈ contexts ∧ ReferencesClosed contexts) ∧
  ∀ network ∈ context.includedUnclassified, context.AllApplicableDuties (.enclaveNetwork network)
```

In Lean, `Prop` just means "a true/false mathematical statement," and `∧` means "AND." So `security_level_connectivity context` is true if and only if **three things hold simultaneously**:

1. The forwarding model preserves the security level between injection and delivery, and each required pair has a delivery path. The same condition also checks device assignments and tunnel peers. [`red_network_connectivity`](../TDN/Requirements/MscNetworkRequirements.lean#L92).
2. [`ReferencesClosed`](../TDN/Requirements/CsfcRoleObligations.lean#L424): There is a roster of compliance contexts containing `context` such that each MSC solution referenced by any roster member is also in the roster and satisfies `AllApplicableDuties (.entireSolution solution)`.
3. [`AllApplicableDuties`](../TDN/Requirements/CsfcRoleObligations.lean#L418) for `includedUnclassified`: Every unclassified enclave included in the solution satisfies every applicable CSfC requirement group (`Fin 76` = groups 1 through 76).

### 3.3 Unpacking `red_network_connectivity` Bit by Bit

The network part of RG-008 takes the labeled network, its forwarding model and four lists of evidence. The obligations below group the inventory and model consistency checks together. [`red_network_connectivity`](../TDN/Requirements/MscNetworkRequirements.lean#L92).

1. [`net.WellFormed`](../TDN/Requirements/SecurityArchitecture.lean#L202) ∧ [`model.AlignWith net`](../TDN/Requirements/MscComplianceSchema.lean#L888): the inventory has valid architecture references and consistent identifiers, and `model` covers `net.snapshot` and aligns with `net.architecture`.
2. [`DedicatedInnerAssignments net.networks`](../TDN/Requirements/TwoLayerOverlayArchitecture.lean#L20): Every Red network has a non-empty set of `innerComponents`, and any two distinct Red networks have **disjoint** `innerComponents` (no shared Inner encryptor).
3. **Inner encryptor level matches its Red network** ([Level of each Inner device](../TDN/Requirements/MscNetworkRequirements.lean#L98)): For every Red network and every `inner ∈ network.innerComponents`, there is a device in `net.devices` with `layer = some .inner` and `device.level = network.level`.
4. **Peer pairs match levels** ([Levels of authenticated peers](../TDN/Requirements/MscNetworkRequirements.lean#L101)): For every `(first, second)` in `authenticatedInnerPairs ++ establishedInnerTunnels`, both devices exist in `net.devices`, both have `layer = some .inner`, and `first.level = second.level`.
5. **No cross-level delivery — safety (`AllTraces`)** ([Delivery at the same level](../TDN/Requirements/MscNetworkRequirements.lean#L105)): Across *all* valid starting packets and *all* reachable forwarding traces, whenever `.inject payload source` appears `Before` `.deliver payload destination layers`, both `source` and `destination` exist in `net.networks` and `first.level = second.level`.
6. **Required pairs actually connect — liveness** ([Forwarding for each required pair](../TDN/Requirements/MscNetworkRequirements.lean#L109)): For every `(src, dst) ∈ requiredConnectivity`, there **exists** a valid starting packet `start`, a finite step sequence `actions`, an end state `finish`, and a `payload` such that `ForwardsAlongTrace start actions finish` and `.inject payload src` happens `Before` `.deliver payload dst []` (plaintext delivery, zero remaining encryption layers).
7. **Unclassified list is accurate** ([Unclassified network records](../TDN/Requirements/MscNetworkRequirements.lean#L112)): Every network ID listed in `includedUnclassified` actually belongs to `net.networks` with `classification = "unclassified"`.

### 3.4 Dependency Map

- [`NetworkSnapshot.lean`](../TDN/Models/NetworkSnapshot.lean#L1): [`DeviceInventory`](../TDN/Models/NetworkSnapshot.lean#L5), [`InterfaceInventory`](../TDN/Models/NetworkSnapshot.lean#L11), [`NetworkSnapshot`](../TDN/Models/NetworkSnapshot.lean#L87), [`physicalLink`](../TDN/Models/NetworkSnapshot.lean#L91)
- [`MultiProtocolForwarding.lean`](../TDN/Models/MultiProtocolForwarding.lean#L1) + [`ForwardingModel.lean`](../TDN/Models/ForwardingModel.lean#L1): [`TunnelForwardingModel`](../TDN/Models/MultiProtocolForwarding.lean#L27), [`TunnelForwardingState`](../TDN/Models/MultiProtocolForwarding.lean#L84), [`TunnelForwardingStep`](../TDN/Models/MultiProtocolForwarding.lean#L107), [`ForwardingModel`](../TDN/Models/ForwardingModel.lean#L195), [`TraceEvents`](../TDN/Models/ForwardingModel.lean#L422), [`AllTraces`](../TDN/Models/ForwardingModel.lean#L447), [`CoversSnapshot`](../TDN/Models/ForwardingModel.lean#L523)
- [`TwoLayerOverlayArchitecture.lean`](../TDN/Requirements/TwoLayerOverlayArchitecture.lean#L1): [`SecurityLevel`](../TDN/Requirements/TwoLayerOverlayArchitecture.lean#L6), [`RedNetworkIdentity`](../TDN/Requirements/TwoLayerOverlayArchitecture.lean#L13), [`DedicatedInnerAssignments`](../TDN/Requirements/TwoLayerOverlayArchitecture.lean#L20)
- [`SecurityArchitecture.lean`](../TDN/Requirements/SecurityArchitecture.lean#L1): [`SecurityArchitecture`](../TDN/Requirements/SecurityArchitecture.lean#L143), [`MscNetwork`](../TDN/Requirements/SecurityArchitecture.lean#L164), [`MscNetwork.WellFormed`](../TDN/Requirements/SecurityArchitecture.lean#L202)
- [`MscComplianceSchema.lean`](../TDN/Requirements/MscComplianceSchema.lean#L1): [`SecurityArchitecture.AlignedWith`](../TDN/Requirements/MscComplianceSchema.lean#L855), [`ForwardingModel.AlignWith`](../TDN/Requirements/MscComplianceSchema.lean#L888)
- [`MscNetworkRequirements.lean`](../TDN/Requirements/MscNetworkRequirements.lean#L92): [`red_network_connectivity`](../TDN/Requirements/MscNetworkRequirements.lean#L92)
- [`CsfcRoleObligations.lean`](../TDN/Requirements/CsfcRoleObligations.lean#L1): [`ComplianceContext`](../TDN/Requirements/CsfcRoleObligations.lean#L6), [`VerificationScope`](../TDN/Requirements/CsfcRoleObligations.lean#L75), [`RequirementGroupSpec`](../TDN/Requirements/CsfcRoleObligations.lean#L150) (group 8 uses `red_network_connectivity` for a solution or enclave and `ComponentConnectivity` for an individual device), [`AllApplicableDuties`](../TDN/Requirements/CsfcRoleObligations.lean#L418), [`ReferencesClosed`](../TDN/Requirements/CsfcRoleObligations.lean#L424)
- [`MscRequirements.lean`](../TDN/Requirements/MscRequirements.lean#L6): [`security_level_connectivity`](../TDN/Requirements/MscRequirements.lean#L6)
- [`SecurityLevelConnectivity.lean`](../TDN/Requirements/SecurityLevelConnectivity.lean#L1): Generic proof theorems ([`ConnectivityEvent`](../TDN/Requirements/SecurityLevelConnectivity.lean#L7), [`forwarding_events_preserve_level`](../TDN/Requirements/SecurityLevelConnectivity.lean#L70), [`red_network_connectivity_from_forwarding`](../TDN/Requirements/SecurityLevelConnectivity.lean#L120), [`security_level_connectivity_from_forwarding`](../TDN/Requirements/SecurityLevelConnectivity.lean#L145), [`cohosted_encryptors_violate_unclassified_duty`](../TDN/Requirements/SecurityLevelConnectivity.lean#L219))
- Deployment proofs: [`SecurityLevelConnectivity_Baseline.lean`](../TDN/Deployments/SecurityLevelConnectivity_Baseline.lean#L1) + [`SecurityLevelConnectivity_BaselinePaths.lean`](../TDN/Deployments/SecurityLevelConnectivity_BaselinePaths.lean#L1) (proved **true**), and [`SecurityLevelConnectivity_Shared.lean`](../TDN/Deployments/SecurityLevelConnectivity_Shared.lean#L1) (proved **false**)

### 3.5 How It Is Proved — Step by Step

The proof is split cleanly into **three layers**: a generic reusable theorem library, a positive snapshot proof, and a negative snapshot proof.

#### Layer A: The Generic Proof ([`SecurityLevelConnectivity.lean`](../TDN/Requirements/SecurityLevelConnectivity.lean#L1))

The hardest part of `security_level_connectivity` is obligation #5: proving that *no matter how long a packet travels or what payload it carries*, it can never be injected in one security level and delivered in another.

1. **Compress the trace property into a single-event check ([`ConnectivityEvent`](../TDN/Requirements/SecurityLevelConnectivity.lean#L7))**
   Instead of reasoning about whole traces at once, the proof defines a simple predicate on a single `NetworkEvent` given the packet's true origin network `source`:
   - If the event is `.inject _ name`: require `name = source`.
   - If the event is `.deliver _ destination _`: require that `source` and `destination` both exist in `networks` and have the **same `SecurityLevel`**.
   - For any other event (`.encrypt`, `.decrypt`, `.transmit`, `.receive`, etc.): automatically `True`.

2. **Prove that one hop only emits good events**
   - [`source_events_identify_network`](../TDN/Requirements/SecurityLevelConnectivity.lean#L14): When a protected-network packet is first injected (`isInitialEntry = true`, `.protectedNetwork source`), the `.inject` event's network name matches `binding.origin` (`source`).
   - [`ipsec_delivery_events_preserve_level`](../TDN/Requirements/SecurityLevelConnectivity.lean#L40): When a step executes `.deliver` or `.deliverEthernet`, the packet's flow invariant ([`IPsecFlowInvariant`](../TDN/Requirements/IpsecFlowTunnelNames.lean#L82)) guarantees the packet is sitting on either its source side or its destination side, and the `ends` hypothesis confirms that interface's security domain has the same `SecurityLevel` as `source`.
   - [`checked_ipsec_step_events`](../TDN/Requirements/SecurityLevelConnectivity.lean#L195): Glues `SourceEvents` and `OperationEvents` together for any single `StandardDataPlaneBridge` step.

3. **Lift single-hop safety to *all* traces by induction ([`forwarding_events_preserve_level`](../TDN/Requirements/SecurityLevelConnectivity.lean#L70))**
   Given an invariant that holds on every `model.initial` state and is preserved by every `model.lts` step while keeping `source` unchanged:
   - **Data-plane induction (`induction run`)**:
     - *Base case (`refl`, 0 hops)*: Empty event list—vacuously satisfies `ConnectivityEvent`.
     - *Inductive step (`stepL`, 1 hop + rest of trace)*: The first hop emits only `ConnectivityEvent`-valid events and keeps `source after = source before`, and the inductive hypothesis covers the remaining hops.
   - **Pre-trace history check**: Using `model.history.Valid`, every event in `model.history.Events` is `SetupOnly` (EAP-TLS, SAK, etc.), so it can never be `.inject` or `.deliver` and therefore vacuously satisfies `ConnectivityEvent`.
   - **Conclusion**: Since *every* event in `TraceEvents actions` satisfies `ConnectivityEvent networks (source start)`, seeing `.inject payload first` forces `first = source start`, and seeing `.deliver payload last layers` forces `first.level = last.level`.

4. **Assemble the full theorem ([`security_level_connectivity_from_forwarding`](../TDN/Requirements/SecurityLevelConnectivity.lean#L145))**
   - Calls [`red_network_connectivity_from_forwarding`](../TDN/Requirements/SecurityLevelConnectivity.lean#L120) to package all 7 obligations of `red_network_connectivity`.
   - Proves `ReferencesClosed` from the finite `roster` and `references` list.
   - An included unclassified enclave must satisfy its applicable duties. When the catalog reaches group 8 for that enclave, the proof reuses `completeConnectivity`. For the other groups it uses the duties supplied with the enclave. [Group 8 in the catalog](../TDN/Requirements/CsfcRoleObligations.lean#L177) and [the proof’s group 8 case](../TDN/Requirements/SecurityLevelConnectivity.lean#L189).

#### Layer B: Proving a Passing Snapshot ([`SecurityLevelConnectivity_Baseline.lean`](../TDN/Deployments/SecurityLevelConnectivity_Baseline.lean#L1))

In [`SecurityLevelConnectivity_Baseline.lean`](../TDN/Deployments/SecurityLevelConnectivity_Baseline.lean#L1) and [`SecurityLevelConnectivity_BaselinePaths.lean`](../TDN/Deployments/SecurityLevelConnectivity_BaselinePaths.lean#L1):

1. **Load snapshot evidence**: `load_network_records` imports `data/evidence/securityLevelConnectivity/Baseline.json` (Red label assignments, established IKE/IPsec child SAs, required peer pairs, concrete delivery plans, and observed probe results).
2. **Check finite inventories automatically (`native_decide`)**:
   - [`checked_dedicated_networks`](../TDN/Deployments/SecurityLevelConnectivity_BaselinePaths.lean#L35): Verifies `DedicatedInnerAssignments` and that every Inner encryptor's level matches its Red enclave.
   - [`checked_peer_inventory`](../TDN/Deployments/SecurityLevelConnectivity_BaselinePaths.lean#L25): Verifies every authenticated/established Inner peer pair shares the same security level.
   - [`intended_pairs_and_observed_probe_matrix`](../TDN/Deployments/SecurityLevelConnectivity_Baseline.lean#L27): Verifies the observed ping/probe matrix agrees with `requiredPairs`.
3. **Prove safety ([`per_step_network_labels`](../TDN/Deployments/SecurityLevelConnectivity_Baseline.lean#L38))**:
   - Reuses `NestedProtection_Baseline.ForwardingInvariant` from the RG-007 proof as the step invariant.
   - Calls [`checked_ipsec_step_events`](../TDN/Requirements/SecurityLevelConnectivity.lean#L195) to show every legal forwarding step preserves the source network label and only delivers to same-level domains.
4. **Prove liveness ([`required_pairs_have_forwarding_traces`](../TDN/Deployments/SecurityLevelConnectivity_BaselinePaths.lean#L53))**:
   - For each `(src, dst) ∈ requiredPairs`, looks up its recorded `DeliveryPlan` (`delivery.moves`), runs `delivery_path_reaches` to turn those concrete moves into an actual `ForwardsAlongTrace` witness in `ForwardingModel`, and confirms `.inject payload src` precedes `.deliver payload dst []`.
5. **Discharge `ReferencesClosed` and `includedUnclassified` ([`snapshot_rg008_baseline_security_level_connectivity`](../TDN/Deployments/SecurityLevelConnectivity_Baseline.lean#L83))**:
   - [`standalone_roster`](../TDN/Deployments/SecurityLevelConnectivity_Baseline.lean#L17) shows `referencedConformingSolutions = []`, so `ReferencesClosed` holds for the singleton roster `[current]`.
   - `unclassifiedNetworkIds redNetworks = []` (no unclassified enclave is included in `Baseline`), so the unclassified-duty check is vacuously satisfied.

#### Layer C: Proving a Failing Snapshot ([`SecurityLevelConnectivity_Shared.lean`](../TDN/Deployments/SecurityLevelConnectivity_Shared.lean#L1))

[`SecurityLevelConnectivity_Shared.lean`](../TDN/Deployments/SecurityLevelConnectivity_Shared.lean#L1) illustrates why the top-level `security_level_connectivity` checks more than just packet isolation:

1. **Packet isolation and connectivity actually PASS**:
   - [`snapshot_rg008_shared_scoped_connectivity`](../TDN/Deployments/SecurityLevelConnectivity_Shared.lean#L82) proves `red_network_connectivity` for the shared deployment. Every modeled delivery preserves its security level, and all required pairs have a forwarding path.
   - [`snapshot_rg008_shared_references_closed`](../TDN/Deployments/SecurityLevelConnectivity_Shared.lean#L90) proves `ReferencesClosed` holds.
2. **Yet `security_level_connectivity` is PROVED FALSE (`¬ security_level_connectivity`)**:
   - `Shared` includes an **unclassified** Red enclave (`"V31F_I_A4/red-network"`), so obligation #3 of `security_level_connectivity` forces all 76 CSfC requirement groups to apply—including **Group 5 (`PhysicalRoleSeparation`)**, which forbids co-hosting an Inner encryptor and an Outer encryptor on the same physical device.
   - In `Shared.json`, Inner encryptor `V31F_I_A4` and Outer encryptor `V31F_O_A1` share the same physical host (`container-shared-kernel`).
   - [`snapshot_rg008_shared_physical_separation_failure`](../TDN/Deployments/SecurityLevelConnectivity_Shared.lean#L100) feeds that co-hosted pair into the generic refutation theorem [`cohosted_encryptors_violate_unclassified_duty`](../TDN/Requirements/SecurityLevelConnectivity.lean#L219), which derives a contradiction from Group 5 (`checked (4 : Fin 76)`, zero-indexed) and proves **`¬ security_level_connectivity`**.

---

## Part 4: `gray_firewall_path_coverage` (RG-013) — Static Graph Waypointing & ACL Filtering

### 4.1 What Gray firewall placement requires

RG-013 checks a declared graph of Gray links together with the deployment’s labeled device records and interface access rules. A path crosses a firewall when at least one device on that path is a Gray firewall. [`GrayTopology`](../TDN/Requirements/MscNetworkRequirements.lean#L117).

1. **Gray firewall separates different security levels**: Any Gray-network path between two Inner encryptors at *different* security levels—or between a Gray management/CA/revocation service and an Inner encryptor at a different level—**must pass through a Gray firewall** (waypointing).
2. **Management lives at the highest level**: Gray management nodes (workstations and local CAs) operate at `topology.highest`, which dominates every Inner encryptor's level; Gray firewalls block management traffic to any lower-level Inner encryptor.
3. **Strict same-level peer filtering**: Both Gray firewalls and Outer encryptors enforce complete Gray-interface ACLs (`PolicyCoverage`) that permit Inner-to-Inner traffic **only** between intended same-level peers (`SameLevelInner`).
4. **Physical protection & real placement**: Every Gray firewall is physically protected as classified (`authority.protectsAsClassified`) and actually sits on a Gray path connecting an Inner encryptor to an Outer encryptor.

### 4.2 Where the graph, roles and access rules come from

The deployment supplies four graph inputs. It gives the Gray edges to check, identifies local certificate authorities, names the highest security level, and defines which levels dominate others. Lean reads each device’s role and level from the labeled inventory. [`GrayTopology`](../TDN/Requirements/MscNetworkRequirements.lean#L117) and [`gray_firewall_path_coverage`](../TDN/Requirements/MscNetworkRequirements.lean#L137).

1. **Inventory and roles.** Device, interface and tunnel IDs must be consistent. Each IP or MAC address must belong to a single device. The level lookup returns the recorded device level when the ID is present and `none` when it is absent. [`net.WellFormed`](../TDN/Requirements/SecurityArchitecture.lean#L202), [`AddressInventoryWellFormed`](../TDN/Requirements/MscComplianceSchema.lean#L382) and [`deviceLevel?`](../TDN/Requirements/MscComplianceSchema.lean#L70).
2. **Gray management and services.** A Gray management workstation is a recorded workstation with a Gray interface marked for management. A local certificate authority must be a recorded CA with a Gray interface. Gray revocation services also participate in the service-to-Inner path check. [`grayWorkstation`](../TDN/Requirements/MscComplianceSchema.lean#L63), [`GrayService`](../TDN/Requirements/MscComplianceSchema.lean#L67) and [`GrayManagement`](../TDN/Requirements/MscNetworkRequirements.lean#L123).
3. **Paths between levels.** Every path between different-level Inner encryptors must cross a Gray firewall. The same rule protects paths from management to Inner encryptors below the highest level. Management devices must operate at the highest level, which must dominate every Inner level. Each Gray firewall must filter intended peers and receive the specified physical protection. [`graph_gray_firewall_waypointing`](../TDN/Requirements/MscFirewallWaypointingTheorems.lean#L90) and [`FiltersIntendedPeers`](../TDN/Requirements/MscNetworkRequirements.lean#L131).
4. **Other paths and access rules.** The specification checks paths from Gray services to different-level Inner devices, peer filtering on Outer encryptors, and both directions of management traffic at Gray firewalls. Every Gray firewall needs a path from an Inner device and a path onward to an Outer device. [Service paths, access rules and placement](../TDN/Requirements/MscNetworkRequirements.lean#L147).

### 4.3 How It Is Proved

The general proof combines three kinds of evidence. [`gray_firewall_path_coverage_from_edge_inventory_and_rule_atoms`](../TDN/Requirements/VerifiedGrayFirewallWaypointing.lean#L128).

1. **Waypointing via a local edge invariant ([`waypointing_of_edge_invariant`](../TDN/Models/Waypointing.lean#L24) + [`gray_firewall_paths_from_local_separation`](../TDN/Requirements/MscFirewallWaypointingTheorems.lean#L105))**:
   - The deployment enumerates the edges in its declared Gray graph. For each edge whose endpoints are both outside the Gray firewall, `edgeChecks` requires both inventory lookups to return the same level.
   - Along a path that avoids Gray firewalls, every adjacent pair therefore has the same level. A path between two recorded devices at different levels must cross a firewall. Adding a direct edge between the low and high Inner devices makes the edge check fail. [`direct_cross_level_bypass_fails_local_edge_check`](../TDN/Deployments/SnapshotProof_GrayFirewall.lean#L201).
2. **ACL peer & management filtering from rule atoms**:
   - The proof checks the applicable Gray firewall and Outer interface programs against a list of allowed endpoint pairs. It ties each pair to recorded endpoint addresses. The pair must satisfy the same-level rule for Inner peers and the restriction on lower-level management traffic. [`GrayEndpointRelation`](../TDN/Requirements/VerifiedGrayFirewallWaypointing.lean#L12), [`bound_gray_endpoint_rules_filter_inner_peers`](../TDN/Requirements/VerifiedGrayFirewallWaypointing.lean#L21) and [`bound_gray_endpoint_rules_reject_lower_management`](../TDN/Requirements/VerifiedGrayFirewallWaypointing.lean#L57).
3. **Firewall placement witnesses ([`GrayPathWitness`](../TDN/Requirements/VerifiedGrayFirewallWaypointing.lean#L88))**:
   - For each Gray firewall, a concrete checked node chain (`toFirewall` from an Inner and `fromFirewall` to an Outer) witnesses `ReachableByLinks`.
4. **Deployment applications.** One model contains a management workstation and Inner devices at two levels. The other has a chain with no management device. Both use the same general proof. [`complete_model_rg013`](../TDN/Deployments/SnapshotProof_GrayFirewall.lean#L84) and [`management_free_chain_model_rg013`](../TDN/Deployments/SnapshotProof_GrayFirewallReuse.lean#L59).

---

## Part 5: `inner_tunnel_no_bypass` (RG-029) — Preventing Encryption & Decryption Bypass

### 5.1 What `inner_tunnel_no_bypass` Means in Plain English

**Requirement Group 29 (RG-029)** ensures that **no non-control data can slip across an Inner encryptor unencrypted on the way out or undecrypted on the way in**:

1. **Outbound crossing (Red → non-Red)**: If a non-control packet enters an Inner encryptor on a `.red` interface (`InternalZone .inner`) and leaves that same device on a non-`.red` interface, it **must** have been `.encrypt`ed with an Inner tunnel owned by that device in between, and must carry that tunnel in `sentLayers`.
2. **Inbound crossing (Gray → Red)**: If a non-control packet arrives at an Inner encryptor on a `.gray` interface (`ExternalZone .inner`) and leaves that device toward `.red`, it **must** have arrived with an Inner tunnel in `receivedLayers` and been `.decrypt`ed by that device in between.
3. **No unencrypted external transmit**: Any non-control packet transmitted out of an Inner encryptor's `.gray` interface must carry an Inner tunnel from that device and have been `.encrypt`ed earlier.
4. **Component configuration**: Every Inner encryptor is covered in `components`, uses ESP tunnel mode + associated IP tunnel when IPsec, and honors optional inbound/outbound MAC policy objectives.

### 5.2 Formalization

RG-029 checks the whole deployment by default. A catalog query for one device supplies its ID as `deviceScope`. The selector limits which component configuration records must satisfy the requirement. The forwarding condition still applies to every modeled trace. [`inner_tunnel_no_bypass`](../TDN/Requirements/MscNetworkRequirements.lean#L207) and [`VerificationScope.deviceScope`](../TDN/Requirements/CsfcRoleObligations.lean#L115).

- [`net.WellFormed`](../TDN/Requirements/SecurityArchitecture.lean#L202)
- [`ComponentConfigurationCoverage net .inner components`](../TDN/Requirements/MscNetworkRequirements.lean#L200) + IPsec/MAC parameter checks
- [`LayerNoBypass net model .inner`](../TDN/Requirements/MscNetworkRequirements.lean#L196), defined as `model.AlignWith net ∧ model.AllTraces (TraceNoBypass net model.GenuineControl .inner)`—where [`TraceNoBypass`](../TDN/Requirements/MscNetworkRequirements.lean#L173) formalizes the three outbound/inbound/external-transmit clauses above (and is reused symmetrically for Outer encryptors in RG-030 by swapping [`InternalZone`](../TDN/Requirements/MscNetworkRequirements.lean#L165) / [`ExternalZone`](../TDN/Requirements/MscNetworkRequirements.lean#L169)).

### 5.3 How It Is Proved

The general theorem [`inner_tunnel_no_bypass_from_outbound_and_inbound_checks`](../TDN/Requirements/LayerOutboundEventChecks.lean#L111) proves RG-029 by combining **two automata over the trace** inside [`layer_events_have_no_bypass_with_inbound_guard`](../TDN/Requirements/LayerOutboundEventChecks.lean#L28):

1. **Outbound no-bypass via per-hop shapes + tunnel-stack tracking**:
   - [`LayerOutboundLocalChecks`](../TDN/Requirements/LayerOutboundEventChecks.lean#L80) proves by induction ([`forwarding_has_outbound_boundary_shapes`](../TDN/Requirements/LayerOutboundEventChecks.lean#L88)) that every non-control packet entering an Inner device on `.red` has no Inner tunnel layer yet, while every non-control packet leaving on a non-`.red` interface carries an Inner tunnel layer from that device ([`LayerOutboundEventShape`](../TDN/Requirements/LayerOutboundEventChecks.lean#L7)).
   - Because [`deployment_events_follow_layers`](../TDN/Requirements/DeviceProtectionLayerEvents.lean#L156) tracks the tunnel stack across hops, transitioning from "tunnel absent on `.red`" to "tunnel present on egress" mathematically forces an `.encrypt` event in between (`event_layers_addition_has_encrypt`).
2. **Inbound no-bypass via the inbound protection guard**:
   - [`DeviceInboundGuardChecks`](../TDN/Requirements/DeviceInboundProtectionGuard.lean#L13) and [`deployment_events_follow_inbound_guard`](../TDN/Requirements/DeviceInboundProtectionGuard.lean#L108) run a small guard state machine that arms a `PendingInboundProtection` flag whenever a non-control packet arrives on an Inner device's `.gray` (`ExternalZone`) interface, and only clears that flag when the device executes `.decrypt` on a matching Inner tunnel—proving no packet can exit to `.red` without decrypting first (`external_receive_before_transmit_has_decrypt`).
3. **Concrete deployment proofs**:
   - **IPsec Inner**: [`snapshot_rg029_ipsec_inner_tunnel_no_bypass`](../TDN/Deployments/InnerTunnelNoBypass_Ipsec.lean#L94)
   - **MACsec Inner**: [`snapshot_rg029_macsec_inner_tunnel_no_bypass`](../TDN/Deployments/InnerTunnelNoBypass_Macsec.lean#L129)
   - **Missing MAC policy.** An enabled MAC objective makes the corresponding policy mandatory. The IPsec examples prove that a missing outbound or inbound policy violates RG-029. [`snapshot_rg029_outbound_mac_objective_rejects_missing_policy`](../TDN/Deployments/InnerTunnelNoBypass_BlockedTrafficTests.lean#L113) and [`snapshot_rg029_inbound_mac_objective_rejects_missing_policy`](../TDN/Deployments/InnerTunnelNoBypass_BlockedTrafficTests.lean#L122).

---

### Quick Lean Cheat Sheet (for Symbols Used Above)

- **`Prop`**: A logical statement (can be proved true or false, unlike `Bool` which computes `true`/`false`).
- **`∀ x, P x`** ("for all `x`, `P x` holds"): Universal quantification—used for safety properties like `AllTraces`.
- **`∃ x, P x`** ("there exists an `x` such that `P x` holds"): Existential quantification—used for liveness/reachability witnesses like `requiredConnectivity`.
- **`∧` / `∨` / `¬` / `→`**: Logical AND / OR / NOT / IMPLIES.
- **`Fin 76`**: A natural number guaranteed to be between `0` and `75` (so `group.val + 1` represents CSfC Requirement Groups 1 through 76).
- **`native_decide`**: Tells Lean to run a decidable check on concrete finite data (like a loaded JSON snapshot) by compiling and executing it directly.
- **`induction run`**: Proves a property for traces of *any* length by proving it for 0 steps (`refl`) and showing that adding 1 step (`stepL`) preserves it.
