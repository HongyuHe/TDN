# Reusable network models and proofs in `TDN/Models`

`TDN/Models` provides network models and general proofs that can be applied to different configurations and snapshots. The modules describe packet processing, topology, filtering, encryption layers, authentication, fragmentation, generated replies, authenticated operations and cover traffic. A caller supplies the relevant configuration and proves the theorem's premises for that configuration.

The catalog covers all 131 active Lean files in `TDN/Models`. It indexes 1265 explicitly named declarations and 98 explicit instances. Each index links to its source line. Constructors, structure-field projections, and automatically derived declarations are represented by their parent types.

Each module section explains its purpose, principal results, and conditions for reuse. The expandable declaration index in each section links every named declaration to its source line. The source links are relative to the repository so they remain usable in another checkout and on GitHub.

## How to read the library

A **model** describes the states and operations considered by a proof. For example, `DeviceDatapath.Step` describes one packet-processing operation. An **invariant** is a condition that remains true after every permitted step when it is true initially. A **trace** is a finite sequence of permitted steps. A theorem about every trace can cover arbitrarily long finite executions without enumerating them.

A **predicate** is a condition on a value, such as whether a node is a firewall. A **contract** is an explicitly required guarantee from another model or implementation. A **soundness theorem** proves that passing a check is sufficient for the condition claimed by that check. An **induction proof** establishes an initial case and proves that one more permitted step preserves the result. The same argument then covers any finite number of steps.

An **assumption** or **premise** is a condition that must be supplied when applying a theorem. For example, a link may be required to connect interfaces with the same expected encryption stack. A **witness** is concrete supporting information, such as a path demonstrating connectivity. A **local check** verifies one of the required conditions from the supplied data. Local checks can compare several devices or inspect an entire finite rule list.

Lean declarations serve the following roles:

| Lean construct | Meaning in the library |
| --- | --- |
| `structure` | A record with named fields, such as a route or device. A structure ending in `: Prop` packages logical conditions that need proofs. |
| `inductive` | A type or relation defined by its permitted cases. Each constructor of `DeviceDatapath.Step` identifies the component that permits a packet operation. |
| `def` | A named computation or expression. A definition returning `Prop` states a condition, such as a required relationship between interfaces. |
| `abbrev` | A short name for another expression or type. |
| `lemma` | A checked supporting result, such as preservation by one step, a finite record check, or the assembly of local assumptions. |
| `theorem` | A checked principal result offered by the module, such as a reusable execution guarantee, a requirement result, or its application to a snapshot. |
| `Decidable P` | A method that determines whether proposition `P` holds and supplies a proof of the outcome. The finite-check modules provide instances for their supported conditions. |
| `by native_decide` | Run a concrete decision procedure through Lean’s compiled evaluator. The compiler and runtime join the trusted computing base. See [the trust policy](proof_trust.md). |
| `by decide` | Evaluate a decision procedure through Lean reduction. Small symbolic-library checks can still use that method. |
| `∀ x, ...` | The condition holds for every `x` of the stated type. |
| `∃ x, ...` | Some `x` satisfies the condition. Applying the result may reveal that witness. |
| `P → Q` | Given a proof of `P`, the result supplies a proof of `Q`. |
| `P ∧ Q` | Both conditions hold. |
| `P ∨ Q` | At least one of the conditions holds. |
| `system.Tr before action after` | One permitted step connects the two states with that action. |
| `system.MTr before actions after` | A finite trace connects the two states with the listed actions. |
| `system.TrInv property` | Every permitted step preserves `property`. |
| `Relation.ReflTransGen edge a b` | A path of zero or more edges connects `a` to `b`. |

A principal theorem retains that role when another theorem uses it. For example, `all_traces_preserve_stack` is a reusable result supported by the lemma `step_preserves_stack`. Concrete evidence uses lemmas for edge checks, initial states, and local conditions, then theorems for the resulting network property. The choice of keyword depends on the result's role; a proof using `by native_decide` can establish either a supporting fact or a final result. Lean checks both kinds of proof in the same way.

The word **stack** means the ordered list of encryption-layer identifiers in a modeled packet. The first tag is the outermost layer. For example, `[2, 11]` describes Outer layer `2` surrounding Inner layer `11`. The tags identify protection layers in the proof. Actual addresses, protocol fields, and SPIs have separate fields.

An **interface** is a modeled connection point identified by a natural number. The configuration maps interfaces to their devices and interface names. The **expected encapsulation stack** assigns an expected protection-layer list to each interface: `expectedEncapStack : Nat → List Nat`. An interface might expect `[]` on Red, `[11]` on Gray, or `[2, 11]` on Black. The `expectedEncapStack` function supplies proof annotations whose consistency must be proved against the operational configuration. `TDN.DataPlaneForwarding.data_plane_ignores_encap_stack_annotations` establishes that changing only the stored stack annotations leaves the modeled operational configuration unchanged.

A **projection** maps a detailed state to the information retained by a simpler model. For example, a fragmented-packet state contains both a logical packet state and its pieces; a projection can retain only the logical state. A proof relating the models checks each detailed step and then transfers properties across complete traces. Some detailed steps can leave the projected state unchanged, as splitting a packet can leave its logical identity unchanged.

## Which packet representation to use

Choose the type by the information the proof needs.

| A proof needs to know… | Lean type | What the value contains |
| --- | --- | --- |
| How IPsec, MACsec or an Ethernet tunnel wraps another frame | `LayeredFrame.TunnelFrame` | The nested packet bodies and the headers saved or restored at each boundary. Its `EthernetTunnelHeader` identifies the tunnel endpoints and peer session. |
| What an Ethernet interface can inspect on receipt | `LinkAdmission.EthernetFrame` | The decoded Ethernet header, its original bytes and the payload bytes. |
| How splitting bytes and joining them back together preserves a payload | `Fragmentation.PayloadDatagram` and `PayloadFragment` | A header and a list of bytes. Each fragment also carries its offset. |
| Whether an endpoint encoded the IP headers and offsets correctly | `PacketSource.EncodedDatagram` and `EncodedFragment` | Network and transport bytes and the fields needed to check the wire format. `EncodedFragment.AsPiece` gives the byte-reassembly proof the offset and data from the encoded fragment. |
| Where payload bytes came from across packet copies, splits and joins | `ByteFlows.PacketBytes` | A forwarding state paired with the bytes it carries. |

ACL checks share one first-match evaluator. A `PacketPolicy.PacketAclRule` stores match conditions and a verdict. Its `toFilter` function turns those conditions into the test that a `Filter.FirstMatchRule` runs on a packet. `PacketPolicy.AclAllows` evaluates the rules in order and uses the specified default when none matches. A deployment also checks the interface, direction and processing hook when it decides whether traffic can pass.

## Organization and dependencies

Every project import in `TDN.Models` points to another model. The library includes general arguments about paths and packet sequences alongside networking models for particular operations, such as authenticated fragment reassembly. Deployment modules supply the records that let a proof apply those models to a network.

Eight selected specifications define their network conditions directly. Six accept an optional device selector. The complete connectivity specification adds the reference roster and applicable duties to the Red-network connectivity conditions. The Outer Firewall placement specification uses the graph theorem, with inventory-derived roles when the catalog applies it. [Network requirements](../TDN/Requirements/MscNetworkRequirements.lean), [connectivity and placement](../TDN/Requirements/MscRequirements.lean), [role obligations](../TDN/Requirements/ExtendedMscRoleSpecs.lean).

| Topic | Starting modules | What a caller supplies |
| --- | --- | --- |
| [Topology and packet policy](#topology-and-packet-policy) | `Waypointing`, `DisjointAddressRanges`, `OrderedAclFilter`, `IpsecAndAclRuleModel` | Edges, labels, ranges, ordered rules, and coverage of relevant connections. |
| [IP packet execution](#ip-packet-execution) | `DeviceDatapath`, `MultiProtocolEncapPreservation`, `TableDrivenDataPlane` | Devices, interfaces, routes, rules, policies, installed associations, links, and checked expected encapsulation stacks. |
| [MACsec and mixed-protocol execution](#macsec-and-mixed-protocol-execution) | `MacsecPortProtection`, `NestedTunnelFrame`, `MultiProtocolForwarding` | MACsec settings, associations, logical/physical interfaces, L2 tunnels, and their connection to IP processing. |
| [Generated replies](#generated-replies) | `KernelGeneratedReplies`, `IngressToOutputReplyPairChecks`, `SourceGuardedAutoReplyNetwork` | Reply-generation scope, source/output rules, route choices, and safety of allowed emissions. |
| [Fragments, copied bytes, and reassembly](#fragments-copied-bytes-and-reassembly) | `DatagramFragmentationAndSimulation`, `MultiPacketByteFlows`, `AuthenticatedCiphertextReassembly` | Byte origins, assembly rules, encodings, and any authentication contract. |
| [Trust and access](#trust-and-access) | `PkiAndPskTrustDomains`, `IkePeerSessionAgreement` | Authority/key ownership, reciprocal peer observations and trust relationships. |
| [Events and general trace arguments](#events-and-general-trace-arguments) | `PrerequisiteEventHistory`, `FindStepInForwardingTrace`, `TracePushPopBalance` | Event meanings, timestamps, prerequisites, step invariants, or per-step arithmetic equations. |
| [Packet sizes and cover traffic](#packet-sizes-and-cover-traffic) | `BlockAlignedEspLength`, `ConstantRateCoverTraffic` | Size budgets and the cover-traffic sender model. |

The packet-stack proof follows the dependency chain shown below. Each arrow means that the lower result uses the information or proof above it.

```mermaid
flowchart TD
    records["Imported devices, ifaces, routes, policies, and links"]
    checks["Finite checks, proved for the supplied records"]
    local["PerHopEncapConditions on the observed IP tables"]
    shared["LocalConditions on the IPsec-only configuration"]
    step["step_preserves_stack"]
    trace["all_traces_preserve_stack"]
    result["black_egress_layers_of_checked_interfaces"]
    records --> checks
    checks -->|"local_stack_conditions_of_finite_checks"| local
    local -->|"ipsec_only_local_conditions"| shared
    shared --> step
    step -->|"CSLib: mtrInv_of_trInv"| trace
    trace --> result
```

The finite checks inspect network records. Their soundness theorems extend those checks to all modeled packets. For example, a rule can describe a whole address interval. The graph and trace induction proofs extend those conditions to paths and executions of arbitrary finite length.

## Example: a finite edge check supports an arbitrary-path theorem

The graph contains the directed edges `0 → 1`, `1 → 2`, and `2 → 3`. Node `2` is the firewall. The proof establishes that every path from `0` to `3` visits node `2`.

```lean
import TDN.Models.Waypointing

namespace NetworkModelsGuide

def edge (a b : Fin 4) : Prop :=
  (a = 0 ∧ b = 1) ∨ (a = 1 ∧ b = 2) ∨ (a = 2 ∧ b = 3)

def firewall (node : Fin 4) : Prop := node = 2

def side (node : Fin 4) : Nat := if node = 3 then 1 else 0

lemma checked_edges : ∀ a b : Fin 4,
    edge a b → ¬ firewall a → ¬ firewall b → side a = side b := by
  unfold edge firewall
  native_decide

theorem no_bypass :
    ¬ Relation.ReflTransGen (TDN.Waypointing.Avoiding edge firewall) 0 3 := by
  exact TDN.Waypointing.waypointing_of_edge_invariant edge firewall side checked_edges
    (by unfold firewall; native_decide) (by native_decide)

end NetworkModelsGuide
```

`Fin 4` gives Lean exactly four possible nodes. `checked_edges` checks all endpoint pairs and proves that every edge whose endpoints are both outside the firewall preserves the side label. In the example, the remaining edge `0 → 1` preserves label `0`. The edges touching firewall `2` are excluded by the hypotheses.

`no_bypass` applies the existing general theorem. Its first supplied proof is `checked_edges`. `unfold edge firewall` exposes the definitions to the decision procedure. The two smaller proofs establish that node `0` is outside the firewall and that nodes `0` and `3` have different side labels. The library's induction argument then excludes every finite firewall-avoiding path between the endpoints. A different graph changes the data and edge checks while retaining that general argument.

## How a local check establishes protection on a Black link

The model assigns each interface the encryption layers expected there. The local proofs show that routing, filtering, encryption, switching and transmission respect that assignment. Lean applies the same argument to every step in a finite packet history. At a Black egress interface, the assignment places the Outer layer around the Inner layer.

```lean
import TDN.Models.MultiProtocolEncapPreservation

open TDN TDN.MultiProtocolForwarding

example (model : TunnelForwardingModel) (stack : Nat → List Nat)
    (checks : LocalConditions model stack) {start finish : TunnelForwardingState}
    {actions : List TunnelForwardingAction}
    (path : (DeviceDatapath.lts model).MTr start actions finish)
    (initial : EncapStackConsistent model stack start)
    (ready : finish.datapathStage = .egressReady)
    (black : stack finish.iface = [2, 1]) :
    finish.frame.body.protectionLayers = [2, 1] := by
  have preserved := all_traces_preserve_stack model stack checks path initial
  have layers : finish.frame.body.protectionLayers = stack finish.iface := by
    simpa only [ready] using preserved.2
  exact layers.trans black
```

`MTr` means that the listed actions lead from the first state to the last. The proof also covers a list with zero actions. The supplied `checks` establish the assumptions of the stack theorem for the chosen model. Executions with recorded, changing IP headers have a corresponding theorem that tracks header coherence. [Symbolic stack proof](../TDN/Models/MultiProtocolEncapPreservation.lean) · [Header-aware proof](../TDN/Models/HeaderAwareEncapPreservation.lean)

## Applying the modules to another network

A new network application starts by choosing the behavior needed for its requirement. A topology requirement can use `Waypointing`; a packet-protection requirement needs an execution model that includes the relevant forwarding, encryption, switching, and delivery steps. Generated replies, fragment movement, and mixed protocols require the corresponding extensions when they can affect the claim.

1. Import the relevant modules and state the desired property for a configuration parameter.
2. Populate the supported device, interface, policy, route, and observation records from the new network. Preserve every choice covered by the model, including equally selected policies or routes.
3. Supply supporting information such as expected interface encapsulation stacks, domain membership, graph labels, or concrete paths. Keep the meaning of those values explicit.
4. Prove the required checks over the records. Use `by native_decide` for supported closed, computable propositions. If a check fails, inspect the configuration, translation, and chosen sufficient conditions before changing any general theorem.
5. Apply the appropriate soundness theorem to obtain the general local premises. Apply the path or execution theorem to derive the required consequence.
6. When the requirement includes useful communication, provide a separate accepted packet or delivery trace. A safety theorem can also hold for a configuration that drops all traffic.

The proof applies to the behavior represented by the model and its supplied premises. Deployment claims also require faithful collection, correct translation, and a justified relationship between actual processing and modeled steps. A snapshot supplies fixed-state observations; claims about changing configuration, protocol convergence, or real-time scheduling need models and evidence for those changes.

## External Lean libraries used

The implementation uses Lean 4.34.1 and the dependency revisions recorded in [lakefile.toml](../lakefile.toml) and [lean-toolchain](../lean-toolchain). The module import lists show exactly which libraries each source file uses.

| Library | Used capabilities | Pinned revision or version |
| --- | --- | --- |
| CSLib | `LTS`, one-step relations, finite traces, invariant lifting through `mtrInv_of_trInv`, and simulation between transition systems. | `990e65a685bed413f43b139db900a36ad5322a10` |
| Mathlib | Reflexive/transitive graph paths, list reasoning, bounded natural numbers, arithmetic support, and monotonicity. | `d13f23b723b8a846827a245b89c10fc7d3f11612` |
| Lean and Std | Core types, decidability, and the `omega` arithmetic tactic. | Lean `v4.34.1` |

`Models` defines network behavior and the premises connecting its records. CSLib supplies general trace reasoning, and Mathlib supplies general mathematical facts. For example, `MultiProtocolEncapPreservation` first proves preservation for each network step, then calls `Cslib.LTS.mtrInv_of_trInv` to extend preservation to every finite trace.

## Complete module catalog

The catalog groups all modules by their primary purpose. Namespaces are listed separately because several files extend a shared namespace. For example, declarations from `FiniteExecution.lean` are named `TDN.DataPlaneForwarding.*` even though their import path is `TDN.Models.TableDrivenDataPlane`.

## Topology and packet policy

[Waypointing](#waypointing), [DisjointAddressRanges](#disjointaddressranges), [UnifiedIpv4Ipv6AddressKey](#unifiedipv4ipv6addresskey), [OrderedAclFilter](#orderedaclfilter), [IpsecAndAclRuleModel](#ipsecandaclrulemodel), [IpHeaderAclGuards](#ipheaderaclguards)

### DeviceDatapath

Source: [DeviceDatapath.lean](../TDN/Models/DeviceDatapath.lean).

One state records the interface, processing stage, and packet. Each protocol returns the next states that its installed rules allow. The theorem `mem_nextStates_iff` proves that the executable and the forwarding relation admit exactly the same individual steps.

<details>
<summary>All 6 named declarations in DeviceDatapath</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`receive`](../TDN/Models/DeviceDatapath.lean#L9) |
| `def` | [`deliver`](../TDN/Models/DeviceDatapath.lean#L16) |
| `def` | [`nextStates`](../TDN/Models/DeviceDatapath.lean#L22) |
| `inductive` | [`Step`](../TDN/Models/DeviceDatapath.lean#L27) |
| `theorem` | [`mem_nextStates_iff`](../TDN/Models/DeviceDatapath.lean#L40) |
| `def` | [`lts`](../TDN/Models/DeviceDatapath.lean#L50) |

Explicit instances:

- [Instance at line 53](../TDN/Models/DeviceDatapath.lean#L53)
- [Instance at line 56](../TDN/Models/DeviceDatapath.lean#L56)

</details>

### IpReply

Source: [IpReply.lean](../TDN/Models/Datapath/IpReply.lean).

Builds an ICMP reply with its own wire header and an empty encryption stack. The analysis of copied plaintext retains the source payload and enclave identifiers. The output filter and recorded route determine whether a particular reply can leave.

<details>
<summary>All 1 named declarations in IpReply</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`TunnelForwardingState.clearReply`](../TDN/Models/Datapath/IpReply.lean#L5) |

</details>

### State

Source: [State.lean](../TDN/Models/Datapath/State.lean).

Stores the packet, its arrival interface, and the available IPsec, MACsec and Ethernet tunnel tables. A link filter uses captured Ethernet bytes from the relevant interface. The tracking states specify the connection labels that a receive operation may supply.

<details>
<summary>All 34 named declarations in State</summary>

| Kind | Declaration |
| --- | --- |
| `structure` | [`MacsecSecY`](../TDN/Models/Datapath/State.lean#L10) |
| `structure` | [`L2TunnelIface`](../TDN/Models/Datapath/State.lean#L19) |
| `structure` | [`HeaderProcessing`](../TDN/Models/Datapath/State.lean#L26) |
| `structure` | [`TunnelForwardingModel`](../TDN/Models/Datapath/State.lean#L30) |
| `abbrev` | [`TunnelForwardingModel.bridge`](../TDN/Models/Datapath/State.lean#L41) |
| `abbrev` | [`TunnelForwardingModel.physicalLink`](../TDN/Models/Datapath/State.lean#L43) |
| `def` | [`TunnelForwardingModel.forwardedFrame`](../TDN/Models/Datapath/State.lean#L45) |
| `def` | [`TunnelForwardingModel.ipsecFrame`](../TDN/Models/Datapath/State.lean#L50) |
| `def` | [`TunnelForwardingModel.encryptedMacsecFrame`](../TDN/Models/Datapath/State.lean#L59) |
| `def` | [`TunnelForwardingModel.macsecFrameWithOptions`](../TDN/Models/Datapath/State.lean#L65) |
| `def` | [`TunnelForwardingModel.l2TunnelFrame`](../TDN/Models/Datapath/State.lean#L71) |
| `def` | [`TunnelForwardingModel.restoredFrame`](../TDN/Models/Datapath/State.lean#L80) |
| `def` | [`TunnelForwardingModel.visibleHeader`](../TDN/Models/Datapath/State.lean#L85) |
| `structure` | [`TunnelForwardingState`](../TDN/Models/Datapath/State.lean#L90) |
| `inductive` | [`TunnelForwardingAction`](../TDN/Models/Datapath/State.lean#L100) |
| `def` | [`policyHeader`](../TDN/Models/Datapath/State.lean#L106) |
| `lemma` | [`policyHeader_destination`](../TDN/Models/Datapath/State.lean#L111) |
| `def` | [`fullMACsecTransmit`](../TDN/Models/Datapath/State.lean#L114) |
| `def` | [`TunnelForwardingModel.LinkPath`](../TDN/Models/Datapath/State.lean#L119) |
| `def` | [`TunnelForwardingModel.LinkAdmitted`](../TDN/Models/Datapath/State.lean#L124) |
| `def` | [`ForwardableHeader`](../TDN/Models/Datapath/State.lean#L131) |
| `def` | [`TunnelForwardingModel.HeaderGenerationKnown`](../TDN/Models/Datapath/State.lean#L134) |
| `def` | [`TunnelForwardingModel.LinkEncodingComplete`](../TDN/Models/Datapath/State.lean#L140) |
| `lemma` | [`TunnelForwardingModel.forwarded_frame_body`](../TDN/Models/Datapath/State.lean#L145) |
| `lemma` | [`TunnelForwardingModel.ipsec_frame_body`](../TDN/Models/Datapath/State.lean#L149) |
| `lemma` | [`TunnelForwardingModel.macsec_frame_body`](../TDN/Models/Datapath/State.lean#L155) |
| `lemma` | [`TunnelForwardingModel.macsec_pdu_frame_body`](../TDN/Models/Datapath/State.lean#L161) |
| `lemma` | [`TunnelForwardingModel.l2_tunnel_frame_body`](../TDN/Models/Datapath/State.lean#L168) |
| `lemma` | [`TunnelForwardingModel.restored_frame_body`](../TDN/Models/Datapath/State.lean#L174) |
| `abbrev` | [`Outcomes`](../TDN/Models/Datapath/State.lean#L209) |
| `def` | [`TunnelForwardingState.advance`](../TDN/Models/Datapath/State.lean#L211) |
| `def` | [`TunnelForwardingModel.wireAllowed`](../TDN/Models/Datapath/State.lean#L214) |
| `def` | [`TunnelForwardingModel.bridgeAllowed`](../TDN/Models/Datapath/State.lean#L220) |
| `def` | [`TunnelForwardingModel.deliveryAllowed`](../TDN/Models/Datapath/State.lean#L224) |

Explicit instances:

- [Instance at line 184](../TDN/Models/Datapath/State.lean#L184)
- [Instance at line 199](../TDN/Models/Datapath/State.lean#L199)

</details>

### IpRouting

Source: [IpRouting.lean](../TDN/Models/Datapath/IpRouting.lean).

Selects routes for an incoming interface and destination. One pass finds the best matching table priority, prefix length and metric. A second pass retains every route tied with that winner. Forwarding a measured IP header requires a hop limit greater than one.

<details>
<summary>All 9 named declarations in IpRouting</summary>

| Kind | Declaration |
| --- | --- |
| `lemma` | [`priority_total`](../TDN/Models/Datapath/IpRouting.lean#L11) |
| `def` | [`bestRoute`](../TDN/Models/Datapath/IpRouting.lean#L16) |
| `lemma` | [`bestRoute_spec`](../TDN/Models/Datapath/IpRouting.lean#L20) |
| `def` | [`winners`](../TDN/Models/Datapath/IpRouting.lean#L45) |
| `lemma` | [`mem_winners`](../TDN/Models/Datapath/IpRouting.lean#L51) |
| `def` | [`lookupRoute`](../TDN/Models/Datapath/IpRouting.lean#L62) |
| `theorem` | [`mem_lookupRoute`](../TDN/Models/Datapath/IpRouting.lean#L66) |
| `def` | [`forwardHeader`](../TDN/Models/Datapath/IpRouting.lean#L76) |
| `theorem` | [`forwardHeader_isSome`](../TDN/Models/Datapath/IpRouting.lean#L79) |

Explicit instances:

- [Instance at line 6](../TDN/Models/Datapath/IpRouting.lean#L6)

</details>

### NetfilterAcl

Source: [NetfilterAcl.lean](../TDN/Models/Datapath/NetfilterAcl.lean).

Chooses the input, output or forwarding chain. The first rule whose conditions match supplies the verdict. If all rules miss, the chain policy supplies the verdict.

<details>
<summary>All 4 named declarations in NetfilterAcl</summary>

| Kind | Declaration |
| --- | --- |
| `inductive` | [`IpFilterHook`](../TDN/Models/Datapath/NetfilterAcl.lean#L5) |
| `def` | [`IpFilterHook.evalHook`](../TDN/Models/Datapath/NetfilterAcl.lean#L9) |
| `abbrev` | [`IpFilterHook.accepts`](../TDN/Models/Datapath/NetfilterAcl.lean#L17) |
| `def` | [`DataPlaneModel.aclPacket`](../TDN/Models/Datapath/NetfilterAcl.lean#L20) |

</details>

### IpsecXfrm

Source: [IpsecXfrm.lean](../TDN/Models/Datapath/IpsecXfrm.lean).

Pairs a matching IPsec policy with an installed security association. The stored endpoints, request identifier and any required SPI must agree. An SPI identifies a security association on the wire.

<details>
<summary>All 7 named declarations in IpsecXfrm</summary>

| Kind | Declaration |
| --- | --- |
| `abbrev` | [`DataPlaneModel.canBypassIpsec`](../TDN/Models/Datapath/IpsecXfrm.lean#L9) |
| `def` | [`associations`](../TDN/Models/Datapath/IpsecXfrm.lean#L18) |
| `theorem` | [`mem_associations`](../TDN/Models/Datapath/IpsecXfrm.lean#L23) |
| `def` | [`outbound`](../TDN/Models/Datapath/IpsecXfrm.lean#L29) |
| `def` | [`inbound`](../TDN/Models/Datapath/IpsecXfrm.lean#L33) |
| `theorem` | [`mem_outbound`](../TDN/Models/Datapath/IpsecXfrm.lean#L37) |
| `theorem` | [`mem_inbound`](../TDN/Models/Datapath/IpsecXfrm.lean#L43) |

Explicit instances:

- [Instance at line 5](../TDN/Models/Datapath/IpsecXfrm.lean#L5)

</details>

### IpStages

Source: [IpStages.lean](../TDN/Models/Datapath/IpStages.lean).

Runs the IP operations in their permitted order. A locally generated packet takes an output route and the output filter. A packet forwarded through the device passes through its forwarding filter.

<details>
<summary>All 5 named declarations in IpStages</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`routed`](../TDN/Models/Datapath/IpStages.lean#L6) |
| `def` | [`steps`](../TDN/Models/Datapath/IpStages.lean#L47) |
| `def` | [`accept`](../TDN/Models/Datapath/IpStages.lean#L28) |
| `def` | [`steps`](../TDN/Models/Datapath/IpStages.lean#L47) |
| `def` | [`steps`](../TDN/Models/Datapath/IpStages.lean#L47) |

</details>

### MacsecSecY

Source: [MacsecSecY.lean](../TDN/Models/Datapath/MacsecSecY.lean).

Checks MACsec traffic in both directions. Transmission follows the controlled interface configuration and the active association. Reception checks the observed link frame, secure channel and association number.

<details>
<summary>All 4 named declarations in MacsecSecY</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`tx`](../TDN/Models/Datapath/MacsecSecY.lean#L6) |
| `def` | [`protectedBody`](../TDN/Models/Datapath/MacsecSecY.lean#L17) |
| `def` | [`rx`](../TDN/Models/Datapath/MacsecSecY.lean#L22) |
| `def` | [`steps`](../TDN/Models/Datapath/MacsecSecY.lean#L34) |

</details>

### L2Tunnel

Source: [L2Tunnel.lean](../TDN/Models/Datapath/L2Tunnel.lean).

Wraps an Ethernet frame in a tunnel for transport over IP. The receiving endpoint checks the tunnel type, addresses, ports and session identifier before restoring the carried frame.

<details>
<summary>All 1 named declarations in L2Tunnel</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`steps`](../TDN/Models/Datapath/L2Tunnel.lean#L6) |

</details>

### L2Bridge

Source: [L2Bridge.lean](../TDN/Models/Datapath/L2Bridge.lean).

Checks both interface filters before forwarding an Ethernet frame across a bridge. Transmission also checks whether the two ends of a link describe the same wire frame.

<details>
<summary>All 2 named declarations in L2Bridge</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`steps`](../TDN/Models/Datapath/L2Bridge.lean#L6) |
| `def` | [`transmit`](../TDN/Models/Datapath/L2Bridge.lean#L12) |

</details>

### LinkFilter

Source: [LinkFilter.lean](../TDN/Models/Datapath/LinkFilter.lean).

Checks that captured Ethernet bytes represent the modeled packet. This includes the public MACsec header or the visible IP header, as appropriate. The executable checks the bytes against the same conditions used by the proofs.

<details>
<summary>All 2 named declarations in LinkFilter</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`splits`](../TDN/Models/Datapath/LinkFilter.lean#L16) |
| `def` | [`decideParts`](../TDN/Models/Datapath/LinkFilter.lean#L18) |

Explicit instances:

- [Instance at line 39](../TDN/Models/Datapath/LinkFilter.lean#L39)

</details>

### InterfaceTables

Source: [InterfaceTables.lean](../TDN/Models/Datapath/InterfaceTables.lean).

Turns finite records from a snapshot into lookup functions. An interface identifies the device that owns its routes, firewall policy and IPsec state.

<details>
<summary>All 5 named declarations in InterfaceTables</summary>

| Kind | Declaration |
| --- | --- |
| `structure` | [`DeviceData`](../TDN/Models/Datapath/InterfaceTables.lean#L5) |
| `structure` | [`IfaceData`](../TDN/Models/Datapath/InterfaceTables.lean#L18) |
| `def` | [`deviceAt`](../TDN/Models/Datapath/InterfaceTables.lean#L25) |
| `def` | [`ifaceAt`](../TDN/Models/Datapath/InterfaceTables.lean#L28) |
| `def` | [`dataPlaneModelFromRecords`](../TDN/Models/Datapath/InterfaceTables.lean#L31) |

</details>

### IpInterfaceConditions

Source: [IpInterfaceConditions.lean](../TDN/Models/Datapath/IpInterfaceConditions.lean).

States the local routing, firewall and IPsec facts used to prove protection across an entire path. Each check receives the packet header and arrival interface it needs.

<details>
<summary>All 10 named declarations in IpInterfaceConditions</summary>

| Kind | Declaration |
| --- | --- |
| `structure` | [`IngressPacket`](../TDN/Models/Datapath/IpInterfaceConditions.lean#L5) |
| `def` | [`policyPacket`](../TDN/Models/Datapath/IpInterfaceConditions.lean#L9) |
| `def` | [`encapStackAfterIngress`](../TDN/Models/Datapath/IpInterfaceConditions.lean#L13) |
| `def` | [`LocalAuthentication`](../TDN/Models/Datapath/IpInterfaceConditions.lean#L17) |
| `def` | [`RoutedFrame`](../TDN/Models/Datapath/IpInterfaceConditions.lean#L21) |
| `structure` | [`IpEncapConditions`](../TDN/Models/Datapath/IpInterfaceConditions.lean#L25) |
| `structure` | [`PerHopEncapConditions`](../TDN/Models/Datapath/IpInterfaceConditions.lean#L50) |
| `structure` | [`LocalDomainConditions`](../TDN/Models/Datapath/IpInterfaceConditions.lean#L57) |
| `theorem` | [`outbound_policy_atom_selects_operation`](../TDN/Models/Datapath/IpInterfaceConditions.lean#L86) |
| `lemma` | [`outbound_policy_atom_excludes_plain`](../TDN/Models/Datapath/IpInterfaceConditions.lean#L97) |

</details>

### DeviceDatapathLemmas

Source: [DeviceDatapathLemmas.lean](../TDN/Models/Datapath/DeviceDatapathLemmas.lean).

Provides direct membership proofs and case analysis for receive and delivery. Receive requires a configured connection-tracking value. Delivery checks the destination domain and the applicable link admission.

<details>
<summary>All 7 named declarations in DeviceDatapathLemmas</summary>

| Kind | Declaration |
| --- | --- |
| `theorem` | [`no_list_result`](../TDN/Models/Datapath/DeviceDatapathLemmas.lean#L6) |
| `theorem` | [`guard_witness`](../TDN/Models/Datapath/DeviceDatapathLemmas.lean#L7) |
| `theorem` | [`mem_receive`](../TDN/Models/Datapath/DeviceDatapathLemmas.lean#L11) |
| `theorem` | [`mem_deliver`](../TDN/Models/Datapath/DeviceDatapathLemmas.lean#L20) |
| `theorem` | [`mem_deliver_ethernet`](../TDN/Models/Datapath/DeviceDatapathLemmas.lean#L29) |
| `theorem` | [`cases_receive`](../TDN/Models/Datapath/DeviceDatapathLemmas.lean#L39) |
| `theorem` | [`cases_deliver`](../TDN/Models/Datapath/DeviceDatapathLemmas.lean#L52) |

</details>


### IpRoutingLemmas

Source: [IpRoutingLemmas.lean](../TDN/Models/Datapath/IpRoutingLemmas.lean).

Proves membership in the routing results for transit, local output and outer-packet routing. Transit membership includes the hop-limit guard. The case lemma exposes the selected route and the resulting interface and stage.

<details>
<summary>All 6 named declarations in IpRoutingLemmas</summary>

| Kind | Declaration |
| --- | --- |
| `theorem` | [`no_list_result`](../TDN/Models/Datapath/IpRoutingLemmas.lean#L6) |
| `theorem` | [`guard_witness`](../TDN/Models/Datapath/IpRoutingLemmas.lean#L7) |
| `theorem` | [`mem_transit`](../TDN/Models/Datapath/IpRoutingLemmas.lean#L11) |
| `theorem` | [`mem_local_output`](../TDN/Models/Datapath/IpRoutingLemmas.lean#L20) |
| `theorem` | [`mem_outer`](../TDN/Models/Datapath/IpRoutingLemmas.lean#L29) |
| `theorem` | [`cases_steps`](../TDN/Models/Datapath/IpRoutingLemmas.lean#L39) |

</details>


### NetfilterAclLemmas

Source: [NetfilterAclLemmas.lean](../TDN/Models/Datapath/NetfilterAclLemmas.lean).

Relates membership in the executable filter results to the INPUT, FORWARD or OUTPUT hook that allowed the packet. INPUT also requires a local destination address.

<details>
<summary>All 6 named declarations in NetfilterAclLemmas</summary>

| Kind | Declaration |
| --- | --- |
| `theorem` | [`no_list_result`](../TDN/Models/Datapath/NetfilterAclLemmas.lean#L6) |
| `theorem` | [`guard_witness`](../TDN/Models/Datapath/NetfilterAclLemmas.lean#L7) |
| `theorem` | [`mem_forward`](../TDN/Models/Datapath/NetfilterAclLemmas.lean#L11) |
| `theorem` | [`mem_output`](../TDN/Models/Datapath/NetfilterAclLemmas.lean#L20) |
| `theorem` | [`mem_input`](../TDN/Models/Datapath/NetfilterAclLemmas.lean#L29) |
| `theorem` | [`cases_steps`](../TDN/Models/Datapath/NetfilterAclLemmas.lean#L39) |

</details>


### IpsecXfrmLemmas

Source: [IpsecXfrmLemmas.lean](../TDN/Models/Datapath/IpsecXfrmLemmas.lean).

Proves membership in ESP encryption, decryption and bypass results from the selected policy and installed association. Decryption also requires a configured connection-tracking value. The case lemma supplies the corresponding change to the frame.

<details>
<summary>All 6 named declarations in IpsecXfrmLemmas</summary>

| Kind | Declaration |
| --- | --- |
| `theorem` | [`no_list_result`](../TDN/Models/Datapath/IpsecXfrmLemmas.lean#L6) |
| `theorem` | [`guard_witness`](../TDN/Models/Datapath/IpsecXfrmLemmas.lean#L7) |
| `theorem` | [`mem_encrypt`](../TDN/Models/Datapath/IpsecXfrmLemmas.lean#L11) |
| `theorem` | [`mem_bypass`](../TDN/Models/Datapath/IpsecXfrmLemmas.lean#L25) |
| `theorem` | [`mem_decrypt`](../TDN/Models/Datapath/IpsecXfrmLemmas.lean#L33) |
| `theorem` | [`cases_steps`](../TDN/Models/Datapath/IpsecXfrmLemmas.lean#L46) |

</details>


### MacsecSecYLemmas

Source: [MacsecSecYLemmas.lean](../TDN/Models/Datapath/MacsecSecYLemmas.lean).

Describes the computed MACsec transmit and receive results. The membership lemmas include port settings, association matching and inbound link admission for protected reception.

<details>
<summary>All 11 named declarations in MacsecSecYLemmas</summary>

| Kind | Declaration |
| --- | --- |
| `theorem` | [`no_list_result`](../TDN/Models/Datapath/MacsecSecYLemmas.lean#L6) |
| `theorem` | [`guard_witness`](../TDN/Models/Datapath/MacsecSecYLemmas.lean#L7) |
| `theorem` | [`mem_encrypt`](../TDN/Models/Datapath/MacsecSecYLemmas.lean#L11) |
| `theorem` | [`mem_unprotected`](../TDN/Models/Datapath/MacsecSecYLemmas.lean#L26) |
| `theorem` | [`mem_protect`](../TDN/Models/Datapath/MacsecSecYLemmas.lean#L37) |
| `theorem` | [`mem_decrypt`](../TDN/Models/Datapath/MacsecSecYLemmas.lean#L52) |
| `theorem` | [`mem_validate`](../TDN/Models/Datapath/MacsecSecYLemmas.lean#L67) |
| `theorem` | [`mem_unchecked`](../TDN/Models/Datapath/MacsecSecYLemmas.lean#L84) |
| `theorem` | [`cases_tx`](../TDN/Models/Datapath/MacsecSecYLemmas.lean#L95) |
| `theorem` | [`cases_rx`](../TDN/Models/Datapath/MacsecSecYLemmas.lean#L131) |
| `theorem` | [`cases_steps`](../TDN/Models/Datapath/MacsecSecYLemmas.lean#L170) |

</details>


### L2TunnelLemmas

Source: [L2TunnelLemmas.lean](../TDN/Models/Datapath/L2TunnelLemmas.lean).

Proves membership in Layer 2 tunnel encapsulation and decapsulation results. The lemmas expose interface changes, session matching, and frame wrapping or restoration.

<details>
<summary>All 5 named declarations in L2TunnelLemmas</summary>

| Kind | Declaration |
| --- | --- |
| `theorem` | [`no_list_result`](../TDN/Models/Datapath/L2TunnelLemmas.lean#L6) |
| `theorem` | [`guard_witness`](../TDN/Models/Datapath/L2TunnelLemmas.lean#L7) |
| `theorem` | [`mem_encapsulate`](../TDN/Models/Datapath/L2TunnelLemmas.lean#L11) |
| `theorem` | [`mem_decapsulate`](../TDN/Models/Datapath/L2TunnelLemmas.lean#L20) |
| `theorem` | [`cases_steps`](../TDN/Models/Datapath/L2TunnelLemmas.lean#L32) |

</details>


### L2BridgeLemmas

Source: [L2BridgeLemmas.lean](../TDN/Models/Datapath/L2BridgeLemmas.lean).

Proves membership in bridge and physical-link results. Bridge admission checks both directional filters; wire admission checks the required endpoint filters and consistent frame encoding.

<details>
<summary>All 7 named declarations in L2BridgeLemmas</summary>

| Kind | Declaration |
| --- | --- |
| `theorem` | [`no_list_result`](../TDN/Models/Datapath/L2BridgeLemmas.lean#L6) |
| `theorem` | [`guard_witness`](../TDN/Models/Datapath/L2BridgeLemmas.lean#L7) |
| `theorem` | [`mem_transmit`](../TDN/Models/Datapath/L2BridgeLemmas.lean#L11) |
| `theorem` | [`mem_bridge`](../TDN/Models/Datapath/L2BridgeLemmas.lean#L19) |
| `theorem` | [`mem_bridge_output`](../TDN/Models/Datapath/L2BridgeLemmas.lean#L27) |
| `theorem` | [`cases_steps`](../TDN/Models/Datapath/L2BridgeLemmas.lean#L36) |
| `theorem` | [`cases_transmit`](../TDN/Models/Datapath/L2BridgeLemmas.lean#L48) |

</details>


### Cases

Source: [Cases.lean](../TDN/Models/Datapath/Cases.lean).

Provides proof tactics that expand component-membership lemmas and DeviceDatapath.Step constructors. The resulting proof goals describe the fields changed by each executable outcome. Step.wire_allowed extracts the link-admission check from a permitted wire step.

<details>
<summary>All 4 named declarations in Cases</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`expandProtocolCases`](../TDN/Models/Datapath/Cases.lean#L11) |
| `theorem` | [`no_list_result`](../TDN/Models/Datapath/Cases.lean#L96) |
| `theorem` | [`guard_witness`](../TDN/Models/Datapath/Cases.lean#L98) |
| `lemma` | [`Step.wire_allowed`](../TDN/Models/Datapath/Cases.lean#L102) |

</details>


### TraceReplay

Source: [TraceReplay.lean](../TDN/Models/Datapath/TraceReplay.lean).

Replay can enumerate all permitted successors for a sequence of actions and interfaces. A recorded path can also select one successor at each hop. Both methods produce a checked Lean execution. The CLI and the compliance proofs use the same forwarding rules.

<details>
<summary>All 7 named declarations in TraceReplay</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`replay`](../TDN/Models/Datapath/TraceReplay.lean#L6) |
| `theorem` | [`replay_is_execution`](../TDN/Models/Datapath/TraceReplay.lean#L12) |
| `def` | [`lastState`](../TDN/Models/Datapath/TraceReplay.lean#L32) |
| `def` | [`check`](../TDN/Models/Datapath/TraceReplay.lean#L36) |
| `theorem` | [`execution_of_check`](../TDN/Models/Datapath/TraceReplay.lean#L41) |
| `def` | [`replaySelected`](../TDN/Models/Datapath/TraceReplay.lean#L56) |
| `theorem` | [`selected_replay_is_execution`](../TDN/Models/Datapath/TraceReplay.lean#L64) |

</details>

### NetworkSnapshot

Source: [NetworkSnapshot.lean](../TDN/Models/NetworkSnapshot.lean).

A snapshot records the devices, interfaces, forwarding tables, and observations available for a network. Each snapshot supplies a packet-processing inventory. To find the physical link between two named interfaces, Lean takes the link from that inventory and translates its numeric endpoints to interface names. The requirements read each firewall chain and its default verdict from the same inventory.

The MSC requirements attach security information to a particular snapshot. For example, the capture can place an interface on gateway A and give it an MTU of 1500. The architecture can then identify that interface as Gray and list A as an inner tunnel endpoint. Lean checks that the inventory fields of the labeled rows match the snapshot exactly. It also checks that the endpoints named by the architecture exist when applying the trace requirements. [Security architecture](../TDN/Requirements/SecurityArchitecture.lean)

`NetworkSnapshot.ProcessingWellFormed` checks the recorded interfaces and packet-processing inventory. Every interface needs a positive MTU. Each forwarding-table entry must name two registered interfaces on the same device. Every outbound IPsec policy needs a size record, and each size record must be valid and point back to a recorded outbound policy on its interface. A change to a security label preserves the proof about those records. Static MSC requirements can use `MscNetwork.ProcessingWellFormed` to combine the snapshot checks with evidence that the declared MACsec tunnels match the recorded peers.

<details>
<summary>All 23 named declarations in NetworkSnapshot</summary>

| Kind | Declaration |
| --- | --- |
| `structure` | [`DeviceInventory`](../TDN/Models/NetworkSnapshot.lean#L5) |
| `structure` | [`InterfaceInventory`](../TDN/Models/NetworkSnapshot.lean#L11) |
| `def` | [`InterfaceInventory.HasLocalAddress`](../TDN/Models/NetworkSnapshot.lean#L22) |
| `inductive` | [`ServiceKind`](../TDN/Models/NetworkSnapshot.lean#L29) |
| `structure` | [`ServiceRegistration`](../TDN/Models/NetworkSnapshot.lean#L33) |
| `def` | [`ServiceKind.name`](../TDN/Models/NetworkSnapshot.lean#L40) |
| `structure` | [`ManagementPacketObservation`](../TDN/Models/NetworkSnapshot.lean#L48) |
| `structure` | [`ManagementExchange`](../TDN/Models/NetworkSnapshot.lean#L57) |
| `inductive` | [`ManagementServiceFunction`](../TDN/Models/NetworkSnapshot.lean#L64) |
| `structure` | [`ManagementServiceInstance`](../TDN/Models/NetworkSnapshot.lean#L69) |
| `structure` | [`SnapshotObservations`](../TDN/Models/NetworkSnapshot.lean#L78) |
| `structure` | [`NetworkSnapshot`](../TDN/Models/NetworkSnapshot.lean#L91) |
| `def` | [`NetworkSnapshot.physicalLink`](../TDN/Models/NetworkSnapshot.lean#L95) |
| `def` | [`Inventory.LinkPath`](../TDN/Models/NetworkSnapshot.lean#L103) |
| `def` | [`Inventory.ifaceIndex`](../TDN/Models/NetworkSnapshot.lean#L110) |
| `lemma` | [`Inventory.ifaceIndex_valid`](../TDN/Models/NetworkSnapshot.lean#L113) |
| `def` | [`AtomAtHook`](../TDN/Models/NetworkSnapshot.lean#L129) |
| `def` | [`DeviceProgramAtoms`](../TDN/Models/NetworkSnapshot.lean#L138) |
| `structure` | [`Inventory.WellFormed`](../TDN/Models/NetworkSnapshot.lean#L153) |
| `abbrev` | [`NetworkSnapshot.ProcessingWellFormed`](../TDN/Models/NetworkSnapshot.lean#L191) |
| `def` | [`NetworkSnapshot.UDPBindingsWellFormed`](../TDN/Models/NetworkSnapshot.lean#L193) |
| `def` | [`NetworkSnapshot.L2TunnelBindingRecorded`](../TDN/Models/NetworkSnapshot.lean#L208) |
| `def` | [`NetworkSnapshot.LinkPoliciesComplete`](../TDN/Models/NetworkSnapshot.lean#L226) |

Explicit instances:

- [Instance at line 25](../TDN/Models/NetworkSnapshot.lean#L25)
- [Instance at line 134](../TDN/Models/NetworkSnapshot.lean#L134)
- [Instance at line 143](../TDN/Models/NetworkSnapshot.lean#L143)
- [Instance at line 204](../TDN/Models/NetworkSnapshot.lean#L204)

</details>

### ForwardingModel

Source: [ForwardingModel.lean](../TDN/Models/ForwardingModel.lean).

A forwarding model describes the steps a packet can take and the events each step records. A source scope identifies allowed requests, starting states, and the source entries for which the model must admit traffic. The snapshot coverage proof checks that the model uses the recorded configuration and interface names, includes every admitted device step, and accounts for the selected packet sources. It also checks the setup history and the headers and link encodings along reachable executions.

The caller chooses the state and action types when building a `ForwardingModel`. The model supplies the allowed steps for those types. The standard deployment uses a state containing a tunnel packet, evidence that its interface is listed, and an optional record of the packet’s source. Its `lts` field uses the device’s packet rules and checks the applicable conditions on keys, headers and links. [Deployment state and steps](../TDN/Requirements/StandardDataPlaneBridge.lean#L87)

The snapshot coverage proof includes `NetworkSnapshot.ProcessingWellFormed` and connects the installed processing configuration to the forwarding model. For instance, a matching outbound IPsec installation must use the cipher profile assumed by its size record. For an L2 tunnel tunnel, snapshot coverage checks the encoding and both devices’ session settings. Architecture alignment checks that the two endpoints belong to Gray interfaces. [Snapshot coverage](../TDN/Models/ForwardingModel.lean)

The MSC architecture supplies Red networks as source entries and specifies the intended tunnel endpoints. For each declared MACsec tunnel, the architecture must identify an observed MKA peer record with the same tunnel ID, sender, and receiver. L2Tunnel tunnel endpoints must resolve to Gray interfaces. These checks connect the security design to the snapshot. [MSC alignment](../TDN/Requirements/MscComplianceSchema.lean)

<details>
<summary>All 56 named declarations in ForwardingModel</summary>

| Kind | Declaration |
| --- | --- |
| `inductive` | [`TrafficClass`](../TDN/Models/ForwardingModel.lean#L9) |
| `inductive` | [`PayloadOrigin`](../TDN/Models/ForwardingModel.lean#L13) |
| `structure` | [`PayloadId`](../TDN/Models/ForwardingModel.lean#L19) |
| `def` | [`PayloadCode`](../TDN/Models/ForwardingModel.lean#L24) |
| `inductive` | [`ProtectionSession`](../TDN/Models/ForwardingModel.lean#L27) |
| `inductive` | [`NetworkEvent`](../TDN/Models/ForwardingModel.lean#L32) |
| `def` | [`MACsecKeyMaterialMatches`](../TDN/Models/ForwardingModel.lean#L58) |
| `inductive` | [`IpsecSaDirection`](../TDN/Models/ForwardingModel.lean#L64) |
| `structure` | [`IpsecLocalSa`](../TDN/Models/ForwardingModel.lean#L68) |
| `structure` | [`IpsecTransform`](../TDN/Models/ForwardingModel.lean#L76) |
| `structure` | [`IpsecKeyMaterial`](../TDN/Models/ForwardingModel.lean#L85) |
| `def` | [`IpsecKeyMaterial.Valid`](../TDN/Models/ForwardingModel.lean#L92) |
| `def` | [`IPsecKeyMaterialMatches`](../TDN/Models/ForwardingModel.lean#L103) |
| `structure` | [`DeviceExecutionBinding`](../TDN/Models/ForwardingModel.lean#L108) |
| `structure` | [`HistoricalEvent`](../TDN/Models/ForwardingModel.lean#L127) |
| `def` | [`HistoricalEvent.SetupOnly`](../TDN/Models/ForwardingModel.lean#L138) |
| `structure` | [`ObservedHistory`](../TDN/Models/ForwardingModel.lean#L148) |
| `def` | [`ObservedHistory.Events`](../TDN/Models/ForwardingModel.lean#L155) |
| `def` | [`HistoricalEvent.DirectPrecedes`](../TDN/Models/ForwardingModel.lean#L158) |
| `def` | [`ObservedHistory.DependencyValid`](../TDN/Models/ForwardingModel.lean#L167) |
| `def` | [`ObservedHistory.CausallyBefore`](../TDN/Models/ForwardingModel.lean#L171) |
| `def` | [`ObservedHistory.Valid`](../TDN/Models/ForwardingModel.lean#L175) |
| `structure` | [`MacsecHistoryInstallation`](../TDN/Models/ForwardingModel.lean#L183) |
| `structure` | [`ForwardingModel`](../TDN/Models/ForwardingModel.lean#L197) |
| `abbrev` | [`ForwardingModel.ForwardsAlongTrace`](../TDN/Models/ForwardingModel.lean#L207) |
| `def` | [`DeviceExecutionBinding.LayerIds`](../TDN/Models/ForwardingModel.lean#L211) |
| `def` | [`DeviceExecutionBinding.SessionTunnel`](../TDN/Models/ForwardingModel.lean#L218) |
| `def` | [`BodySessions`](../TDN/Models/ForwardingModel.lean#L223) |
| `def` | [`DeviceExecutionBinding.OperationEvents`](../TDN/Models/ForwardingModel.lean#L230) |
| `def` | [`DeviceExecutionBinding.SourceEvents`](../TDN/Models/ForwardingModel.lean#L302) |
| `def` | [`DeviceExecutionBinding.RequiredEvents`](../TDN/Models/ForwardingModel.lean#L316) |
| `def` | [`NetworkEvent.NetworkOperation`](../TDN/Models/ForwardingModel.lean#L320) |
| `def` | [`DeviceExecutionBinding.MACsecKeyInventory`](../TDN/Models/ForwardingModel.lean#L326) |
| `def` | [`IpsecLocalSa.InstalledAt`](../TDN/Models/ForwardingModel.lean#L333) |
| `def` | [`IpsecLocalSa.OutboundSaTuple`](../TDN/Models/ForwardingModel.lean#L340) |
| `def` | [`IpsecLocalSa.InboundSaTuple`](../TDN/Models/ForwardingModel.lean#L348) |
| `def` | [`DeviceExecutionBinding.IPsecKeyInventory`](../TDN/Models/ForwardingModel.lean#L355) |
| `def` | [`DeviceExecutionBinding.MacsecDecryptKeys`](../TDN/Models/ForwardingModel.lean#L377) |
| `def` | [`DeviceExecutionBinding.IpsecDecryptKeys`](../TDN/Models/ForwardingModel.lean#L388) |
| `def` | [`DeviceExecutionBinding.MacsecValidationKeys`](../TDN/Models/ForwardingModel.lean#L398) |
| `def` | [`DeviceExecutionBinding.AcceptedStep`](../TDN/Models/ForwardingModel.lean#L410) |
| `def` | [`ForwardingModel.Faithful`](../TDN/Models/ForwardingModel.lean#L418) |
| `def` | [`ForwardingModel.DeviceStepCoverage`](../TDN/Models/ForwardingModel.lean#L430) |
| `def` | [`ForwardingModel.TraceEvents`](../TDN/Models/ForwardingModel.lean#L437) |
| `def` | [`MacsecHistoryInstallation.Bound`](../TDN/Models/ForwardingModel.lean#L441) |
| `def` | [`ForwardingModel.AllTraces`](../TDN/Models/ForwardingModel.lean#L462) |
| `def` | [`Before`](../TDN/Models/ForwardingModel.lean#L467) |
| `def` | [`BeforeEvery`](../TDN/Models/ForwardingModel.lean#L470) |
| `def` | [`SourceOutputPhase`](../TDN/Models/ForwardingModel.lean#L473) |
| `def` | [`DeviceExecutionBinding.SourceState`](../TDN/Models/ForwardingModel.lean#L477) |
| `structure` | [`SourceScope`](../TDN/Models/ForwardingModel.lean#L488) |
| `def` | [`ForwardingModel.CoversSources`](../TDN/Models/ForwardingModel.lean#L494) |
| `structure` | [`DeviceExecutionBinding.ProcessingBound`](../TDN/Models/ForwardingModel.lean#L519) |
| `structure` | [`ForwardingModel.CoversSnapshot`](../TDN/Models/ForwardingModel.lean#L538) |
| `theorem` | [`ForwardingModel.CoversSnapshot.interfacesCovered`](../TDN/Models/ForwardingModel.lean#L560) |
| `theorem` | [`ForwardingModel.CoversSnapshot.physicalLink`](../TDN/Models/ForwardingModel.lean#L568) |

</details>

### Waypointing

Source: [Waypointing.lean](../TDN/Models/Waypointing.lean). Namespace: `TDN.Waypointing`.

`Waypointing` turns an edge-level check into a statement about every finite path. You supply the graph, a predicate identifying the acceptable waypoints, and a `region` label for each node. Firewalls are one application of that waypoint set. [`Avoiding`](../TDN/Models/Waypointing.lean#L5) permits an edge only when its destination is outside the waypoint set; the theorems separately require a starting node outside that set.

[`waypoint_free_path_preserves_region`](../TDN/Models/Waypointing.lean#L15) proves that a path avoiding the waypoints preserves its starting label when every edge outside the waypoint set does so. [`waypointing_of_edge_invariant`](../TDN/Models/Waypointing.lean#L24) then excludes waypoint-free paths between differently labeled endpoints. [`path_avoids_absent_waypoints`](../TDN/Models/Waypointing.lean#L32) establishes that every graph path avoids the waypoint set when that set is empty. A requirement proof can combine that result with an existing connection to show that a mandatory waypoint must exist.

A new topology supplies new edges and labels. The proofs stay unchanged. The graph must include every connection relevant to the claimed path property.



<details>
<summary>All 6 named declarations in Waypointing</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`Avoiding`](../TDN/Models/Waypointing.lean#L5) |
| `abbrev` | [`ReachableByLinks`](../TDN/Models/Waypointing.lean#L8) |
| `abbrev` | [`ReachableWithoutWaypoint`](../TDN/Models/Waypointing.lean#L11) |
| `theorem` | [`waypoint_free_path_preserves_region`](../TDN/Models/Waypointing.lean#L15) |
| `theorem` | [`waypointing_of_edge_invariant`](../TDN/Models/Waypointing.lean#L24) |
| `lemma` | [`path_avoids_absent_waypoints`](../TDN/Models/Waypointing.lean#L32) |

</details>

### DisjointAddressRanges

Source: [DisjointAddressRanges.lean](../TDN/Models/DisjointAddressRanges.lean). Namespace: `TDN.Addressing`.

`DisjointAddressRanges` associates inclusive numeric address ranges with arbitrary labels. [`Range`](../TDN/Models/DisjointAddressRanges.lean#L6) stores `low`, `high`, and `label`; [`Contains`](../TDN/Models/DisjointAddressRanges.lean#L12) tests membership, and [`Owns`](../TDN/Models/DisjointAddressRanges.lean#L15) connects an address to the label of a containing range.

[`Separated`](../TDN/Models/DisjointAddressRanges.lean#L18) requires ranges with different labels to be disjoint. [`separated_ranges_unique_label`](../TDN/Models/DisjointAddressRanges.lean#L21) proves that an address cannot belong to two different labels under that condition. A network can use security levels or tenant identifiers as labels. The importer must supply the ranges and their intended labels; the library proves the relationship between those supplied records.



<details>
<summary>All 5 named declarations in DisjointAddressRanges</summary>

| Kind | Declaration |
| --- | --- |
| `structure` | [`Range`](../TDN/Models/DisjointAddressRanges.lean#L6) |
| `def` | [`Contains`](../TDN/Models/DisjointAddressRanges.lean#L12) |
| `def` | [`Owns`](../TDN/Models/DisjointAddressRanges.lean#L15) |
| `def` | [`Separated`](../TDN/Models/DisjointAddressRanges.lean#L18) |
| `theorem` | [`separated_ranges_unique_label`](../TDN/Models/DisjointAddressRanges.lean#L21) |

</details>

### UnifiedIpv4Ipv6AddressKey

Source: [UnifiedIpv4Ipv6AddressKey.lean](../TDN/Models/UnifiedIpv4Ipv6AddressKey.lean). Namespace: `TDN.InternetAddresses`.

`UnifiedIpv4Ipv6AddressKey` gives IPv4 and IPv6 addresses distinct numeric representations. [`encode4`](../TDN/Models/UnifiedIpv4Ipv6AddressKey.lean#L6) uses the value of a bounded 32-bit address. [`encode6`](../TDN/Models/UnifiedIpv4Ipv6AddressKey.lean#L7) adds `2^128` to a bounded 128-bit address. The three encoding theorems prove that each encoding preserves address identity and that the two families never collide.

[`headerWords`](../TDN/Models/UnifiedIpv4Ipv6AddressKey.lean#L24) returns five for an IPv4 key and zero for other keys. [`ipv6_has_no_ipv4_ihl`](../TDN/Models/UnifiedIpv4Ipv6AddressKey.lean#L26) verifies the IPv6 case. The function supplies the modeled base-header length when creating an outer header. It does not parse arbitrary IPv4 options or IPv6 extension headers.



<details>
<summary>All 7 named declarations in UnifiedIpv4Ipv6AddressKey</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`encode4`](../TDN/Models/UnifiedIpv4Ipv6AddressKey.lean#L6) |
| `def` | [`encode6`](../TDN/Models/UnifiedIpv4Ipv6AddressKey.lean#L7) |
| `theorem` | [`families_have_disjoint_keys`](../TDN/Models/UnifiedIpv4Ipv6AddressKey.lean#L9) |
| `theorem` | [`ipv4_encoding_injective`](../TDN/Models/UnifiedIpv4Ipv6AddressKey.lean#L15) |
| `theorem` | [`ipv6_encoding_injective`](../TDN/Models/UnifiedIpv4Ipv6AddressKey.lean#L18) |
| `def` | [`headerWords`](../TDN/Models/UnifiedIpv4Ipv6AddressKey.lean#L24) |
| `theorem` | [`ipv6_has_no_ipv4_ihl`](../TDN/Models/UnifiedIpv4Ipv6AddressKey.lean#L26) |

</details>

### OrderedAclFilter

Source: [OrderedAclFilter.lean](../TDN/Models/OrderedAclFilter.lean). Namespace: `TDN.Filter`.

`OrderedAclFilter` evaluates an ordered list of rules. Each [`Rule`](../TDN/Models/OrderedAclFilter.lean#L9) contains a Boolean match function and an allow-or-deny [`Verdict`](../TDN/Models/OrderedAclFilter.lean#L5). [`evaluate`](../TDN/Models/OrderedAclFilter.lean#L13) returns the verdict of the first matching rule, or the supplied fallback when every rule misses.

[`default_deny_sound`](../TDN/Models/OrderedAclFilter.lean#L31) proves that every accepted packet has a desired property when the fallback denies traffic and every allow rule guarantees that property. [`rejects_outside_allowlist`](../TDN/Models/OrderedAclFilter.lean#L38) gives the corresponding rejection result. [`accepts_at_first_matching_rule`](../TDN/Models/OrderedAclFilter.lean#L61) proves positive acceptance after checking that earlier rules miss. [`denying_prefix_blocks`](../TDN/Models/OrderedAclFilter.lean#L69) proves rejection when an initial sequence of deny rules contains a match. [`HasUsefulTraffic`](../TDN/Models/OrderedAclFilter.lean#L46) states that at least one useful packet is accepted; a caller must supply that witness.

The packet type and match functions are parameters, so the results apply to several policy models.



<details>
<summary>All 10 named declarations in OrderedAclFilter</summary>

| Kind | Declaration |
| --- | --- |
| `inductive` | [`Verdict`](../TDN/Models/OrderedAclFilter.lean#L5) |
| `structure` | [`FirstMatchRule`](../TDN/Models/OrderedAclFilter.lean#L9) |
| `def` | [`evaluate`](../TDN/Models/OrderedAclFilter.lean#L13) |
| `lemma` | [`allowed_has_matching_allow`](../TDN/Models/OrderedAclFilter.lean#L18) |
| `theorem` | [`default_deny_sound`](../TDN/Models/OrderedAclFilter.lean#L31) |
| `theorem` | [`rejects_outside_allowlist`](../TDN/Models/OrderedAclFilter.lean#L38) |
| `def` | [`HasUsefulTraffic`](../TDN/Models/OrderedAclFilter.lean#L46) |
| `lemma` | [`evaluate_skips_nonmatching_prefix`](../TDN/Models/OrderedAclFilter.lean#L50) |
| `theorem` | [`accepts_at_first_matching_rule`](../TDN/Models/OrderedAclFilter.lean#L61) |
| `theorem` | [`denying_prefix_blocks`](../TDN/Models/OrderedAclFilter.lean#L69) |

</details>

### IpsecAndAclRuleModel

Source: [IpsecAndAclRuleModel.lean](../TDN/Models/IpsecAndAclRuleModel.lean). Namespace: `TDN.PacketPolicy`.

`IpsecAndAclRuleModel` supplies the concrete packet fields and rule conditions used by the execution models. [`Packet`](../TDN/Models/IpsecAndAclRuleModel.lean#L5) includes addresses, protocol, interfaces, transport ports, header fields, connection state, and inbound/outbound IPsec-policy identifiers. [`MatchCondition`](../TDN/Models/IpsecAndAclRuleModel.lean#L98) describes one condition on those fields. A [`Rule`](../TDN/Models/IpsecAndAclRuleModel.lean#L159) matches only when every atom holds.

[`Rule.toFilter`](../TDN/Models/IpsecAndAclRuleModel.lean#L164) connects those records to the ordered evaluator in `OrderedAclFilter`. [`matching_condition`](../TDN/Models/IpsecAndAclRuleModel.lean#L170) recovers any atom's condition from a successful match. [`RequiresIpsecPolicyMatch`](../TDN/Models/IpsecAndAclRuleModel.lean#L184) requires the appropriate interface direction and an inbound or outbound policy condition. [`forwarding_policy_protects`](../TDN/Models/IpsecAndAclRuleModel.lean#L214) proves that every accepted packet has one of those guarded directions when every allow rule is guarded and the fallback denies traffic.

The result concerns policy metadata on the modeled packet. The execution modules connect outbound policy selection to an encryption operation and installed state.

The boundary proofs also inspect packet contents. `IKEHeader` checks the represented IKE version and message length. The UDP framing conditions distinguish IKE and encapsulated ESP, account for IPv4 header options, and handle reply ports explicitly. `MKAFraming` checks the supported Ethernet control-frame layout and actor identity. Size and byte-field matchConditions let ordered filter rules impose the same conditions. These checks establish the listed packet-format conditions; authentication depends on the separate protocol and credential models.

Imported modules include [OrderedAclFilter](../TDN/Models/OrderedAclFilter.lean).

<details>
<summary>All 20 named declarations in IpsecAndAclRuleModel</summary>

| Kind | Declaration |
| --- | --- |
| `structure` | [`Packet`](../TDN/Models/IpsecAndAclRuleModel.lean#L5) |
| `def` | [`IKEHeader`](../TDN/Models/IpsecAndAclRuleModel.lean#L28) |
| `def` | [`Packet.IPv4FragmentOffsetDecoded`](../TDN/Models/IpsecAndAclRuleModel.lean#L38) |
| `def` | [`Packet.IPsecUDPFraming`](../TDN/Models/IpsecAndAclRuleModel.lean#L43) |
| `def` | [`Packet.IPsecUDPFramingWithOptions`](../TDN/Models/IpsecAndAclRuleModel.lean#L58) |
| `def` | [`Packet.IPsecUDPReplyFramingWithOptions`](../TDN/Models/IpsecAndAclRuleModel.lean#L74) |
| `def` | [`byteField`](../TDN/Models/IpsecAndAclRuleModel.lean#L84) |
| `def` | [`Packet.MKAFraming`](../TDN/Models/IpsecAndAclRuleModel.lean#L87) |
| `inductive` | [`MatchCondition`](../TDN/Models/IpsecAndAclRuleModel.lean#L98) |
| `def` | [`MatchCondition.matchesPacket`](../TDN/Models/IpsecAndAclRuleModel.lean#L126) |
| `structure` | [`PacketAclRule`](../TDN/Models/IpsecAndAclRuleModel.lean#L159) |
| `def` | [`PacketAclRule.toFilter`](../TDN/Models/IpsecAndAclRuleModel.lean#L164) |
| `abbrev` | [`AclAllows`](../TDN/Models/IpsecAndAclRuleModel.lean#L167) |
| `lemma` | [`matching_condition`](../TDN/Models/IpsecAndAclRuleModel.lean#L170) |
| `def` | [`OutboundGuard`](../TDN/Models/IpsecAndAclRuleModel.lean#L176) |
| `def` | [`InboundGuard`](../TDN/Models/IpsecAndAclRuleModel.lean#L180) |
| `def` | [`RequiresIpsecPolicyMatch`](../TDN/Models/IpsecAndAclRuleModel.lean#L184) |
| `def` | [`ProtectedForward`](../TDN/Models/IpsecAndAclRuleModel.lean#L195) |
| `lemma` | [`guarded_rule_protects`](../TDN/Models/IpsecAndAclRuleModel.lean#L199) |
| `theorem` | [`forwarding_policy_protects`](../TDN/Models/IpsecAndAclRuleModel.lean#L214) |

Explicit instances:

- [Instance at line 34](../TDN/Models/IpsecAndAclRuleModel.lean#L34)
- [Instance at line 54](../TDN/Models/IpsecAndAclRuleModel.lean#L54)
- [Instance at line 69](../TDN/Models/IpsecAndAclRuleModel.lean#L69)
- [Instance at line 79](../TDN/Models/IpsecAndAclRuleModel.lean#L79)
- [Instance at line 94](../TDN/Models/IpsecAndAclRuleModel.lean#L94)
- [Instance at line 156](../TDN/Models/IpsecAndAclRuleModel.lean#L156)
- [Instance at line 187](../TDN/Models/IpsecAndAclRuleModel.lean#L187)

</details>

### IpHeaderAclGuards

Source: [IpHeaderAclGuards.lean](../TDN/Models/IpHeaderAclGuards.lean). Namespace: `TDN.PacketPolicy`.

`IpHeaderAclGuards` derives header restrictions from the matchConditions in every allow rule. [`ProtocolGuard`](../TDN/Models/IpHeaderAclGuards.lean#L5) selects an allowed protocol. [`ImmediateHeaderGuard`](../TDN/Models/IpHeaderAclGuards.lean#L40) restricts the immediate IPv6 next-header field. [`UnicastGuard`](../TDN/Models/IpHeaderAclGuards.lean#L12) either excludes the external interface or excludes a specified destination interval.

[`accepted_protocol`](../TDN/Models/IpHeaderAclGuards.lean#L30), [`accepted_immediate_header`](../TDN/Models/IpHeaderAclGuards.lean#L47), and [`accepted_header_words`](../TDN/Models/IpHeaderAclGuards.lean#L56) prove the corresponding restriction for any accepted packet. [`accepted_external_unicast`](../TDN/Models/IpHeaderAclGuards.lean#L64) excludes the supplied destination interval for traffic entering through the external interface. A caller supplies the interval to exclude, such as a multicast range. All four results use default-deny evaluation and checks over the complete allow-rule list.

Imported modules include [IpsecAndAclRuleModel](../TDN/Models/IpsecAndAclRuleModel.lean).

<details>
<summary>All 8 named declarations in IpHeaderAclGuards</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`ProtocolGuard`](../TDN/Models/IpHeaderAclGuards.lean#L5) |
| `def` | [`UnicastGuard`](../TDN/Models/IpHeaderAclGuards.lean#L12) |
| `abbrev` | [`DefaultDenyAllows`](../TDN/Models/IpHeaderAclGuards.lean#L27) |
| `theorem` | [`accepted_protocol`](../TDN/Models/IpHeaderAclGuards.lean#L30) |
| `def` | [`ImmediateHeaderGuard`](../TDN/Models/IpHeaderAclGuards.lean#L40) |
| `theorem` | [`accepted_immediate_header`](../TDN/Models/IpHeaderAclGuards.lean#L47) |
| `theorem` | [`accepted_header_words`](../TDN/Models/IpHeaderAclGuards.lean#L56) |
| `theorem` | [`accepted_external_unicast`](../TDN/Models/IpHeaderAclGuards.lean#L64) |

Explicit instances:

- [Instance at line 8](../TDN/Models/IpHeaderAclGuards.lean#L8)
- [Instance at line 18](../TDN/Models/IpHeaderAclGuards.lean#L18)
- [Instance at line 43](../TDN/Models/IpHeaderAclGuards.lean#L43)

</details>

## IP packet execution

[DeviceDatapath](#devicedatapath), [MultiProtocolEncapPreservation](#multiprotocolencappreservation), [PerHopForwardingChecks](#perhopforwardingchecks), [TableDrivenDataPlane](#tabledrivendataplane), [RouteAwareAclChecks](#routeawareaclchecks), [IpEnclaveForwarding](#ipenclaveforwarding), [TableDrivenEnclaveChecks](#tabledrivenenclavechecks), [TunnelSaOriginAttribution](#tunnelsaoriginattribution), [InboundIpsecSelectorPreservation](#inboundipsecselectorpreservation), [MultiProtocolBoundaryDecryption](#multiprotocolboundarydecryption), [EncapDecapBalance](#encapdecapbalance), [MultiProtocolEncryptionEvents](#multiprotocolencryptionevents), [BlackTransitPayloadOpacity](#blacktransitpayloadopacity)

### IpForwardingTables

Source: [IpForwardingTables.lean](../TDN/Models/IpForwardingTables.lean).

A forwarding table records the candidate routes, firewall chains, IPsec policies and installed security associations for each interface. Both packet representations read the same physical links and bridge connections. `SelectedFibRoute` checks the policy-table priority, destination prefix length and route metric. Tied routes can each be selected.

<details>
<summary>All 17 named declarations in IpForwardingTables</summary>

| Kind | Declaration |
| --- | --- |
| `structure` | [`EspSaTuple`](../TDN/Models/IpForwardingTables.lean#L7) |
| `inductive` | [`DatapathStage`](../TDN/Models/IpForwardingTables.lean#L14) |
| `structure` | [`IpsecPolicy`](../TDN/Models/IpForwardingTables.lean#L19) |
| `structure` | [`InstalledSa`](../TDN/Models/IpForwardingTables.lean#L32) |
| `def` | [`saMatchesPolicy`](../TDN/Models/IpForwardingTables.lean#L39) |
| `def` | [`IpsecPolicy.saTuple`](../TDN/Models/IpForwardingTables.lean#L44) |
| `def` | [`IpsecPolicy.matches`](../TDN/Models/IpForwardingTables.lean#L47) |
| `def` | [`lookupSpdPolicies`](../TDN/Models/IpForwardingTables.lean#L51) |
| `structure` | [`FibRoute`](../TDN/Models/IpForwardingTables.lean#L56) |
| `def` | [`FibRoute.matches`](../TDN/Models/IpForwardingTables.lean#L66) |
| `def` | [`SelectedFibRoute`](../TDN/Models/IpForwardingTables.lean#L69) |
| `def` | [`routePriorityAllows`](../TDN/Models/IpForwardingTables.lean#L75) |
| `lemma` | [`route_priority_transitive`](../TDN/Models/IpForwardingTables.lean#L84) |
| `structure` | [`DataPlaneModel`](../TDN/Models/IpForwardingTables.lean#L103) |
| `abbrev` | [`DataPlaneModel.link`](../TDN/Models/IpForwardingTables.lean#L126) |
| `abbrev` | [`DataPlaneModel.bridge`](../TDN/Models/IpForwardingTables.lean#L129) |
| `lemma` | [`matched_policy_is_configured`](../TDN/Models/IpForwardingTables.lean#L132) |

Explicit instances:

- [Instance at line 80](../TDN/Models/IpForwardingTables.lean#L80)

</details>

### PerHopForwardingChecks

Source: [PerHopForwardingChecks.lean](../TDN/Models/PerHopForwardingChecks.lean). Namespace: `TDN.DataPlaneForwarding`.

`PerHopForwardingChecks` reduces a packet-dependent stack obligation to checks on rule records. [`IfaceCompatible`](../TDN/Models/PerHopForwardingChecks.lean#L6) checks interface constraints. [`ImpossibleAuthentication`](../TDN/Models/PerHopForwardingChecks.lean#L12) finds an inbound-policy requirement absent from the known authentication list. [`ExcludesSelector`](../TDN/Models/PerHopForwardingChecks.lean#L22) finds address ranges that cannot match a policy. [`HasOutboundGuard`](../TDN/Models/PerHopForwardingChecks.lean#L17) identifies a required outbound policy.

[`RuleStackCheck`](../TDN/Models/PerHopForwardingChecks.lean#L82) combines those tests: either the rule cannot apply, or plain and encrypted forwarding produce the required stack. [`checked_rule_stack_effect`](../TDN/Models/PerHopForwardingChecks.lean#L90) proves that conclusion for a matching rule. [`checked_hook_stack_effect`](../TDN/Models/PerHopForwardingChecks.lean#L121) extends the argument to an accepted packet under a default-deny rule list. The checks are sufficient conditions; a failure can require a more precise argument about why a rule is unreachable.

Imported modules include [IpInterfaceConditions](../TDN/Models/Datapath/IpInterfaceConditions.lean).

<details>
<summary>All 10 named declarations in PerHopForwardingChecks</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`IfaceCompatible`](../TDN/Models/PerHopForwardingChecks.lean#L6) |
| `def` | [`ImpossibleAuthentication`](../TDN/Models/PerHopForwardingChecks.lean#L12) |
| `def` | [`HasOutboundGuard`](../TDN/Models/PerHopForwardingChecks.lean#L17) |
| `def` | [`ExcludesSelector`](../TDN/Models/PerHopForwardingChecks.lean#L22) |
| `lemma` | [`matched_ifaces_compatible`](../TDN/Models/PerHopForwardingChecks.lean#L56) |
| `lemma` | [`matching_authentication_possible`](../TDN/Models/PerHopForwardingChecks.lean#L63) |
| `lemma` | [`excluded_selector_cannot_match`](../TDN/Models/PerHopForwardingChecks.lean#L70) |
| `def` | [`RuleStackCheck`](../TDN/Models/PerHopForwardingChecks.lean#L82) |
| `lemma` | [`checked_rule_stack_effect`](../TDN/Models/PerHopForwardingChecks.lean#L90) |
| `theorem` | [`checked_hook_stack_effect`](../TDN/Models/PerHopForwardingChecks.lean#L121) |

Explicit instances:

- [Instance at line 29](../TDN/Models/PerHopForwardingChecks.lean#L29)
- [Instance at line 35](../TDN/Models/PerHopForwardingChecks.lean#L35)
- [Instance at line 42](../TDN/Models/PerHopForwardingChecks.lean#L42)
- [Instance at line 48](../TDN/Models/PerHopForwardingChecks.lean#L48)

</details>

### TableDrivenDataPlane

Source: [TableDrivenDataPlane.lean](../TDN/Models/TableDrivenDataPlane.lean). Namespace: `TDN.DataPlaneForwarding`.

`TableDrivenDataPlane` builds `DataPlaneForwarding.DataPlaneModel` from finite lists of devices, interfaces, routes, links, and switch connections. [`DeviceData`](../TDN/Models/Datapath/InterfaceTables.lean#L5) holds policies, rules, installed state, local addresses, and a recipient domain. [`IfaceData`](../TDN/Models/Datapath/InterfaceTables.lean#L18) holds its owner, interface name, expected stack, and whether it originates payload traffic. [`deviceAt`](../TDN/Models/Datapath/InterfaceTables.lean#L25) and [`ifaceAt`](../TDN/Models/Datapath/InterfaceTables.lean#L28) return default records for indices outside their lists.

[`possibleAuthentications`](../TDN/Models/TableDrivenDataPlane.lean#L18) enumerates the empty authentication list and the singleton lists allowed by the inbound policies and interface stack. [`TableDrivenForwardChecks`](../TDN/Models/TableDrivenDataPlane.lean#L48), [`TableDrivenOutputChecks`](../TDN/Models/TableDrivenDataPlane.lean#L89), and [`TableDrivenOuterRoutes`](../TDN/Models/TableDrivenDataPlane.lean#L122) state checks over finite records. The soundness theorems prove that those checks imply the corresponding obligations for arbitrary modeled packets. [`local_stack_conditions_of_finite_checks`](../TDN/Models/TableDrivenDataPlane.lean#L156) assembles the results into [MultiProtocolEncapPreservation](../TDN/Models/MultiProtocolEncapPreservation.lean).

The checks include default records because the general configuration accepts any natural-number interface index. Snapshot applications can prove the finite propositions with `by native_decide`, then reuse the general soundness theorems.

Imported modules include [PerHopForwardingChecks](../TDN/Models/PerHopForwardingChecks.lean), [InterfaceTables](../TDN/Models/Datapath/InterfaceTables.lean).

<details>
<summary>All 13 named declarations in TableDrivenDataPlane</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`expectedEncapStackFromRecords`](../TDN/Models/TableDrivenDataPlane.lean#L6) |
| `lemma` | [`iface_at_member_or_default`](../TDN/Models/TableDrivenDataPlane.lean#L9) |
| `def` | [`possibleAuthentications`](../TDN/Models/TableDrivenDataPlane.lean#L18) |
| `lemma` | [`valid_authentication_in_finite_list`](../TDN/Models/TableDrivenDataPlane.lean#L21) |
| `def` | [`RecordRuleCheck`](../TDN/Models/TableDrivenDataPlane.lean#L36) |
| `def` | [`TableDrivenForwardChecks`](../TDN/Models/TableDrivenDataPlane.lean#L48) |
| `theorem` | [`table_driven_forward_checks_sound`](../TDN/Models/TableDrivenDataPlane.lean#L58) |
| `def` | [`TableDrivenOutputChecks`](../TDN/Models/TableDrivenDataPlane.lean#L89) |
| `theorem` | [`table_driven_output_checks_sound`](../TDN/Models/TableDrivenDataPlane.lean#L97) |
| `def` | [`TableDrivenOuterRoutes`](../TDN/Models/TableDrivenDataPlane.lean#L122) |
| `theorem` | [`table_driven_outer_routes_sound`](../TDN/Models/TableDrivenDataPlane.lean#L132) |
| `lemma` | [`device_at_member_or_default`](../TDN/Models/TableDrivenDataPlane.lean#L147) |
| `theorem` | [`local_stack_conditions_of_finite_checks`](../TDN/Models/TableDrivenDataPlane.lean#L156) |

Explicit instances:

- [Instance at line 45](../TDN/Models/TableDrivenDataPlane.lean#L45)
- [Instance at line 55](../TDN/Models/TableDrivenDataPlane.lean#L55)
- [Instance at line 94](../TDN/Models/TableDrivenDataPlane.lean#L94)
- [Instance at line 129](../TDN/Models/TableDrivenDataPlane.lean#L129)

</details>

### RouteAwareAclChecks

Source: [RouteAwareAclChecks.lean](../TDN/Models/RouteAwareAclChecks.lean). Namespace: `TDN.DataPlaneForwarding`.

`RouteAwareAclChecks` uses the selected route to narrow the forwarding-rule check. [`ExcludesRoute`](../TDN/Models/RouteAwareAclChecks.lean#L5) detects a rule whose destination range cannot intersect a route. [`withRoute`](../TDN/Models/RouteAwareAclChecks.lean#L27) adds the route's destination range to the rule's conditions for the proof.

[`TableDrivenRoutedForwardChecks`](../TDN/Models/RouteAwareAclChecks.lean#L38) examines route, authentication, and allow-rule combinations. Each combination must be impossible or satisfy the stack check with the route restriction included. [`table_driven_routed_forward_checks_sound`](../TDN/Models/RouteAwareAclChecks.lean#L53) proves the packet-level conclusion. [`local_stack_conditions_of_routed_finite_checks`](../TDN/Models/RouteAwareAclChecks.lean#L86) combines those checks with link, switch, output, route-ownership, and post-encryption-route checks. The imported operational rules remain unchanged; the added range is supporting information for the proof.

Imported modules include [TableDrivenDataPlane](../TDN/Models/TableDrivenDataPlane.lean).

<details>
<summary>All 7 named declarations in RouteAwareAclChecks</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`ExcludesRoute`](../TDN/Models/RouteAwareAclChecks.lean#L5) |
| `lemma` | [`matching_route_not_excluded`](../TDN/Models/RouteAwareAclChecks.lean#L17) |
| `def` | [`withRoute`](../TDN/Models/RouteAwareAclChecks.lean#L27) |
| `lemma` | [`matches_with_route`](../TDN/Models/RouteAwareAclChecks.lean#L30) |
| `def` | [`TableDrivenRoutedForwardChecks`](../TDN/Models/RouteAwareAclChecks.lean#L38) |
| `theorem` | [`table_driven_routed_forward_checks_sound`](../TDN/Models/RouteAwareAclChecks.lean#L53) |
| `theorem` | [`local_stack_conditions_of_routed_finite_checks`](../TDN/Models/RouteAwareAclChecks.lean#L86) |

Explicit instances:

- [Instance at line 10](../TDN/Models/RouteAwareAclChecks.lean#L10)
- [Instance at line 48](../TDN/Models/RouteAwareAclChecks.lean#L48)

</details>

### IpEnclaveForwarding

Source: [IpEnclaveForwarding.lean](../TDN/Models/IpEnclaveForwarding.lean).

The invariant records where packets from an enclave can travel and which layers protect them at each stage. A local proof covers each IPv4 or IPv6 forwarding step in the shared device engine. Induction carries the invariant through a finite execution, including plaintext delivery.

<details>
<summary>All 17 named declarations in IpEnclaveForwarding</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`EnclaveProcessing`](../TDN/Models/IpEnclaveForwarding.lean#L9) |
| `def` | [`EnclaveInvariant`](../TDN/Models/IpEnclaveForwarding.lean#L13) |
| `lemma` | [`accepted_enclave_hook`](../TDN/Models/IpEnclaveForwarding.lean#L32) |
| `lemma` | [`_root_.TDN.DeviceDatapath.receive_preserves_enclave`](../TDN/Models/IpEnclaveForwarding.lean#L53) |
| `lemma` | [`_root_.TDN.IpRouting.steps_preserves_enclave`](../TDN/Models/IpEnclaveForwarding.lean#L62) |
| `lemma` | [`_root_.TDN.NetfilterAcl.steps_preserves_enclave`](../TDN/Models/IpEnclaveForwarding.lean#L90) |
| `lemma` | [`_root_.TDN.IpsecXfrm.steps_preserves_enclave`](../TDN/Models/IpEnclaveForwarding.lean#L105) |
| `lemma` | [`_root_.TDN.MacsecSecY.steps_preserves_enclave`](../TDN/Models/IpEnclaveForwarding.lean#L134) |
| `lemma` | [`_root_.TDN.L2Tunnel.steps_preserves_enclave`](../TDN/Models/IpEnclaveForwarding.lean#L146) |
| `lemma` | [`_root_.TDN.L2Bridge.steps_preserves_enclave`](../TDN/Models/IpEnclaveForwarding.lean#L154) |
| `lemma` | [`_root_.TDN.L2Bridge.transmit_preserves_enclave`](../TDN/Models/IpEnclaveForwarding.lean#L164) |
| `lemma` | [`_root_.TDN.DeviceDatapath.deliver_preserves_enclave`](../TDN/Models/IpEnclaveForwarding.lean#L174) |
| `lemma` | [`step_preserves_enclave`](../TDN/Models/IpEnclaveForwarding.lean#L186) |
| `lemma` | [`ipsec_step_preserves_enclave`](../TDN/Models/IpEnclaveForwarding.lean#L203) |
| `theorem` | [`initial_enclave_invariant`](../TDN/Models/IpEnclaveForwarding.lean#L209) |
| `theorem` | [`execution_preserves_enclave_invariant`](../TDN/Models/IpEnclaveForwarding.lean#L222) |
| `theorem` | [`ipsec_delivery_stays_in_enclave`](../TDN/Models/IpEnclaveForwarding.lean#L231) |

</details>

### TableDrivenEnclaveChecks

Source: [TableDrivenEnclaveChecks.lean](../TDN/Models/TableDrivenEnclaveChecks.lean). Namespace: `TDN.DataPlaneForwarding`.

`TableDrivenEnclaveChecks` supplies finite checks for the allowed-interface argument. [`RecordDomainCheck`](../TDN/Models/TableDrivenEnclaveChecks.lean#L5) extends the per-rule stack check with permission for the output interface. The forwarding, local-output, and outer-route predicates check the finite device and interface records. [`local_domain_conditions_of_finite_checks`](../TDN/Models/TableDrivenEnclaveChecks.lean#L112) turns the results into [IpEnclaveForwarding](../TDN/Models/IpEnclaveForwarding.lean) for all modeled packets.

[`withEncapStackAnnotations`](../TDN/Models/TableDrivenEnclaveChecks.lean#L159) changes the proof's expected-stack annotations. [`data_plane_ignores_encap_stack_annotations`](../TDN/Models/TableDrivenEnclaveChecks.lean#L170) proves that changing only those annotations leaves `dataPlaneModelFromRecords` unchanged. A network can therefore support several domain-specific stack annotations while retaining the same operational configuration. Every chosen stack annotation still needs its own checked local premises.

Imported modules include [TableDrivenDataPlane](../TDN/Models/TableDrivenDataPlane.lean).

<details>
<summary>All 11 named declarations in TableDrivenEnclaveChecks</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`RecordDomainCheck`](../TDN/Models/TableDrivenEnclaveChecks.lean#L5) |
| `lemma` | [`domain_check_implies_stack_check`](../TDN/Models/TableDrivenEnclaveChecks.lean#L19) |
| `lemma` | [`matched_domain_check_allows_output`](../TDN/Models/TableDrivenEnclaveChecks.lean#L28) |
| `def` | [`TableDrivenDomainForwardChecks`](../TDN/Models/TableDrivenEnclaveChecks.lean#L40) |
| `theorem` | [`table_driven_domain_forward_checks_sound`](../TDN/Models/TableDrivenEnclaveChecks.lean#L53) |
| `def` | [`TableDrivenDomainOutputChecks`](../TDN/Models/TableDrivenEnclaveChecks.lean#L86) |
| `def` | [`TableDrivenDomainOuterRoutes`](../TDN/Models/TableDrivenEnclaveChecks.lean#L98) |
| `theorem` | [`local_domain_conditions_of_finite_checks`](../TDN/Models/TableDrivenEnclaveChecks.lean#L112) |
| `def` | [`withEncapStackAnnotations`](../TDN/Models/TableDrivenEnclaveChecks.lean#L159) |
| `lemma` | [`encap_stack_update_preserves_data_plane_fields`](../TDN/Models/TableDrivenEnclaveChecks.lean#L162) |
| `theorem` | [`data_plane_ignores_encap_stack_annotations`](../TDN/Models/TableDrivenEnclaveChecks.lean#L170) |

Explicit instances:

- [Instance at line 15](../TDN/Models/TableDrivenEnclaveChecks.lean#L15)
- [Instance at line 48](../TDN/Models/TableDrivenEnclaveChecks.lean#L48)
- [Instance at line 93](../TDN/Models/TableDrivenEnclaveChecks.lean#L93)
- [Instance at line 107](../TDN/Models/TableDrivenEnclaveChecks.lean#L107)

</details>

### TunnelSaOriginAttribution

Source: [TunnelSaOriginAttribution.lean](../TDN/Models/TunnelSaOriginAttribution.lean). Namespace: `TDN.DataPlaneForwarding`.

An IPsec sending policy and an installed association identify the sender, receiver, SPI and modeled protection layer. [`ProducedSaTuple`](../TDN/Models/TunnelSaOriginAttribution.lean#L5) records that a tuple can come from such a pair. [`PeerTagAgreement`](../TDN/Models/TunnelSaOriginAttribution.lean#L13) asks matching sender and receiver policies to assign the same layer. Given that agreement, [`wire_match_determines_annotated_sa_tuple`](../TDN/Models/TunnelSaOriginAttribution.lean#L24) uses the SPI and addresses to identify the same modeled association at the receiver.


Imported modules include [TableDrivenDataPlane](../TDN/Models/TableDrivenDataPlane.lean).

<details>
<summary>All 7 named declarations in TunnelSaOriginAttribution</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`ProducedSaTuple`](../TDN/Models/TunnelSaOriginAttribution.lean#L5) |
| `def` | [`SameWireAssociation`](../TDN/Models/TunnelSaOriginAttribution.lean#L10) |
| `def` | [`PeerTagAgreement`](../TDN/Models/TunnelSaOriginAttribution.lean#L13) |
| `def` | [`WireMatchesSaTuple`](../TDN/Models/TunnelSaOriginAttribution.lean#L21) |
| `theorem` | [`wire_match_determines_annotated_sa_tuple`](../TDN/Models/TunnelSaOriginAttribution.lean#L24) |
| `def` | [`TableDrivenPeerTagAgreement`](../TDN/Models/TunnelSaOriginAttribution.lean#L41) |
| `theorem` | [`table_driven_peer_tag_agreement_sound`](../TDN/Models/TunnelSaOriginAttribution.lean#L52) |

Explicit instances:

- [Instance at line 48](../TDN/Models/TunnelSaOriginAttribution.lean#L48)

</details>

### InboundIpsecSelectorPreservation

Source: [InboundIpsecSelectorPreservation.lean](../TDN/Models/InboundIpsecSelectorPreservation.lean). Namespace: `TDN.MultiProtocolForwarding`.

`InboundIpsecSelectorPreservation` records why an inbound policy identifier appears in a state's authentication list. [`AuthenticationMatches`](../TDN/Models/InboundIpsecSelectorPreservation.lean#L6) requires a matching configured inbound policy whose address selectors accept the current packet. [`ProcessingAuthenticationMatches`](../TDN/Models/InboundIpsecSelectorPreservation.lean#L11) applies the condition in the phases that use that metadata.

The step lemma and [`forwarding_preserves_authentication_selectors`](../TDN/Models/InboundIpsecSelectorPreservation.lean#L28) prove that the relationship survives every finite execution from an initially valid state. The result lets later response checks use an authenticated packet's address range when reasoning about a reply to its source.

Imported modules include [IpEnclaveForwarding](../TDN/Models/IpEnclaveForwarding.lean).

<details>
<summary>All 4 named declarations in InboundIpsecSelectorPreservation</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`AuthenticationMatches`](../TDN/Models/InboundIpsecSelectorPreservation.lean#L6) |
| `def` | [`ProcessingAuthenticationMatches`](../TDN/Models/InboundIpsecSelectorPreservation.lean#L11) |
| `lemma` | [`step_preserves_authentication_selectors`](../TDN/Models/InboundIpsecSelectorPreservation.lean#L17) |
| `theorem` | [`forwarding_preserves_authentication_selectors`](../TDN/Models/InboundIpsecSelectorPreservation.lean#L28) |

</details>

### EncapDecapBalance

Source: [EncapDecapBalance.lean](../TDN/Models/EncapDecapBalance.lean). Namespace: `TDN.MultiProtocolForwarding`.

`EncapDecapBalance` counts encryption and decryption operations across a finite execution. [`encapsulationCount`](../TDN/Models/EncapDecapBalance.lean#L7) assigns one to encryption; [`decapsulationCount`](../TDN/Models/EncapDecapBalance.lean#L11) assigns one to decryption. The step lemma relates those counts to the change in envelope depth.

[`forwarding_envelope_balance`](../TDN/Models/EncapDecapBalance.lean#L26) proves that final depth plus decryptions equals initial depth plus encryptions. [`stack_growth_requires_encryptions`](../TDN/Models/EncapDecapBalance.lean#L33) and [`stack_removal_requires_decryptions`](../TDN/Models/EncapDecapBalance.lean#L40) derive lower bounds on the number of operations. The proof counts actions in `DeviceDatapath.Step`. [MultiProtocolEncryptionEvents](../TDN/Models/MultiProtocolEncryptionEvents.lean) identifies which Inner and Outer encryption operations occurred on a path.

Imported modules include [MultiProtocolEncryptionEvents](../TDN/Models/MultiProtocolEncryptionEvents.lean), [TracePushPopBalance](../TDN/Models/TracePushPopBalance.lean).

<details>
<summary>All 6 named declarations in EncapDecapBalance</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`encapsulationCount`](../TDN/Models/EncapDecapBalance.lean#L7) |
| `def` | [`decapsulationCount`](../TDN/Models/EncapDecapBalance.lean#L11) |
| `lemma` | [`step_envelope_balance`](../TDN/Models/EncapDecapBalance.lean#L15) |
| `theorem` | [`forwarding_envelope_balance`](../TDN/Models/EncapDecapBalance.lean#L26) |
| `theorem` | [`stack_growth_requires_encryptions`](../TDN/Models/EncapDecapBalance.lean#L33) |
| `theorem` | [`stack_removal_requires_decryptions`](../TDN/Models/EncapDecapBalance.lean#L40) |

</details>

### BlackTransitPayloadOpacity

Source: [BlackTransitPayloadOpacity.lean](../TDN/Models/BlackTransitPayloadOpacity.lean).

An ESP packet can cross a Black router while its encrypted contents stay hidden. The proofs replace the inner contents and show which receive, route, filter and transmit steps still work. The Black router makes those decisions from the visible packet and the configured tables. The two-hop regression checks a concrete route and transmission. [Regression](../tests/CiphertextTransit.lean)

<details>
<summary>All 21 named declarations in BlackTransitPayloadOpacity</summary>

| Kind | Declaration |
| --- | --- |
| `theorem` | [`no_list_result`](../TDN/Models/BlackTransitPayloadOpacity.lean#L6) |
| `theorem` | [`guard_witness`](../TDN/Models/BlackTransitPayloadOpacity.lean#L8) |
| `def` | [`opaqueBody`](../TDN/Models/BlackTransitPayloadOpacity.lean#L12) |
| `lemma` | [`visible_opaque`](../TDN/Models/BlackTransitPayloadOpacity.lean#L16) |
| `def` | [`withHiddenContent`](../TDN/Models/BlackTransitPayloadOpacity.lean#L19) |
| `def` | [`TransitAction`](../TDN/Models/BlackTransitPayloadOpacity.lean#L22) |
| `def` | [`transit`](../TDN/Models/BlackTransitPayloadOpacity.lean#L26) |
| `def` | [`masked`](../TDN/Models/BlackTransitPayloadOpacity.lean#L29) |
| `lemma` | [`mask_visible`](../TDN/Models/BlackTransitPayloadOpacity.lean#L32) |
| `lemma` | [`mask_policy`](../TDN/Models/BlackTransitPayloadOpacity.lean#L36) |
| `lemma` | [`mask_stage`](../TDN/Models/BlackTransitPayloadOpacity.lean#L40) |
| `lemma` | [`mask_iface`](../TDN/Models/BlackTransitPayloadOpacity.lean#L43) |
| `lemma` | [`mask_receive`](../TDN/Models/BlackTransitPayloadOpacity.lean#L46) |
| `lemma` | [`mask_routing`](../TDN/Models/BlackTransitPayloadOpacity.lean#L53) |
| `lemma` | [`mask_filter`](../TDN/Models/BlackTransitPayloadOpacity.lean#L62) |
| `lemma` | [`no_link_admission`](../TDN/Models/BlackTransitPayloadOpacity.lean#L69) |
| `lemma` | [`same_wire`](../TDN/Models/BlackTransitPayloadOpacity.lean#L73) |
| `lemma` | [`transit_ipsec`](../TDN/Models/BlackTransitPayloadOpacity.lean#L77) |
| `theorem` | [`transit_step_preserves_hidden_content`](../TDN/Models/BlackTransitPayloadOpacity.lean#L101) |
| `theorem` | [`transit_path_preserves_hidden_content`](../TDN/Models/BlackTransitPayloadOpacity.lean#L134) |
| `theorem` | [`recovered_content_follows_checked_transit`](../TDN/Models/BlackTransitPayloadOpacity.lean#L143) |

</details>

## MACsec and mixed-protocol execution

[MacsecPortProtection](#macsecportprotection), [NestedTunnelFrame](#nestedtunnelframe), [MultiProtocolForwarding](#multiprotocolforwarding), [MultiProtocolEncapPreservation](#multiprotocolencappreservation), [TableDrivenMultiProtocolDataPlane](#tabledrivenmultiprotocoldataplane), [MultiProtocolSaOriginAttribution](#multiprotocolsaoriginattribution), [MultiProtocolEncryptionEvents](#multiprotocolencryptionevents), [MultiProtocolBoundaryDecryption](#multiprotocolboundarydecryption), [TableDrivenMultiProtocolAuth](#tabledrivenmultiprotocolauth)

### MacsecPortProtection

Source: [MacsecPortProtection.lean](../TDN/Models/MacsecPortProtection.lean). Namespace: `TDN.LinkProtection`.

`MacsecPortProtection` models the effect of MACsec protection settings on one transmission. [`Config`](../TDN/Models/MacsecPortProtection.lean#L3) records whether the controlled port is enabled, whether frames are protected and encrypted, and the confidentiality offset. [`transmit`](../TDN/Models/MacsecPortProtection.lean#L16) returns no frame, a plain frame, an integrity-only frame, or an encrypted frame according to the settings and active association.

[`every_emitted_frame_is_encrypted`](../TDN/Models/MacsecPortProtection.lean#L30) proves full encryption when protection and encryption are enabled and the offset is zero. [`absent_sa_blocks_data`](../TDN/Models/MacsecPortProtection.lean#L40) proves that protected traffic cannot transmit without an association. [`enabled_sa_emits_encryption`](../TDN/Models/MacsecPortProtection.lean#L45) supplies the positive transmission result. The wrapper records the operation symbolically; the function does not compute ciphertext bytes.



<details>
<summary>All 7 named declarations in MacsecPortProtection</summary>

| Kind | Declaration |
| --- | --- |
| `structure` | [`MacsecPortConfig`](../TDN/Models/MacsecPortProtection.lean#L3) |
| `inductive` | [`WireFrame`](../TDN/Models/MacsecPortProtection.lean#L10) |
| `def` | [`transmit`](../TDN/Models/MacsecPortProtection.lean#L16) |
| `def` | [`FullyEncrypted`](../TDN/Models/MacsecPortProtection.lean#L26) |
| `theorem` | [`every_emitted_frame_is_encrypted`](../TDN/Models/MacsecPortProtection.lean#L30) |
| `theorem` | [`absent_sa_blocks_data`](../TDN/Models/MacsecPortProtection.lean#L40) |
| `theorem` | [`enabled_sa_emits_encryption`](../TDN/Models/MacsecPortProtection.lean#L45) |

</details>

### NestedTunnelFrame

Source: [NestedTunnelFrame.lean](../TDN/Models/NestedTunnelFrame.lean). Namespace: `TDN.LayeredFrame`.

`NestedTunnelFrame` represents nested IPsec, MACsec, and L2 tunnel encapsulation. [`EncapStack`](../TDN/Models/NestedTunnelFrame.lean#L38) can contain an IP datagram, an Ethernet frame, or another body wrapped in one of those three mechanisms. `visibleHeader` returns the currently routable IP header. `protectionLayers` collects only the IPsec and MACsec tags; an L2 tunnel wrapper preserves that list.

[`MacsecAssociation`](../TDN/Models/NestedTunnelFrame.lean#L6) records a tag, SCI, association number, and a local key-generation identifier. [`SameMACWireIdentity`](../TDN/Models/NestedTunnelFrame.lean#L14) compares SCI and association number. [`EthernetTunnelHeader`](../TDN/Models/NestedTunnelFrame.lean#L21) records addresses, ports, and the peer session. [`unwrapL2Tunnel`](../TDN/Models/NestedTunnelFrame.lean#L102) checks the receiving address, remote address, ports, and local session before removing the wrapper.

The lemmas establish the expected header visibility and layer order. [`successful_l2_tunnel_unwrap_preserves_layers`](../TDN/Models/NestedTunnelFrame.lean#L113) proves that successful removal of an L2 tunnel changes no encryption layers. Cryptographic operations remain represented by typed wrappers.

Imported modules include [IpForwardingTables](../TDN/Models/IpForwardingTables.lean), [MacsecPortProtection](../TDN/Models/MacsecPortProtection.lean).

<details>
<summary>All 27 named declarations in NestedTunnelFrame</summary>

| Kind | Declaration |
| --- | --- |
| `structure` | [`MacsecAssociation`](../TDN/Models/NestedTunnelFrame.lean#L6) |
| `def` | [`SameMACWireIdentity`](../TDN/Models/NestedTunnelFrame.lean#L14) |
| `structure` | [`EthernetTunnelHeader`](../TDN/Models/NestedTunnelFrame.lean#L21) |
| `structure` | [`EthernetHeader`](../TDN/Models/NestedTunnelFrame.lean#L31) |
| `inductive` | [`EncapStack`](../TDN/Models/NestedTunnelFrame.lean#L38) |
| `structure` | [`TunnelFrame`](../TDN/Models/NestedTunnelFrame.lean#L49) |
| `def` | [`mkOuterHeader`](../TDN/Models/NestedTunnelFrame.lean#L57) |
| `def` | [`EncapStack.visibleHeader`](../TDN/Models/NestedTunnelFrame.lean#L64) |
| `def` | [`EncapStack.protectionLayers`](../TDN/Models/NestedTunnelFrame.lean#L72) |
| `def` | [`EncapStack.originalHeader`](../TDN/Models/NestedTunnelFrame.lean#L78) |
| `def` | [`EncapStack.originalEthernet`](../TDN/Models/NestedTunnelFrame.lean#L83) |
| `def` | [`EncapStack.isMACsecPdu`](../TDN/Models/NestedTunnelFrame.lean#L88) |
| `lemma` | [`macsec_has_no_routable_inner_header`](../TDN/Models/NestedTunnelFrame.lean#L92) |
| `lemma` | [`l2_tunnel_preserves_protection_layers`](../TDN/Models/NestedTunnelFrame.lean#L95) |
| `lemma` | [`nested_outer_inner_order`](../TDN/Models/NestedTunnelFrame.lean#L98) |
| `def` | [`unwrapL2Tunnel`](../TDN/Models/NestedTunnelFrame.lean#L102) |
| `theorem` | [`successful_l2_tunnel_unwrap_preserves_layers`](../TDN/Models/NestedTunnelFrame.lean#L113) |
| `def` | [`TunnelFrame.visibleHeader`](../TDN/Models/NestedTunnelFrame.lean#L128) |
| `def` | [`TunnelFrame.pushHeader`](../TDN/Models/NestedTunnelFrame.lean#L133) |
| `def` | [`TunnelFrame.popHeader`](../TDN/Models/NestedTunnelFrame.lean#L138) |
| `def` | [`TunnelFrame.forwarded`](../TDN/Models/NestedTunnelFrame.lean#L143) |
| `lemma` | [`TunnelFrame.forwarded_payload`](../TDN/Models/NestedTunnelFrame.lean#L152) |
| `lemma` | [`TunnelFrame.forwarded_origin`](../TDN/Models/NestedTunnelFrame.lean#L156) |
| `def` | [`HeaderIdentity`](../TDN/Models/NestedTunnelFrame.lean#L165) |
| `def` | [`EncapStack.HeadersWellFormed`](../TDN/Models/NestedTunnelFrame.lean#L168) |
| `def` | [`TunnelFrame.HeadersWellFormed`](../TDN/Models/NestedTunnelFrame.lean#L187) |
| `lemma` | [`TunnelFrame.forwarded_body`](../TDN/Models/NestedTunnelFrame.lean#L194) |

Explicit instances:

- [Instance at line 17](../TDN/Models/NestedTunnelFrame.lean#L17)

</details>

### MultiProtocolForwarding

Source: [MultiProtocolForwarding.lean](../TDN/Models/MultiProtocolForwarding.lean). Namespace: `TDN.MultiProtocolForwarding`.

A packet follows [`DeviceDatapath.lts`](../TDN/Models/DeviceDatapath.lean#L50) in both an IPsec-only deployment and a deployment using several protocols. [`ForwardsAlongTrace`](../TDN/Models/MultiProtocolForwarding.lean#L6) means that a finite sequence of device actions connects two states in that model. [`all_traces_preserve_payload`](../TDN/Models/MultiProtocolForwarding.lean#L98) proves that every such sequence preserves the payload identifier and its source domain.

The deployment supplies the IP tables, physical links, MACsec interfaces and Layer 2 tunnel endpoints. [`MacsecSecY`](../TDN/Models/Datapath/State.lean#L10) records the logical and physical interfaces and their configured associations. [`L2TunnelIface`](../TDN/Models/Datapath/State.lean#L19) records the virtual interface, routing interface and tunnel session. The [MACsec operations](../TDN/Models/Datapath/MacsecSecY.lean) compute the resulting frame for full encryption, partial confidentiality, or integrity protection according to the supplied settings.

The protocol-specific `steps_preserves_payload` lemmas prove preservation directly from membership in each component’s executable results. `step_preserves_payload` combines those lemmas through the ten constructors of `DeviceDatapath.Step`. Imported proof utilities are in [Cases](../TDN/Models/Datapath/Cases.lean).

<details>
<summary>All 12 named declarations in MultiProtocolForwarding</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`ForwardsAlongTrace`](../TDN/Models/MultiProtocolForwarding.lean#L6) |
| `lemma` | [`_root_.TDN.DeviceDatapath.receive_preserves_payload`](../TDN/Models/MultiProtocolForwarding.lean#L10) |
| `lemma` | [`_root_.TDN.IpRouting.steps_preserves_payload`](../TDN/Models/MultiProtocolForwarding.lean#L18) |
| `lemma` | [`_root_.TDN.NetfilterAcl.steps_preserves_payload`](../TDN/Models/MultiProtocolForwarding.lean#L26) |
| `lemma` | [`_root_.TDN.IpsecXfrm.steps_preserves_payload`](../TDN/Models/MultiProtocolForwarding.lean#L34) |
| `lemma` | [`_root_.TDN.MacsecSecY.steps_preserves_payload`](../TDN/Models/MultiProtocolForwarding.lean#L42) |
| `lemma` | [`_root_.TDN.L2Tunnel.steps_preserves_payload`](../TDN/Models/MultiProtocolForwarding.lean#L50) |
| `lemma` | [`_root_.TDN.L2Bridge.steps_preserves_payload`](../TDN/Models/MultiProtocolForwarding.lean#L58) |
| `lemma` | [`_root_.TDN.L2Bridge.transmit_preserves_payload`](../TDN/Models/MultiProtocolForwarding.lean#L66) |
| `lemma` | [`_root_.TDN.DeviceDatapath.deliver_preserves_payload`](../TDN/Models/MultiProtocolForwarding.lean#L74) |
| `lemma` | [`step_preserves_payload`](../TDN/Models/MultiProtocolForwarding.lean#L82) |
| `theorem` | [`all_traces_preserve_payload`](../TDN/Models/MultiProtocolForwarding.lean#L98) |

</details>

### MacsecExternalOutputProtection

Source: [MacsecExternalOutputProtection.lean](../TDN/Models/MacsecExternalOutputProtection.lean). Namespace: `TDN.MultiProtocolForwarding`.

`MacsecExternalOutputProtection` proves that packets ready to leave a protected physical interface carry the configured MACsec encryption layer. `MacsecOutputChecks` requires full-frame encryption, a zero confidentiality offset, and a unique logical-to-physical interface assignment. It also checks that routes and bridge forwarding cannot send packets directly to a MACsec physical interface. Packets must reach that interface through the modeled MACsec operation.

`step_preserves_macsec_output_protection` checks every packet-processing operation against those conditions. `forwarding_preserves_macsec_output_protection` applies CSLib's invariant theorem to extend the result to every finite trace from a valid initial state. Each deployment supplies its interface settings, routes, bridge relation and initial-state proof. The general argument is independent of device names and counts.

`MacsecWireChecks` adds conditions for received physical frames. Logical and physical interfaces must remain separate, links into MACsec physical interfaces must come from MACsec senders, and the configuration must have no L2 tunnel encapsulators. Under those conditions, `step_preserves_physical_macsec_frames` preserves a full-MACsec frame on each protected physical interface. The no-L2 tunnel condition limits the configurations to which that additional result applies.

Imported modules include [MultiProtocolForwarding](../TDN/Models/MultiProtocolForwarding.lean).

<details>
<summary>All 8 named declarations in MacsecExternalOutputProtection</summary>

| Kind | Declaration |
| --- | --- |
| `structure` | [`MacsecOutputChecks`](../TDN/Models/MacsecExternalOutputProtection.lean#L6) |
| `def` | [`MACsecOutputProtected`](../TDN/Models/MacsecExternalOutputProtection.lean#L17) |
| `lemma` | [`step_preserves_macsec_output_protection`](../TDN/Models/MacsecExternalOutputProtection.lean#L26) |
| `lemma` | [`link_transmit_uses_ready_output`](../TDN/Models/MacsecExternalOutputProtection.lean#L80) |
| `theorem` | [`forwarding_preserves_macsec_output_protection`](../TDN/Models/MacsecExternalOutputProtection.lean#L86) |
| `structure` | [`MacsecWireChecks`](../TDN/Models/MacsecExternalOutputProtection.lean#L94) |
| `def` | [`PhysicalMACsecFrames`](../TDN/Models/MacsecExternalOutputProtection.lean#L103) |
| `lemma` | [`step_preserves_physical_macsec_frames`](../TDN/Models/MacsecExternalOutputProtection.lean#L108) |

</details>

### MultiProtocolEncapPreservation

Source: [MultiProtocolEncapPreservation.lean](../TDN/Models/MultiProtocolEncapPreservation.lean).

The stack records the encryption layers protecting a payload. The proof checks each packet operation, then applies the result to a complete path. Models that keep nominal IP headers use these conditions. Models that record TTL changes use the header-aware proof. [Header-aware stack preservation](../TDN/Models/HeaderAwareEncapPreservation.lean)

<details>
<summary>All 27 named declarations in MultiProtocolEncapPreservation</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`Processing`](../TDN/Models/MultiProtocolEncapPreservation.lean#L7) |
| `def` | [`Routed`](../TDN/Models/MultiProtocolEncapPreservation.lean#L12) |
| `def` | [`l2TunnelHeader`](../TDN/Models/MultiProtocolEncapPreservation.lean#L16) |
| `def` | [`LocalHeader`](../TDN/Models/MultiProtocolEncapPreservation.lean#L20) |
| `def` | [`AcceptedHook`](../TDN/Models/MultiProtocolEncapPreservation.lean#L24) |
| `def` | [`L2TunnelBodies`](../TDN/Models/MultiProtocolEncapPreservation.lean#L31) |
| `def` | [`L2TunnelPeers`](../TDN/Models/MultiProtocolEncapPreservation.lean#L41) |
| `structure` | [`LocalConditions`](../TDN/Models/MultiProtocolEncapPreservation.lean#L50) |
| `def` | [`ipsecOnly`](../TDN/Models/MultiProtocolEncapPreservation.lean#L79) |
| `lemma` | [`ipsec_only_local_conditions`](../TDN/Models/MultiProtocolEncapPreservation.lean#L84) |
| `def` | [`EncapStackConsistent`](../TDN/Models/MultiProtocolEncapPreservation.lean#L92) |
| `def` | [`ipFrame`](../TDN/Models/MultiProtocolEncapPreservation.lean#L113) |
| `lemma` | [`selected_route_metadata`](../TDN/Models/MultiProtocolEncapPreservation.lean#L117) |
| `lemma` | [`hook_stack_effect_from_metadata`](../TDN/Models/MultiProtocolEncapPreservation.lean#L122) |
| `lemma` | [`hook_stack_effect`](../TDN/Models/MultiProtocolEncapPreservation.lean#L154) |
| `lemma` | [`unwrap_l2_tunnel_preserves_record`](../TDN/Models/MultiProtocolEncapPreservation.lean#L164) |
| `lemma` | [`_root_.TDN.DeviceDatapath.receive_preserves_stack`](../TDN/Models/MultiProtocolEncapPreservation.lean#L182) |
| `lemma` | [`_root_.TDN.IpRouting.steps_preserves_stack`](../TDN/Models/MultiProtocolEncapPreservation.lean#L196) |
| `lemma` | [`_root_.TDN.NetfilterAcl.steps_preserves_stack`](../TDN/Models/MultiProtocolEncapPreservation.lean#L245) |
| `lemma` | [`_root_.TDN.IpsecXfrm.steps_preserves_stack`](../TDN/Models/MultiProtocolEncapPreservation.lean#L279) |
| `lemma` | [`_root_.TDN.MacsecSecY.steps_preserves_stack`](../TDN/Models/MultiProtocolEncapPreservation.lean#L321) |
| `lemma` | [`_root_.TDN.L2Tunnel.steps_preserves_stack`](../TDN/Models/MultiProtocolEncapPreservation.lean#L368) |
| `lemma` | [`_root_.TDN.L2Bridge.steps_preserves_stack`](../TDN/Models/MultiProtocolEncapPreservation.lean#L393) |
| `lemma` | [`_root_.TDN.L2Bridge.transmit_preserves_stack`](../TDN/Models/MultiProtocolEncapPreservation.lean#L407) |
| `lemma` | [`_root_.TDN.DeviceDatapath.deliver_preserves_stack`](../TDN/Models/MultiProtocolEncapPreservation.lean#L418) |
| `lemma` | [`step_preserves_stack`](../TDN/Models/MultiProtocolEncapPreservation.lean#L432) |
| `theorem` | [`all_traces_preserve_stack`](../TDN/Models/MultiProtocolEncapPreservation.lean#L451) |

</details>

### TableDrivenMultiProtocolDataPlane

Source: [TableDrivenMultiProtocolDataPlane.lean](../TDN/Models/TableDrivenMultiProtocolDataPlane.lean). Namespace: `TDN.MultiProtocolForwarding`.

`TableDrivenMultiProtocolDataPlane` constructs the mixed-protocol configuration from finite device, interface, route, link, bridge, MACsec, and L2 tunnel lists. [`MACTransmitCheck`](../TDN/Models/TableDrivenMultiProtocolDataPlane.lean#L13) checks tag placement for a configured transmit association. [`L2TunnelRouteChecks`](../TDN/Models/TableDrivenMultiProtocolDataPlane.lean#L20) checks the stack effect of selected IPsec policies on each L2 tunnel header's route.

[`local_conditions_from_finite_checks`](../TDN/Models/TableDrivenMultiProtocolDataPlane.lean#L59) assembles those checks, MACsec receive/tag/security checks, L2 tunnel-peer checks, and existing IP conditions into `MultiProtocolForwarding.LocalConditions`. The resulting general execution theorem can then be applied without changing its proof. Missing transmit associations can satisfy the placement check, so a separate delivery witness is needed when the requirement includes successful communication.

Imported modules include [MultiProtocolEncapPreservation](../TDN/Models/MultiProtocolEncapPreservation.lean), [RouteAwareAclChecks](../TDN/Models/RouteAwareAclChecks.lean).

<details>
<summary>All 5 named declarations in TableDrivenMultiProtocolDataPlane</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`dataPlaneModelFromRecords`](../TDN/Models/TableDrivenMultiProtocolDataPlane.lean#L7) |
| `def` | [`MACTransmitCheck`](../TDN/Models/TableDrivenMultiProtocolDataPlane.lean#L13) |
| `def` | [`L2TunnelRouteChecks`](../TDN/Models/TableDrivenMultiProtocolDataPlane.lean#L20) |
| `theorem` | [`ip_conditions_from_routed_checks`](../TDN/Models/TableDrivenMultiProtocolDataPlane.lean#L48) |
| `theorem` | [`local_conditions_from_finite_checks`](../TDN/Models/TableDrivenMultiProtocolDataPlane.lean#L59) |

Explicit instances:

- [Instance at line 33](../TDN/Models/TableDrivenMultiProtocolDataPlane.lean#L33)
- [Instance at line 38](../TDN/Models/TableDrivenMultiProtocolDataPlane.lean#L38)
- [Instance at line 44](../TDN/Models/TableDrivenMultiProtocolDataPlane.lean#L44)

</details>

### MultiProtocolSaOriginAttribution

Source: [MultiProtocolSaOriginAttribution.lean](../TDN/Models/MultiProtocolSaOriginAttribution.lean). Namespace: `TDN.MultiProtocolForwarding`.

`MultiProtocolSaOriginAttribution` tracks configured IPsec origins inside bodies that may also contain MACsec or L2 tunnel wrappers. [`ProducedIPBodies`](../TDN/Models/MultiProtocolSaOriginAttribution.lean#L7) recursively requires every ESP security association to come from a configured policy and installed state.

[`all_traces_preserve_ip_provenance`](../TDN/Models/MultiProtocolSaOriginAttribution.lean#L46) preserves that property. [`wire_matching_ipsec_decryption_is_admitted`](../TDN/Models/MultiProtocolSaOriginAttribution.lean#L53) proves that a receiving IPsec decryption step is available when the wire identity matches, sender/receiver tag agreement holds, the inbound policy and state are installed and bound, and the recovered header satisfies the selectors. The theorem concerns the IPsec portion of the mixed model; MACsec settings and tag relationships have their own premises.

Imported modules include [MultiProtocolForwarding](../TDN/Models/MultiProtocolForwarding.lean), [TunnelSaOriginAttribution](../TDN/Models/TunnelSaOriginAttribution.lean).

<details>
<summary>All 5 named declarations in MultiProtocolSaOriginAttribution</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`ProducedIPBodies`](../TDN/Models/MultiProtocolSaOriginAttribution.lean#L7) |
| `lemma` | [`unwrap_preserves_ip_provenance`](../TDN/Models/MultiProtocolSaOriginAttribution.lean#L12) |
| `lemma` | [`step_preserves_ip_provenance`](../TDN/Models/MultiProtocolSaOriginAttribution.lean#L24) |
| `theorem` | [`all_traces_preserve_ip_provenance`](../TDN/Models/MultiProtocolSaOriginAttribution.lean#L46) |
| `theorem` | [`wire_matching_ipsec_decryption_is_admitted`](../TDN/Models/MultiProtocolSaOriginAttribution.lean#L53) |

</details>

### MultiProtocolEncryptionEvents

Source: [MultiProtocolEncryptionEvents.lean](../TDN/Models/MultiProtocolEncryptionEvents.lean). Namespace: `TDN.MultiProtocolForwarding`.

`MultiProtocolEncryptionEvents` proves operation-order facts across IPsec and MACsec. [`IsEncryption`](../TDN/Models/MultiProtocolEncryptionEvents.lean#L35) and [`IsDecryption`](../TDN/Models/MultiProtocolEncryptionEvents.lean#L38) each include both protocols. The step lemmas classify layer changes, and the boundary theorems locate the operation that added or removed a tag.

[`nested_stack_requires_ordered_encryptions`](../TDN/Models/MultiProtocolEncryptionEvents.lean#L136) establishes Inner-before-Outer encryption under the mixed-protocol local conditions and the two-layer placement condition. The original-Ethernet lemmas and theorem also preserve the innermost Ethernet header through all modeled steps. L2Tunnel encapsulation preserves the encryption-layer list, so an L2 tunnel operation cannot supply an encryption event.

Imported modules include [MultiProtocolEncapPreservation](../TDN/Models/MultiProtocolEncapPreservation.lean), [FindStepInForwardingTrace](../TDN/Models/FindStepInForwardingTrace.lean).

<details>
<summary>All 13 named declarations in MultiProtocolEncryptionEvents</summary>

| Kind | Declaration |
| --- | --- |
| `lemma` | [`unwrap_preserves_original_ethernet`](../TDN/Models/MultiProtocolEncryptionEvents.lean#L7) |
| `lemma` | [`step_preserves_original_ethernet`](../TDN/Models/MultiProtocolEncryptionEvents.lean#L18) |
| `theorem` | [`all_traces_preserve_original_ethernet`](../TDN/Models/MultiProtocolEncryptionEvents.lean#L26) |
| `def` | [`IsEncryption`](../TDN/Models/MultiProtocolEncryptionEvents.lean#L35) |
| `def` | [`IsDecryption`](../TDN/Models/MultiProtocolEncryptionEvents.lean#L38) |
| `lemma` | [`step_layer_effect`](../TDN/Models/MultiProtocolEncryptionEvents.lean#L41) |
| `lemma` | [`missing_layer_requires_encryption`](../TDN/Models/MultiProtocolEncryptionEvents.lean#L54) |
| `lemma` | [`removed_layer_requires_decryption`](../TDN/Models/MultiProtocolEncryptionEvents.lean#L68) |
| `theorem` | [`boundary_addition_has_actual_encryption`](../TDN/Models/MultiProtocolEncryptionEvents.lean#L82) |
| `theorem` | [`boundary_removal_has_actual_decryption`](../TDN/Models/MultiProtocolEncryptionEvents.lean#L97) |
| `lemma` | [`encryption_output_layout`](../TDN/Models/MultiProtocolEncryptionEvents.lean#L112) |
| `def` | [`OrderedEncryptions`](../TDN/Models/MultiProtocolEncryptionEvents.lean#L122) |
| `theorem` | [`nested_stack_requires_ordered_encryptions`](../TDN/Models/MultiProtocolEncryptionEvents.lean#L136) |

</details>

### MultiProtocolBoundaryDecryption

Source: [MultiProtocolBoundaryDecryption.lean](../TDN/Models/MultiProtocolBoundaryDecryption.lean). Namespace: `TDN.MultiProtocolForwarding`.

`MultiProtocolBoundaryDecryption` proves required boundary decryption when a component may use IPsec, MACsec, and L2 tunnels. [`L2TunnelInputCheck`](../TDN/Models/MultiProtocolBoundaryDecryption.lean#L20) prevents accepted L2 tunnel input from removing a required boundary tag merely by moving to a virtual interface. [`UndecryptedRegion`](../TDN/Models/MultiProtocolBoundaryDecryption.lean#L41) tracks the corresponding condition through processing phases.

[`inbound_crossing_has_actual_boundary_decryption`](../TDN/Models/MultiProtocolBoundaryDecryption.lean#L239) locates an IPsec or MACsec decryption inside the chosen component. Its premises include the mixed local conditions, the L2 tunnel input check, policy/tag restrictions for the component, and an execution confined to that component from a protected-side received state to an unprotected-side ready state. [`BoundaryDecryption`](../TDN/Models/MultiProtocolBoundaryDecryption.lean#L229) records the relevant policy or MACsec association and the layer removal.

Imported modules include [MultiProtocolEncryptionEvents](../TDN/Models/MultiProtocolEncryptionEvents.lean), [SubgraphScopedTraces](../TDN/Models/SubgraphScopedTraces.lean).

<details>
<summary>All 8 named declarations in MultiProtocolBoundaryDecryption</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`l2TunnelReceiveHeader`](../TDN/Models/MultiProtocolBoundaryDecryption.lean#L7) |
| `def` | [`l2TunnelInputPacket`](../TDN/Models/MultiProtocolBoundaryDecryption.lean#L11) |
| `def` | [`L2TunnelInputCheck`](../TDN/Models/MultiProtocolBoundaryDecryption.lean#L20) |
| `lemma` | [`successful_unwrap_has_receiving_header`](../TDN/Models/MultiProtocolBoundaryDecryption.lean#L28) |
| `def` | [`UndecryptedRegion`](../TDN/Models/MultiProtocolBoundaryDecryption.lean#L41) |
| `lemma` | [`nondecryption_preserves_region`](../TDN/Models/MultiProtocolBoundaryDecryption.lean#L69) |
| `def` | [`BoundaryDecryption`](../TDN/Models/MultiProtocolBoundaryDecryption.lean#L229) |
| `theorem` | [`inbound_crossing_has_actual_boundary_decryption`](../TDN/Models/MultiProtocolBoundaryDecryption.lean#L239) |

</details>

### TableDrivenMultiProtocolAuth

Source: [TableDrivenMultiProtocolAuth.lean](../TDN/Models/TableDrivenMultiProtocolAuth.lean). Namespace: `TDN.MultiProtocolForwarding`.

`TableDrivenMultiProtocolAuth` makes L2 tunnel-input checking finite. [`l2TunnelRecordPacket`](../TDN/Models/TableDrivenMultiProtocolAuth.lean#L16) builds the packet fields seen at a recorded ingress. [`TableDrivenL2TunnelInputChecks`](../TDN/Models/TableDrivenMultiProtocolAuth.lean#L25) requires the virtual interface to retain the tag, or default-deny INPUT rules to reject the L2 tunnel independently of connection-tracking state.

[`ignoresTracking`](../TDN/Models/TableDrivenMultiProtocolAuth.lean#L7) identifies matchConditions that do not inspect that state. [`table_driven_l2_tunnel_input_checks_sound`](../TDN/Models/TableDrivenMultiProtocolAuth.lean#L43) proves the general [`L2TunnelInputCheck`](../TDN/Models/MultiProtocolBoundaryDecryption.lean#L20) from the finite records. The condition covers arbitrary tracking strings by using a rejecting atom whose result cannot change with the string.

Imported modules include [MultiProtocolBoundaryDecryption](../TDN/Models/MultiProtocolBoundaryDecryption.lean), [TableDrivenMultiProtocolDataPlane](../TDN/Models/TableDrivenMultiProtocolDataPlane.lean).

<details>
<summary>All 5 named declarations in TableDrivenMultiProtocolAuth</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`ignoresTracking`](../TDN/Models/TableDrivenMultiProtocolAuth.lean#L7) |
| `lemma` | [`atom_holds_ignores_tracking`](../TDN/Models/TableDrivenMultiProtocolAuth.lean#L11) |
| `def` | [`l2TunnelRecordPacket`](../TDN/Models/TableDrivenMultiProtocolAuth.lean#L16) |
| `def` | [`TableDrivenL2TunnelInputChecks`](../TDN/Models/TableDrivenMultiProtocolAuth.lean#L25) |
| `theorem` | [`table_driven_l2_tunnel_input_checks_sound`](../TDN/Models/TableDrivenMultiProtocolAuth.lean#L43) |

Explicit instances:

- [Instance at line 37](../TDN/Models/TableDrivenMultiProtocolAuth.lean#L37)

</details>

## Generated replies

[KernelGeneratedReplies](#kernelgeneratedreplies), [IngressToOutputReplyPairChecks](#ingresstooutputreplypairchecks), [SourceGuardedAutoReplyNetwork](#sourceguardedautoreplynetwork), [BlockRepliesToLocalCiphertext](#blockrepliestolocalciphertext), [UniformStackDeviceReplies](#uniformstackdevicereplies), [SingleEnclaveDeviceReplies](#singleenclavedevicereplies), [BlockedRepliesReduceToForwarding](#blockedrepliesreducetoforwarding), [DelayedPacketReplySafety](#delayedpacketreplysafety)

### KernelGeneratedReplies

Source: [KernelGeneratedReplies.lean](../TDN/Models/KernelGeneratedReplies.lean). Namespace: `TDN.KernelResponses`.

`KernelGeneratedReplies` adds generated ICMP or ICMPv6 traffic to an arbitrary network model. Its states track normal processing, a generated reply, a routed reply, and a consumed packet. [`Config`](../TDN/Models/KernelGeneratedReplies.lean#L54) supplies when replies can be generated, how they are routed and filtered, and the state created on emission.

[`SafeResponseRule`](../TDN/Models/KernelGeneratedReplies.lean#L17) allows a response only on loopback or excludes response protocols. The strict output-guard theorems preserve a network invariant by preventing external reply emission. [`local_reply_checks_preserve_network_safety`](../TDN/Models/KernelGeneratedReplies.lean#L137) and [`copied_response_traces_remain_safe`](../TDN/Models/KernelGeneratedReplies.lean#L156) support permitted replies when the caller proves that every allowed emission preserves the property. [`ProvenanceInvariant`](../TDN/Models/KernelGeneratedReplies.lean#L128) retains the source state's safety while the reply is generated and routed.

The reply-generation relation is deliberately broad. Applications must justify the chosen generation scope and emission function for the behavior they claim to cover.

Imported modules include [IpsecAndAclRuleModel](../TDN/Models/IpsecAndAclRuleModel.lean).

<details>
<summary>All 16 named declarations in KernelGeneratedReplies</summary>

| Kind | Declaration |
| --- | --- |
| `inductive` | [`Kind`](../TDN/Models/KernelGeneratedReplies.lean#L6) |
| `def` | [`ResponseProtocol`](../TDN/Models/KernelGeneratedReplies.lean#L10) |
| `def` | [`SafeResponseRule`](../TDN/Models/KernelGeneratedReplies.lean#L17) |
| `theorem` | [`accepted_response_is_loopback`](../TDN/Models/KernelGeneratedReplies.lean#L30) |
| `inductive` | [`ReplyState`](../TDN/Models/KernelGeneratedReplies.lean#L44) |
| `inductive` | [`ReplyAction`](../TDN/Models/KernelGeneratedReplies.lean#L50) |
| `structure` | [`ReplyConfig`](../TDN/Models/KernelGeneratedReplies.lean#L54) |
| `def` | [`outputPacket`](../TDN/Models/KernelGeneratedReplies.lean#L62) |
| `inductive` | [`ReplyStep`](../TDN/Models/KernelGeneratedReplies.lean#L66) |
| `def` | [`lts`](../TDN/Models/KernelGeneratedReplies.lean#L85) |
| `def` | [`Invariant`](../TDN/Models/KernelGeneratedReplies.lean#L88) |
| `lemma` | [`response_output_guards_preserve_network_invariant`](../TDN/Models/KernelGeneratedReplies.lean#L94) |
| `theorem` | [`network_observations_remain_safe_with_kernel_responses`](../TDN/Models/KernelGeneratedReplies.lean#L114) |
| `def` | [`ProvenanceInvariant`](../TDN/Models/KernelGeneratedReplies.lean#L128) |
| `lemma` | [`local_reply_checks_preserve_network_safety`](../TDN/Models/KernelGeneratedReplies.lean#L137) |
| `theorem` | [`copied_response_traces_remain_safe`](../TDN/Models/KernelGeneratedReplies.lean#L156) |

Explicit instances:

- [Instance at line 13](../TDN/Models/KernelGeneratedReplies.lean#L13)
- [Instance at line 23](../TDN/Models/KernelGeneratedReplies.lean#L23)

</details>

### IngressToOutputReplyPairChecks

Source: [IngressToOutputReplyPairChecks.lean](../TDN/Models/IngressToOutputReplyPairChecks.lean). Namespace: `TDN.SourceResponseGuards`.

`IngressToOutputReplyPairChecks` compares the rules that admitted a source packet with the OUTPUT rules that could admit its reply. [`PairCheck`](../TDN/Models/IngressToOutputReplyPairChecks.lean#L72) requires equal protection stacks or identifies a reason the source/reply pair cannot match: interface mismatch, impossible authentication, non-response protocol, or disjoint source/reply address ranges.

[`AuthenticationReplyConflict`](../TDN/Models/IngressToOutputReplyPairChecks.lean#L155) adds exclusions derived from the packet's authenticated inbound policy. [`TableDrivenReplyChecks`](../TDN/Models/IngressToOutputReplyPairChecks.lean#L183) evaluates the cases over recorded interfaces, policies, and rules. Its soundness theorem proves equal source and output stacks for an accepted reply to the original source address.

[`TableDrivenGuardCoverage`](../TDN/Models/IngressToOutputReplyPairChecks.lean#L273) ensures that source-guard rules cover both encoded address families. [`table_driven_guard_coverage_excludes_fallback`](../TDN/Models/IngressToOutputReplyPairChecks.lean#L284) supplies an actual matching rule, so a permissive source fallback cannot silently justify an unchecked reply. The rule-pair conditions and coverage checks must both hold.

Imported modules include [KernelGeneratedReplies](../TDN/Models/KernelGeneratedReplies.lean), [TableDrivenDataPlane](../TDN/Models/TableDrivenDataPlane.lean), [InboundIpsecSelectorPreservation](../TDN/Models/InboundIpsecSelectorPreservation.lean).

<details>
<summary>All 18 named declarations in IngressToOutputReplyPairChecks</summary>

| Kind | Declaration |
| --- | --- |
| `lemma` | [`fallback_irrelevant`](../TDN/Models/IngressToOutputReplyPairChecks.lean#L7) |
| `def` | [`WrongIngress`](../TDN/Models/IngressToOutputReplyPairChecks.lean#L24) |
| `def` | [`WrongEgress`](../TDN/Models/IngressToOutputReplyPairChecks.lean#L29) |
| `def` | [`NonResponseProtocol`](../TDN/Models/IngressToOutputReplyPairChecks.lean#L34) |
| `def` | [`DisjointReplyAddress`](../TDN/Models/IngressToOutputReplyPairChecks.lean#L39) |
| `def` | [`PairCheck`](../TDN/Models/IngressToOutputReplyPairChecks.lean#L72) |
| `lemma` | [`checked_pair_preserves_layers`](../TDN/Models/IngressToOutputReplyPairChecks.lean#L84) |
| `theorem` | [`ordered_reply_checks_preserve_layers`](../TDN/Models/IngressToOutputReplyPairChecks.lean#L113) |
| `def` | [`ReplyExcludesSelector`](../TDN/Models/IngressToOutputReplyPairChecks.lean#L142) |
| `def` | [`AuthenticationReplyConflict`](../TDN/Models/IngressToOutputReplyPairChecks.lean#L155) |
| `lemma` | [`authenticated_reply_cannot_match`](../TDN/Models/IngressToOutputReplyPairChecks.lean#L165) |
| `def` | [`TableDrivenReplyChecks`](../TDN/Models/IngressToOutputReplyPairChecks.lean#L183) |
| `theorem` | [`table_driven_reply_checks_preserve_layers`](../TDN/Models/IngressToOutputReplyPairChecks.lean#L200) |
| `def` | [`CoverageRule`](../TDN/Models/IngressToOutputReplyPairChecks.lean#L242) |
| `lemma` | [`coverage_rule_matches`](../TDN/Models/IngressToOutputReplyPairChecks.lean#L257) |
| `def` | [`ValidSourceAddress`](../TDN/Models/IngressToOutputReplyPairChecks.lean#L270) |
| `def` | [`TableDrivenGuardCoverage`](../TDN/Models/IngressToOutputReplyPairChecks.lean#L273) |
| `theorem` | [`table_driven_guard_coverage_excludes_fallback`](../TDN/Models/IngressToOutputReplyPairChecks.lean#L284) |

Explicit instances:

- [Instance at line 45](../TDN/Models/IngressToOutputReplyPairChecks.lean#L45)
- [Instance at line 51](../TDN/Models/IngressToOutputReplyPairChecks.lean#L51)
- [Instance at line 57](../TDN/Models/IngressToOutputReplyPairChecks.lean#L57)
- [Instance at line 64](../TDN/Models/IngressToOutputReplyPairChecks.lean#L64)
- [Instance at line 78](../TDN/Models/IngressToOutputReplyPairChecks.lean#L78)
- [Instance at line 147](../TDN/Models/IngressToOutputReplyPairChecks.lean#L147)
- [Instance at line 160](../TDN/Models/IngressToOutputReplyPairChecks.lean#L160)
- [Instance at line 194](../TDN/Models/IngressToOutputReplyPairChecks.lean#L194)
- [Instance at line 248](../TDN/Models/IngressToOutputReplyPairChecks.lean#L248)
- [Instance at line 279](../TDN/Models/IngressToOutputReplyPairChecks.lean#L279)

</details>

### SourceGuardedAutoReplyNetwork

Source: [SourceGuardedAutoReplyNetwork.lean](../TDN/Models/SourceGuardedAutoReplyNetwork.lean).

A source filter checks a received IP packet before the model follows a reply carrying its plaintext. The reply has a fresh ICMP header. The proof checks the output filter, the return route and whether the output permits sending the reply in cleartext.

<details>
<summary>All 14 named declarations in SourceGuardedAutoReplyNetwork</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`ActivePhase`](../TDN/Models/SourceGuardedAutoReplyNetwork.lean#L7) |
| `structure` | [`Data`](../TDN/Models/SourceGuardedAutoReplyNetwork.lean#L14) |
| `def` | [`Data.config`](../TDN/Models/SourceGuardedAutoReplyNetwork.lean#L22) |
| `def` | [`Data.expectedEncapStack`](../TDN/Models/SourceGuardedAutoReplyNetwork.lean#L25) |
| `def` | [`sourcePacket`](../TDN/Models/SourceGuardedAutoReplyNetwork.lean#L27) |
| `def` | [`RequiresIpsecPolicyMatch`](../TDN/Models/SourceGuardedAutoReplyNetwork.lean#L30) |
| `def` | [`network`](../TDN/Models/SourceGuardedAutoReplyNetwork.lean#L41) |
| `def` | [`Safe`](../TDN/Models/SourceGuardedAutoReplyNetwork.lean#L49) |
| `def` | [`responseConfig`](../TDN/Models/SourceGuardedAutoReplyNetwork.lean#L53) |
| `lemma` | [`processing_of_active`](../TDN/Models/SourceGuardedAutoReplyNetwork.lean#L70) |
| `lemma` | [`selectors_of_active`](../TDN/Models/SourceGuardedAutoReplyNetwork.lean#L78) |
| `lemma` | [`network_preserves_safe`](../TDN/Models/SourceGuardedAutoReplyNetwork.lean#L84) |
| `lemma` | [`reply_emission_preserves_safe`](../TDN/Models/SourceGuardedAutoReplyNetwork.lean#L91) |
| `theorem` | [`all_guarded_response_traces_preserve_stack`](../TDN/Models/SourceGuardedAutoReplyNetwork.lean#L146) |

Explicit instances:

- [Instance at line 10](../TDN/Models/SourceGuardedAutoReplyNetwork.lean#L10)
- [Instance at line 37](../TDN/Models/SourceGuardedAutoReplyNetwork.lean#L37)
- [Instance at line 44](../TDN/Models/SourceGuardedAutoReplyNetwork.lean#L44)

</details>

### BlockRepliesToLocalCiphertext

Source: [BlockRepliesToLocalCiphertext.lean](../TDN/Models/BlockRepliesToLocalCiphertext.lean).

The proof checks the output rules of the device that encrypted a packet. A rule can block a new local ICMP reply to the visible ESP sender even when that sender and the device share a subnet.

<details>
<summary>All 12 named declarations in BlockRepliesToLocalCiphertext</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`LocallyEncrypted`](../TDN/Models/BlockRepliesToLocalCiphertext.lean#L6) |
| `def` | [`ExcludesWireSource`](../TDN/Models/BlockRepliesToLocalCiphertext.lean#L11) |
| `lemma` | [`matching_destination_not_excluded`](../TDN/Models/BlockRepliesToLocalCiphertext.lean#L24) |
| `def` | [`LocalDeny`](../TDN/Models/BlockRepliesToLocalCiphertext.lean#L35) |
| `theorem` | [`encrypted_error_cannot_leave_component`](../TDN/Models/BlockRepliesToLocalCiphertext.lean#L42) |
| `def` | [`TableDrivenDeny`](../TDN/Models/BlockRepliesToLocalCiphertext.lean#L70) |
| `theorem` | [`table_driven_deny_sound`](../TDN/Models/BlockRepliesToLocalCiphertext.lean#L79) |
| `def` | [`combinedConfig`](../TDN/Models/BlockRepliesToLocalCiphertext.lean#L94) |
| `lemma` | [`combined_reply_preserves_safe`](../TDN/Models/BlockRepliesToLocalCiphertext.lean#L100) |
| `theorem` | [`combined_traces_preserve_stack`](../TDN/Models/BlockRepliesToLocalCiphertext.lean#L128) |
| `lemma` | [`encryption_step_is_local`](../TDN/Models/BlockRepliesToLocalCiphertext.lean#L147) |
| `lemma` | [`network_trace_in_response_system`](../TDN/Models/BlockRepliesToLocalCiphertext.lean#L153) |

Explicit instances:

- [Instance at line 16](../TDN/Models/BlockRepliesToLocalCiphertext.lean#L16)
- [Instance at line 75](../TDN/Models/BlockRepliesToLocalCiphertext.lean#L75)

</details>

### UniformStackDeviceReplies

Source: [UniformStackDeviceReplies.lean](../TDN/Models/UniformStackDeviceReplies.lean).

If every interface on a device has the same assigned protection, a reply carrying plaintext can leave on the selected interface when its output rules permit it. The proof reads the header of the newly generated reply.

<details>
<summary>All 8 named declarations in UniformStackDeviceReplies</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`Uniform`](../TDN/Models/UniformStackDeviceReplies.lean#L6) |
| `lemma` | [`processing_stack_at_iface`](../TDN/Models/UniformStackDeviceReplies.lean#L11) |
| `theorem` | [`clear_packet_on_uniform_device`](../TDN/Models/UniformStackDeviceReplies.lean#L27) |
| `def` | [`TableDrivenUniform`](../TDN/Models/UniformStackDeviceReplies.lean#L45) |
| `theorem` | [`table_driven_uniform_sound`](../TDN/Models/UniformStackDeviceReplies.lean#L55) |
| `def` | [`responseConfig`](../TDN/Models/UniformStackDeviceReplies.lean#L68) |
| `lemma` | [`reply_preserves_safe`](../TDN/Models/UniformStackDeviceReplies.lean#L76) |
| `theorem` | [`all_component_response_traces_preserve_stack`](../TDN/Models/UniformStackDeviceReplies.lean#L109) |

Explicit instances:

- [Instance at line 50](../TDN/Models/UniformStackDeviceReplies.lean#L50)

</details>

### SingleEnclaveDeviceReplies

Source: [SingleEnclaveDeviceReplies.lean](../TDN/Models/SingleEnclaveDeviceReplies.lean).

The byte proofs follow a reply carrying plaintext from its triggering datagram. The proof checks the device, route and output filter. The reply starts with an empty encryption stack. The separate gateway rule accounts for errors triggered by locally encrypted ESP.

<details>
<summary>All 7 named declarations in SingleEnclaveDeviceReplies</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`Uniform`](../TDN/Models/SingleEnclaveDeviceReplies.lean#L7) |
| `lemma` | [`processing_at_iface`](../TDN/Models/SingleEnclaveDeviceReplies.lean#L13) |
| `lemma` | [`clear_domain_at_iface`](../TDN/Models/SingleEnclaveDeviceReplies.lean#L21) |
| `def` | [`responseConfig`](../TDN/Models/SingleEnclaveDeviceReplies.lean#L40) |
| `lemma` | [`reply_preserves_domain`](../TDN/Models/SingleEnclaveDeviceReplies.lean#L52) |
| `def` | [`TableDrivenUniform`](../TDN/Models/SingleEnclaveDeviceReplies.lean#L86) |
| `theorem` | [`table_driven_uniform_sound`](../TDN/Models/SingleEnclaveDeviceReplies.lean#L99) |

Explicit instances:

- [Instance at line 93](../TDN/Models/SingleEnclaveDeviceReplies.lean#L93)

</details>

### BlockedRepliesReduceToForwarding

Source: [BlockedRepliesReduceToForwarding.lean](../TDN/Models/BlockedRepliesReduceToForwarding.lean). Namespace: `TDN.KernelResponses`.

`BlockedRepliesReduceToForwarding` proves that a completed network-to-network run in the strict response model has a corresponding run in the original network model. [`strict_response_result_has_network_forwarding`](../TDN/Models/BlockedRepliesReduceToForwarding.lean#L5) requires default-deny output and [`SafeResponseRule`](../TDN/Models/KernelGeneratedReplies.lean#L17) for every allowed rule at every enabled reply source.

The proof removes response-processing branches that cannot emit externally and recovers a list of original network actions. The theorem provides a useful connection when applying existing path or execution results to a model that includes blocked generated responses.

Imported modules include [KernelGeneratedReplies](../TDN/Models/KernelGeneratedReplies.lean).

<details>
<summary>All 1 named declarations in BlockedRepliesReduceToForwarding</summary>

| Kind | Declaration |
| --- | --- |
| `theorem` | [`strict_response_result_has_network_forwarding`](../TDN/Models/BlockedRepliesReduceToForwarding.lean#L5) |

</details>

### DelayedPacketReplySafety

Source: [DelayedPacketReplySafety.lean](../TDN/Models/DelayedPacketReplySafety.lean). Namespace: `TDN.HistoricalResponses`.

`DelayedPacketReplySafety` retains earlier network states so that later processing can refer to them. Its [`State`](../TDN/Models/DelayedPacketReplySafety.lean#L5) holds the current state and a list of retained states. Ordinary network steps retain the previous state; a selection step makes a retained state current again.

[`Safe`](../TDN/Models/DelayedPacketReplySafety.lean#L24) requires the property for every retained state as well as the current one. [`network_preserves_retained_safety`](../TDN/Models/DelayedPacketReplySafety.lean#L27) and [`all_historical_responses_preserve_safety`](../TDN/Models/DelayedPacketReplySafety.lean#L50) preserve that condition, including generated replies when their local emission check holds. [`lift_network_trace`](../TDN/Models/DelayedPacketReplySafety.lean#L74) embeds an ordinary trace. The model supports delayed processing of saved packet states; it supplies no wall-clock scheduling guarantee.

Imported modules include [KernelGeneratedReplies](../TDN/Models/KernelGeneratedReplies.lean).

<details>
<summary>All 9 named declarations in DelayedPacketReplySafety</summary>

| Kind | Declaration |
| --- | --- |
| `structure` | [`ReplyHistoryState`](../TDN/Models/DelayedPacketReplySafety.lean#L5) |
| `inductive` | [`ReplyHistoryAction`](../TDN/Models/DelayedPacketReplySafety.lean#L9) |
| `inductive` | [`ReplyHistoryStep`](../TDN/Models/DelayedPacketReplySafety.lean#L13) |
| `def` | [`lts`](../TDN/Models/DelayedPacketReplySafety.lean#L21) |
| `def` | [`Safe`](../TDN/Models/DelayedPacketReplySafety.lean#L24) |
| `lemma` | [`network_preserves_retained_safety`](../TDN/Models/DelayedPacketReplySafety.lean#L27) |
| `def` | [`responseConfig`](../TDN/Models/DelayedPacketReplySafety.lean#L40) |
| `theorem` | [`all_historical_responses_preserve_safety`](../TDN/Models/DelayedPacketReplySafety.lean#L50) |
| `theorem` | [`lift_network_trace`](../TDN/Models/DelayedPacketReplySafety.lean#L74) |

</details>

## Fragments, copied bytes, and reassembly

[DatagramFragmentationAndSimulation](#datagramfragmentationandsimulation), [MultiPathFragmentForwarding](#multipathfragmentforwarding), [ForwardedFragments](#forwardedfragments), [NonInitialFragmentFilterLemmas](#noninitialfragmentfilterlemmas), [ReassemblyBufferDomainSafety](#reassemblybufferdomainsafety), [AuthenticatedCiphertextReassembly](#authenticatedciphertextreassembly), [MultiPacketByteFlows](#multipacketbyteflows), [PayloadByteOriginPath](#payloadbyteoriginpath), [PlaintextReassemblyPreservesEnclave](#plaintextreassemblypreservesenclave), [ByteFlowsWithKernelReplies](#byteflowswithkernelreplies), [BytePathEncryptionEvents](#bytepathencryptionevents), [MultiProtocolByteFlows](#multiprotocolbyteflows)

### DatagramFragmentationAndSimulation

Source: [DatagramFragmentationAndSimulation.lean](../TDN/Models/DatagramFragmentationAndSimulation.lean). Namespace: `TDN.Fragmentation`.

`DatagramFragmentationAndSimulation` represents a datagram as a header and a byte list, and a fragment as a header, offset, and byte list. [`split`](../TDN/Models/DatagramFragmentationAndSimulation.lean#L15) produces two pieces; [`join`](../TDN/Models/DatagramFragmentationAndSimulation.lean#L20) accepts matching headers and contiguous offsets. The first theorems prove header preservation and exact reassembly for those operations.

[`ValidPieces`](../TDN/Models/DatagramFragmentationAndSimulation.lean#L91) generalizes the argument to any nonempty partition with common headers, contiguous offsets, and bytes that reconstruct the original. [`SegmentedState`](../TDN/Models/DatagramFragmentationAndSimulation.lean#L127) retains a logical state plus optional fragments. Its steps split, reassemble, or move pieces through an underlying logical step that preserves their encoded header and bytes. The consistency theorems preserve that relationship.

[`StepProjection`](../TDN/Models/DatagramFragmentationAndSimulation.lean#L41) requires each detailed step to correspond to an abstract step or leave the abstract state unchanged. [`fragmented_forwarding_preserves_invariant`](../TDN/Models/DatagramFragmentationAndSimulation.lean#L63) transfers an abstract invariant through that connection. The concrete fragmented-system constructors establish the projection for the defined model. A deployment still needs a justified mapping from its fragmentation behavior to those constructors.



<details>
<summary>All 24 named declarations in DatagramFragmentationAndSimulation</summary>

| Kind | Declaration |
| --- | --- |
| `structure` | [`PayloadDatagram`](../TDN/Models/DatagramFragmentationAndSimulation.lean#L6) |
| `structure` | [`PayloadFragment`](../TDN/Models/DatagramFragmentationAndSimulation.lean#L10) |
| `def` | [`split`](../TDN/Models/DatagramFragmentationAndSimulation.lean#L15) |
| `def` | [`join`](../TDN/Models/DatagramFragmentationAndSimulation.lean#L20) |
| `theorem` | [`split_preserves_header`](../TDN/Models/DatagramFragmentationAndSimulation.lean#L25) |
| `theorem` | [`reassembly_restores_bytes`](../TDN/Models/DatagramFragmentationAndSimulation.lean#L29) |
| `def` | [`stuttering`](../TDN/Models/DatagramFragmentationAndSimulation.lean#L35) |
| `def` | [`StepProjection`](../TDN/Models/DatagramFragmentationAndSimulation.lean#L41) |
| `theorem` | [`projection_is_simulation`](../TDN/Models/DatagramFragmentationAndSimulation.lean#L47) |
| `lemma` | [`stuttering_preserves_invariant`](../TDN/Models/DatagramFragmentationAndSimulation.lean#L55) |
| `theorem` | [`fragmented_forwarding_preserves_invariant`](../TDN/Models/DatagramFragmentationAndSimulation.lean#L63) |
| `def` | [`Contiguous`](../TDN/Models/DatagramFragmentationAndSimulation.lean#L77) |
| `def` | [`ValidPieces`](../TDN/Models/DatagramFragmentationAndSimulation.lean#L91) |
| `def` | [`makePieces`](../TDN/Models/DatagramFragmentationAndSimulation.lean#L96) |
| `lemma` | [`made_pieces_metadata`](../TDN/Models/DatagramFragmentationAndSimulation.lean#L101) |
| `theorem` | [`arbitrary_partition_is_valid`](../TDN/Models/DatagramFragmentationAndSimulation.lean#L118) |
| `structure` | [`SegmentedState`](../TDN/Models/DatagramFragmentationAndSimulation.lean#L127) |
| `inductive` | [`SegmentedStep`](../TDN/Models/DatagramFragmentationAndSimulation.lean#L131) |
| `def` | [`segmented`](../TDN/Models/DatagramFragmentationAndSimulation.lean#L147) |
| `theorem` | [`segmented_projection_checked`](../TDN/Models/DatagramFragmentationAndSimulation.lean#L152) |
| `def` | [`PiecesConsistent`](../TDN/Models/DatagramFragmentationAndSimulation.lean#L162) |
| `lemma` | [`segmented_preserves_piece_consistency`](../TDN/Models/DatagramFragmentationAndSimulation.lean#L166) |
| `theorem` | [`forwarding_preserves_piece_consistency`](../TDN/Models/DatagramFragmentationAndSimulation.lean#L181) |
| `theorem` | [`arbitrary_partition_reassembles`](../TDN/Models/DatagramFragmentationAndSimulation.lean#L189) |

Explicit instances:

- [Instance at line 82](../TDN/Models/DatagramFragmentationAndSimulation.lean#L82)

</details>

### MultiPathFragmentForwarding

Source: [MultiPathFragmentForwarding.lean](../TDN/Models/MultiPathFragmentForwarding.lean). Namespace: `TDN.Fragmentation`.

`MultiPathFragmentForwarding` allows fragments to occupy different logical states while they travel. [`DistributedState`](../TDN/Models/MultiPathFragmentForwarding.lean#L5) contains either a whole packet or a list of located pieces. `movePiece` advances one piece while preserving its encoded header and bytes. Reassembly requires the pieces to meet at the same logical state and satisfy [`ValidPieces`](../TDN/Models/DatagramFragmentationAndSimulation.lean#L91).

[`DistributedInvariant`](../TDN/Models/MultiPathFragmentForwarding.lean#L33) requires each located piece to satisfy the underlying invariant and carry the header of its logical state. [`distributed_step_preserves`](../TDN/Models/MultiPathFragmentForwarding.lean#L40) and [`distributed_forwarding_preserves`](../TDN/Models/MultiPathFragmentForwarding.lean#L64) lift any locally preserved invariant to that model. The argument covers the allowed movement and reassembly steps; it does not require all fragments to move together.

Imported modules include [DatagramFragmentationAndSimulation](../TDN/Models/DatagramFragmentationAndSimulation.lean).

<details>
<summary>All 6 named declarations in MultiPathFragmentForwarding</summary>

| Kind | Declaration |
| --- | --- |
| `inductive` | [`DistributedState`](../TDN/Models/MultiPathFragmentForwarding.lean#L5) |
| `inductive` | [`DistributedStep`](../TDN/Models/MultiPathFragmentForwarding.lean#L9) |
| `def` | [`distributed`](../TDN/Models/MultiPathFragmentForwarding.lean#L28) |
| `def` | [`DistributedInvariant`](../TDN/Models/MultiPathFragmentForwarding.lean#L33) |
| `lemma` | [`distributed_step_preserves`](../TDN/Models/MultiPathFragmentForwarding.lean#L40) |
| `theorem` | [`distributed_forwarding_preserves`](../TDN/Models/MultiPathFragmentForwarding.lean#L64) |

</details>

### ForwardedFragments

Source: [ForwardedFragments.lean](../TDN/Models/ForwardedFragments.lean). Namespace: `TDN.MultiProtocolForwarding`.

`ForwardedFragments` connects IP packet execution to the generic fragmentation model. [`FragmentDescriptor`](../TDN/Models/ForwardedFragments.lean#L7) records payload identity, origin domain, visible source/destination addresses, and protection tags. [`encodeForFragmentation`](../TDN/Models/ForwardedFragments.lean#L19) pairs that descriptor with bytes supplied by the caller's encoding function.

[`forwarding_fragment_descriptors_match`](../TDN/Models/ForwardedFragments.lean#L23) proves that every retained fragment has the descriptor of the current logical execution state when the run starts whole. The encoding function and the admissible fragment movements determine what implementation behavior the result covers.

Imported modules include [DeviceDatapath](../TDN/Models/DeviceDatapath.lean), [DatagramFragmentationAndSimulation](../TDN/Models/DatagramFragmentationAndSimulation.lean).

<details>
<summary>All 4 named declarations in ForwardedFragments</summary>

| Kind | Declaration |
| --- | --- |
| `structure` | [`FragmentDescriptor`](../TDN/Models/ForwardedFragments.lean#L7) |
| `def` | [`fragmentDescriptor`](../TDN/Models/ForwardedFragments.lean#L15) |
| `def` | [`encodeForFragmentation`](../TDN/Models/ForwardedFragments.lean#L19) |
| `theorem` | [`forwarding_fragment_descriptors_match`](../TDN/Models/ForwardedFragments.lean#L23) |

</details>

### NonInitialFragmentFilterLemmas

Source: [NonInitialFragmentFilterLemmas.lean](../TDN/Models/NonInitialFragmentFilterLemmas.lean). Namespace: `TDN.FragmentHeaders`.

`NonInitialFragmentFilterLemmas` models rule evaluation when a fragment lacks transport-header fields. [`availableWithoutTransport`](../TDN/Models/NonInitialFragmentFilterLemmas.lean#L6) excludes transport-port and ICMP type/code matchConditions. A fragment rule matches only when all its matchConditions are available and hold. [`completeTransport`](../TDN/Models/NonInitialFragmentFilterLemmas.lean#L46) supplies arbitrary values for the missing fields.

[`every_transport_completion_covers_accepted_fragment`](../TDN/Models/NonInitialFragmentFilterLemmas.lean#L65) proves that acceptance extends to every such completion for an allow-only rule list. [`fragment_forwarding_inherits_packet_policy`](../TDN/Models/NonInitialFragmentFilterLemmas.lean#L37) derives guarded forwarding under default deny. The route and policy-selection lemmas prove independence from the missing fields because the modeled selectors use addresses.

The allow-only premise is essential to the supplied argument. More general ordered mixtures of allow and deny rules need additional reasoning about how missing fields affect earlier rules.

Imported modules include [IpForwardingTables](../TDN/Models/IpForwardingTables.lean).

<details>
<summary>All 10 named declarations in NonInitialFragmentFilterLemmas</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`availableWithoutTransport`](../TDN/Models/NonInitialFragmentFilterLemmas.lean#L6) |
| `def` | [`rule`](../TDN/Models/NonInitialFragmentFilterLemmas.lean#L10) |
| `lemma` | [`fragment_match_implies_completed_match`](../TDN/Models/NonInitialFragmentFilterLemmas.lean#L14) |
| `theorem` | [`allow_only_rules_cover_noninitial_fragments`](../TDN/Models/NonInitialFragmentFilterLemmas.lean#L20) |
| `theorem` | [`fragment_forwarding_inherits_packet_policy`](../TDN/Models/NonInitialFragmentFilterLemmas.lean#L37) |
| `def` | [`completeTransport`](../TDN/Models/NonInitialFragmentFilterLemmas.lean#L46) |
| `lemma` | [`fragment_rule_ignores_unavailable_transport`](../TDN/Models/NonInitialFragmentFilterLemmas.lean#L53) |
| `theorem` | [`every_transport_completion_covers_accepted_fragment`](../TDN/Models/NonInitialFragmentFilterLemmas.lean#L65) |
| `lemma` | [`route_selection_ignores_unavailable_transport`](../TDN/Models/NonInitialFragmentFilterLemmas.lean#L83) |
| `lemma` | [`policy_selection_ignores_unavailable_transport`](../TDN/Models/NonInitialFragmentFilterLemmas.lean#L89) |

</details>

### ReassemblyBufferDomainSafety

Source: [ReassemblyBufferDomainSafety.lean](../TDN/Models/ReassemblyBufferDomainSafety.lean). Namespace: `TDN.ReassemblyOrigins`.

`ReassemblyBufferDomainSafety` proves properties of the bytes admitted into a reassembly buffer. [`ByteOrigin`](../TDN/Models/ReassemblyBufferDomainSafety.lean#L5) can annotate each byte with its domain and source packet. [`assemble`](../TDN/Models/ReassemblyBufferDomainSafety.lean#L10) checks nonempty pieces, matching headers, and contiguous offsets before concatenating their bytes.

[`PieceSafe`](../TDN/Models/ReassemblyBufferDomainSafety.lean#L18) and [`BufferSafe`](../TDN/Models/ReassemblyBufferDomainSafety.lean#L22) require a chosen property for every byte. The buffer steps admit pieces, discard pieces, or clear the buffer. [`every_reassembly_history_preserves_byte_safety`](../TDN/Models/ReassemblyBufferDomainSafety.lean#L83) proves the property for every assembled byte when each admitted piece satisfies it. [`reassembled_bytes_stay_in_admitted_domain`](../TDN/Models/ReassemblyBufferDomainSafety.lean#L98) specializes the property to one domain. The caller must prove the piece-admission rule, including how source annotations correspond to actual received data.

Imported modules include [DatagramFragmentationAndSimulation](../TDN/Models/DatagramFragmentationAndSimulation.lean).

<details>
<summary>All 12 named declarations in ReassemblyBufferDomainSafety</summary>

| Kind | Declaration |
| --- | --- |
| `structure` | [`ByteOrigin`](../TDN/Models/ReassemblyBufferDomainSafety.lean#L5) |
| `def` | [`assemble`](../TDN/Models/ReassemblyBufferDomainSafety.lean#L10) |
| `def` | [`PieceSafe`](../TDN/Models/ReassemblyBufferDomainSafety.lean#L18) |
| `def` | [`BufferSafe`](../TDN/Models/ReassemblyBufferDomainSafety.lean#L22) |
| `lemma` | [`flattened_bytes_safe`](../TDN/Models/ReassemblyBufferDomainSafety.lean#L26) |
| `theorem` | [`assembled_bytes_inherit_piece_safety`](../TDN/Models/ReassemblyBufferDomainSafety.lean#L36) |
| `inductive` | [`BufferAction`](../TDN/Models/ReassemblyBufferDomainSafety.lean#L48) |
| `inductive` | [`BufferStep`](../TDN/Models/ReassemblyBufferDomainSafety.lean#L52) |
| `def` | [`lts`](../TDN/Models/ReassemblyBufferDomainSafety.lean#L62) |
| `lemma` | [`admission_preserves_byte_safety`](../TDN/Models/ReassemblyBufferDomainSafety.lean#L67) |
| `theorem` | [`every_reassembly_history_preserves_byte_safety`](../TDN/Models/ReassemblyBufferDomainSafety.lean#L83) |
| `theorem` | [`reassembled_bytes_stay_in_admitted_domain`](../TDN/Models/ReassemblyBufferDomainSafety.lean#L98) |

</details>

### AuthenticatedCiphertextReassembly

Source: [AuthenticatedCiphertextReassembly.lean](../TDN/Models/AuthenticatedCiphertextReassembly.lean). Namespace: `TDN.AuthenticatedReassembly`.

The [standalone Lean regression](../tests/AuthenticatedAssembly.lean) exercises this library result. It belongs to the standalone library suite.

`AuthenticatedCiphertextReassembly` connects accepted reassembled ciphertext to messages previously produced under compatible authentication contexts. [`Context`](../TDN/Models/AuthenticatedCiphertextReassembly.lean#L5) includes secret identity, receiver, protocol domain, direction, and key-use epoch. [`Compatible`](../TDN/Models/AuthenticatedCiphertextReassembly.lean#L13) checks those fields and a caller-supplied epoch-acceptance relation. A [`Message`](../TDN/Models/AuthenticatedCiphertextReassembly.lean#L20) retains producer annotations; a [`Decoded`](../TDN/Models/AuthenticatedCiphertextReassembly.lean#L27) value contains the context, wire bytes, and recovered plaintext.

[`AuthenticationSound`](../TDN/Models/AuthenticatedCiphertextReassembly.lean#L47) requires every accepted decoding to match a prior publication. It is an explicit cryptographic premise. [`all_accepted_messages_inherit_publication_property`](../TDN/Models/AuthenticatedCiphertextReassembly.lean#L128) proves that accepted messages inherit a property imposed on every published message. [`accepted_messages_from_seeded_history`](../TDN/Models/AuthenticatedCiphertextReassembly.lean#L151) handles a nonempty initial history, and [`published_messages_were_produced`](../TDN/Models/AuthenticatedCiphertextReassembly.lean#L172) establishes production for histories starting empty.

The application must include every producer capable of authenticating under the receiving context and justify key, direction, epoch, and no-forgery assumptions. The property applies to all matching publications, which matters when identical plaintext could have several producers.

Imported modules include [ReassemblyBufferDomainSafety](../TDN/Models/ReassemblyBufferDomainSafety.lean).

<details>
<summary>All 15 named declarations in AuthenticatedCiphertextReassembly</summary>

| Kind | Declaration |
| --- | --- |
| `structure` | [`Context`](../TDN/Models/AuthenticatedCiphertextReassembly.lean#L5) |
| `def` | [`Compatible`](../TDN/Models/AuthenticatedCiphertextReassembly.lean#L13) |
| `structure` | [`Message`](../TDN/Models/AuthenticatedCiphertextReassembly.lean#L20) |
| `structure` | [`Decoded`](../TDN/Models/AuthenticatedCiphertextReassembly.lean#L27) |
| `def` | [`Matches`](../TDN/Models/AuthenticatedCiphertextReassembly.lean#L33) |
| `structure` | [`ReassemblyState`](../TDN/Models/AuthenticatedCiphertextReassembly.lean#L39) |
| `inductive` | [`ReassemblyAction`](../TDN/Models/AuthenticatedCiphertextReassembly.lean#L44) |
| `def` | [`AuthenticationSound`](../TDN/Models/AuthenticatedCiphertextReassembly.lean#L47) |
| `inductive` | [`ReassemblyStep`](../TDN/Models/AuthenticatedCiphertextReassembly.lean#L54) |
| `def` | [`lts`](../TDN/Models/AuthenticatedCiphertextReassembly.lean#L77) |
| `def` | [`Safe`](../TDN/Models/AuthenticatedCiphertextReassembly.lean#L84) |
| `lemma` | [`local_publication_preserves`](../TDN/Models/AuthenticatedCiphertextReassembly.lean#L92) |
| `theorem` | [`all_accepted_messages_inherit_publication_property`](../TDN/Models/AuthenticatedCiphertextReassembly.lean#L128) |
| `theorem` | [`accepted_messages_from_seeded_history`](../TDN/Models/AuthenticatedCiphertextReassembly.lean#L151) |
| `theorem` | [`published_messages_were_produced`](../TDN/Models/AuthenticatedCiphertextReassembly.lean#L172) |

</details>

### MultiPacketByteFlows

Source: [MultiPacketByteFlows.lean](../TDN/Models/MultiPacketByteFlows.lean). Namespace: `TDN.ByteFlows`.

`MultiPacketByteFlows` lifts a packet-state model to a collection of packets carrying explicit byte lists. [`PacketBytes`](../TDN/Models/MultiPacketByteFlows.lean#L6) pairs a network state with its bytes. The steps inject packets, advance one packet, split, assemble, copy selected bytes, discard packets, or reorder the collection.

[`all_traces_preserve_byte_properties`](../TDN/Models/MultiPacketByteFlows.lean#L108) proves a property for every byte in every resulting packet. The caller supplies three premises: valid origins satisfy the property; network steps preserve it; and permitted assembly preserves it. [`network_trace_on_one_carrier`](../TDN/Models/MultiPacketByteFlows.lean#L122) embeds an ordinary network trace into the collection model. Copying is based on membership in a source byte list, so applications should use origin-bearing byte identities when equal byte values could otherwise hide distinct sources.



<details>
<summary>All 8 named declarations in MultiPacketByteFlows</summary>

| Kind | Declaration |
| --- | --- |
| `structure` | [`PacketBytes`](../TDN/Models/MultiPacketByteFlows.lean#L6) |
| `inductive` | [`ByteFlowAction`](../TDN/Models/MultiPacketByteFlows.lean#L10) |
| `inductive` | [`ByteFlowStep`](../TDN/Models/MultiPacketByteFlows.lean#L14) |
| `def` | [`lts`](../TDN/Models/MultiPacketByteFlows.lean#L38) |
| `def` | [`Safe`](../TDN/Models/MultiPacketByteFlows.lean#L42) |
| `lemma` | [`step_preserves_bytes`](../TDN/Models/MultiPacketByteFlows.lean#L45) |
| `theorem` | [`all_traces_preserve_byte_properties`](../TDN/Models/MultiPacketByteFlows.lean#L108) |
| `theorem` | [`network_trace_on_one_carrier`](../TDN/Models/MultiPacketByteFlows.lean#L122) |

</details>

### PayloadByteOriginPath

Source: [PayloadByteOriginPath.lean](../TDN/Models/PayloadByteOriginPath.lean). Namespace: `TDN.PayloadByteOriginPath`.

`PayloadByteOriginPath` records a path from an admitted byte's source state to its current state. Its steps include network processing and permitted assembly changes. [`HasOrigin`](../TDN/Models/PayloadByteOriginPath.lean#L15) states that such a source and path exist.

[`every_byte_has_source_path`](../TDN/Models/PayloadByteOriginPath.lean#L19) proves that every byte present after a `MultiPacketByteFlows` execution from an empty collection has an admitted source path. [`local_checks_preserve_lineage`](../TDN/Models/PayloadByteOriginPath.lean#L38) carries a property along that path when network steps and assembly each preserve it. The result lets a proof identify encryption events along a copied or reassembled byte's own path.

Imported modules include [MultiPacketByteFlows](../TDN/Models/MultiPacketByteFlows.lean).

<details>
<summary>All 5 named declarations in PayloadByteOriginPath</summary>

| Kind | Declaration |
| --- | --- |
| `inductive` | [`ByteOriginStep`](../TDN/Models/PayloadByteOriginPath.lean#L5) |
| `def` | [`lts`](../TDN/Models/PayloadByteOriginPath.lean#L12) |
| `def` | [`HasOrigin`](../TDN/Models/PayloadByteOriginPath.lean#L15) |
| `theorem` | [`every_byte_has_source_path`](../TDN/Models/PayloadByteOriginPath.lean#L19) |
| `lemma` | [`local_checks_preserve_lineage`](../TDN/Models/PayloadByteOriginPath.lean#L38) |

</details>

### PlaintextReassemblyPreservesEnclave

Source: [PlaintextReassemblyPreservesEnclave.lean](../TDN/Models/PlaintextReassemblyPreservesEnclave.lean).

Reassembly combines clear fragments at the same receiving interface. The assembled IP datagram or Ethernet frame keeps the allowed enclave at that interface.

<details>
<summary>All 1 named declarations in PlaintextReassemblyPreservesEnclave</summary>

| Kind | Declaration |
| --- | --- |
| `lemma` | [`plain_assembly_preserves_enclave`](../TDN/Models/PlaintextReassemblyPreservesEnclave.lean#L7) |

</details>

### ByteFlowsWithKernelReplies

Source: [ByteFlowsWithKernelReplies.lean](../TDN/Models/ByteFlowsWithKernelReplies.lean). Namespace: `TDN.ResponseByteFlows`.

`ByteFlowsWithKernelReplies` combines byte collections with the generated-response model. New byte origins and assembly are permitted only in ordinary network states. Reply generation and emission then occur through `KernelGeneratedReplies`.

[`all_fragment_and_response_histories_preserve_bytes`](../TDN/Models/ByteFlowsWithKernelReplies.lean#L31) uses strict response output guards. [`all_fragment_and_permitted_response_histories_preserve_bytes`](../TDN/Models/ByteFlowsWithKernelReplies.lean#L61) allows external replies when their emission preserves the byte property. Both require safe injection, invariant-preserving network steps, and safe assembly. The latter theorem retains the source state's property through reply generation and routing, which supports reasoning about copied bytes in replies.

Imported modules include [MultiPacketByteFlows](../TDN/Models/MultiPacketByteFlows.lean), [KernelGeneratedReplies](../TDN/Models/KernelGeneratedReplies.lean).

<details>
<summary>All 6 named declarations in ByteFlowsWithKernelReplies</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`source`](../TDN/Models/ByteFlowsWithKernelReplies.lean#L6) |
| `def` | [`assembly`](../TDN/Models/ByteFlowsWithKernelReplies.lean#L11) |
| `def` | [`lts`](../TDN/Models/ByteFlowsWithKernelReplies.lean#L16) |
| `lemma` | [`assembled_response_state_preserves`](../TDN/Models/ByteFlowsWithKernelReplies.lean#L20) |
| `theorem` | [`all_fragment_and_response_histories_preserve_bytes`](../TDN/Models/ByteFlowsWithKernelReplies.lean#L31) |
| `theorem` | [`all_fragment_and_permitted_response_histories_preserve_bytes`](../TDN/Models/ByteFlowsWithKernelReplies.lean#L61) |

</details>

### BytePathEncryptionEvents

Source: [BytePathEncryptionEvents.lean](../TDN/Models/BytePathEncryptionEvents.lean). Namespace: `TDN.ByteProtectionEvents`.

`BytePathEncryptionEvents` follows protection tags along byte-origin paths that include IP execution, generated responses, and plaintext assembly. [`encapLayerIds`](../TDN/Models/BytePathEncryptionEvents.lean#L10) reads the source frame's tags during response generation and routing. [`EncryptionEvent`](../TDN/Models/BytePathEncryptionEvents.lean#L19) identifies an actual underlying IP encryption step.

[`trace_tag_addition_has_encryption`](../TDN/Models/BytePathEncryptionEvents.lean#L52) proves that a tag appearing along such a path has a corresponding encryption event. [`domain_lineage_preservation`](../TDN/Models/BytePathEncryptionEvents.lean#L66) preserves the allowed-domain invariant through the combined model under local domain conditions and strict/uniform response checks. The module prevents copying or assembly steps from being mistaken for encryption operations in the proof.

Imported modules include [PayloadByteOriginPath](../TDN/Models/PayloadByteOriginPath.lean), [ByteFlowsWithKernelReplies](../TDN/Models/ByteFlowsWithKernelReplies.lean), [PlaintextReassemblyPreservesEnclave](../TDN/Models/PlaintextReassemblyPreservesEnclave.lean), [SingleEnclaveDeviceReplies](../TDN/Models/SingleEnclaveDeviceReplies.lean), [MultiProtocolEncryptionEvents](../TDN/Models/MultiProtocolEncryptionEvents.lean).

<details>
<summary>All 6 named declarations in BytePathEncryptionEvents</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`encapLayerIds`](../TDN/Models/BytePathEncryptionEvents.lean#L10) |
| `def` | [`lts`](../TDN/Models/BytePathEncryptionEvents.lean#L14) |
| `def` | [`EncryptionEvent`](../TDN/Models/BytePathEncryptionEvents.lean#L19) |
| `lemma` | [`added_tag_is_actual_encryption`](../TDN/Models/BytePathEncryptionEvents.lean#L27) |
| `theorem` | [`trace_tag_addition_has_encryption`](../TDN/Models/BytePathEncryptionEvents.lean#L52) |
| `lemma` | [`domain_lineage_preservation`](../TDN/Models/BytePathEncryptionEvents.lean#L66) |

</details>

### MultiProtocolByteFlows

Source: [MultiProtocolByteFlows.lean](../TDN/Models/MultiProtocolByteFlows.lean). Namespace: `TDN.MultiProtocolForwarding`.

`MultiProtocolByteFlows` applies byte-origin reasoning to the IPsec/MACsec/L2 tunnel model. [`PlainByteAssembly`](../TDN/Models/MultiProtocolByteFlows.lean#L7) permits same-interface assembly of received plaintext into a datagram or Ethernet body. [`mixed_byte_forwarding_preserves_stack`](../TDN/Models/MultiProtocolByteFlows.lean#L26) lifts the mixed stack invariant to all resulting byte L2 tunnels when injection and local conditions are checked.

[`payloadByteOriginPath`](../TDN/Models/MultiProtocolByteFlows.lean#L40) tracks the individual source paths. [`byte_path_layer_addition_has_encryption`](../TDN/Models/MultiProtocolByteFlows.lean#L68) locates an IPsec or MACsec encryption event on such a path. [`mixed_byte_path_requires_ordered_encryptions`](../TDN/Models/MultiProtocolByteFlows.lean#L88) proves Inner-before-Outer order under the two-layer placement premise. The scope is the mixed network and stated plaintext assembly relation; generated-response composition is provided separately for the IP model.

Imported modules include [PayloadByteOriginPath](../TDN/Models/PayloadByteOriginPath.lean), [MultiProtocolEncryptionEvents](../TDN/Models/MultiProtocolEncryptionEvents.lean).

<details>
<summary>All 11 named declarations in MultiProtocolByteFlows</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`PlainByteAssembly`](../TDN/Models/MultiProtocolByteFlows.lean#L7) |
| `lemma` | [`plain_byte_assembly_preserves_stack`](../TDN/Models/MultiProtocolByteFlows.lean#L13) |
| `def` | [`ByteFlow.lts`](../TDN/Models/MultiProtocolByteFlows.lean#L23) |
| `theorem` | [`mixed_byte_forwarding_preserves_stack`](../TDN/Models/MultiProtocolByteFlows.lean#L26) |
| `def` | [`payloadByteOriginPath`](../TDN/Models/MultiProtocolByteFlows.lean#L40) |
| `lemma` | [`byte_lineage_preserves_stack`](../TDN/Models/MultiProtocolByteFlows.lean#L42) |
| `def` | [`ByteEncryptionEvent`](../TDN/Models/MultiProtocolByteFlows.lean#L49) |
| `lemma` | [`byte_layer_added_only_by_encryption`](../TDN/Models/MultiProtocolByteFlows.lean#L54) |
| `theorem` | [`byte_path_layer_addition_has_encryption`](../TDN/Models/MultiProtocolByteFlows.lean#L68) |
| `def` | [`ByteOrderedEncryptions`](../TDN/Models/MultiProtocolByteFlows.lean#L80) |
| `theorem` | [`mixed_byte_path_requires_ordered_encryptions`](../TDN/Models/MultiProtocolByteFlows.lean#L88) |

</details>

## Trust and access

[PkiAndPskTrustDomains](#pkiandpsktrustdomains), [IkePeerSessionAgreement](#ikepeersessionagreement)

### PkiAndPskTrustDomains

Source: [PkiAndPskTrustDomains.lean](../TDN/Models/PkiAndPskTrustDomains.lean). Namespace: `TDN.Trust`.

`PkiAndPskTrustDomains` models certificate-authority and pre-shared-key trust domains. [`Identity`](../TDN/Models/PkiAndPskTrustDomains.lean#L5) stores a domain, issuer, and trusted issuer list. [`Admits`](../TDN/Models/PkiAndPskTrustDomains.lean#L10) checks issuer membership. [`Scoped`](../TDN/Models/PkiAndPskTrustDomains.lean#L15) requires both the local issuer and every trusted issuer to belong to the identity's domain under a supplied authority-ownership function.

[`scoped_authorities_exclude_cross_domain`](../TDN/Models/PkiAndPskTrustDomains.lean#L24) rules out mutual admission between different domains under those conditions. [`SharedKeyIdentity`](../TDN/Models/PkiAndPskTrustDomains.lean#L30), [`KeyAdmits`](../TDN/Models/PkiAndPskTrustDomains.lean#L34), and [`scoped_keys_exclude_cross_domain`](../TDN/Models/PkiAndPskTrustDomains.lean#L36) give the corresponding equality-based key argument. The library treats issuer and key identities as supplied data. Certificate validation, possession of secrets, and correct ownership assignments require evidence or explicit implementation assumptions.



<details>
<summary>All 9 named declarations in PkiAndPskTrustDomains</summary>

| Kind | Declaration |
| --- | --- |
| `structure` | [`Identity`](../TDN/Models/PkiAndPskTrustDomains.lean#L5) |
| `def` | [`Admits`](../TDN/Models/PkiAndPskTrustDomains.lean#L10) |
| `def` | [`MutuallyAdmits`](../TDN/Models/PkiAndPskTrustDomains.lean#L13) |
| `def` | [`Scoped`](../TDN/Models/PkiAndPskTrustDomains.lean#L15) |
| `lemma` | [`admitted_domain_eq`](../TDN/Models/PkiAndPskTrustDomains.lean#L19) |
| `theorem` | [`scoped_authorities_exclude_cross_domain`](../TDN/Models/PkiAndPskTrustDomains.lean#L24) |
| `structure` | [`SharedKeyIdentity`](../TDN/Models/PkiAndPskTrustDomains.lean#L30) |
| `def` | [`KeyAdmits`](../TDN/Models/PkiAndPskTrustDomains.lean#L34) |
| `theorem` | [`scoped_keys_exclude_cross_domain`](../TDN/Models/PkiAndPskTrustDomains.lean#L36) |

</details>

### IkePeerSessionAgreement

Source: [IkePeerSessionAgreement.lean](../TDN/Models/IkePeerSessionAgreement.lean). Namespace: `TDN.IKEContexts`.

`IkePeerSessionAgreement` checks reciprocal observations of an IKE/CHILD-SA pair. [`Endpoint`](../TDN/Models/IkePeerSessionAgreement.lean#L5) stores identities, addresses, IKE SPIs, inbound/outbound SPIs, traffic-selector ranges, initiator role, and the PFS flag. [`Peer`](../TDN/Models/IkePeerSessionAgreement.lean#L23) checks that each observation matches the opposite direction of the other.

[`reciprocal_peers_agree_on_directional_record`](../TDN/Models/IkePeerSessionAgreement.lean#L48) proves agreement between the sender's [`sendName`](../TDN/Models/IkePeerSessionAgreement.lean#L40) and receiver's [`receiveName`](../TDN/Models/IkePeerSessionAgreement.lean#L44). [`reciprocal_peers_share_key_under_derivation_contract`](../TDN/Models/IkePeerSessionAgreement.lean#L53) applies a supplied premise that reciprocal peers derive matching keys. The second theorem explicitly depends on that key-derivation contract; the observed identifiers alone establish the directional record agreement.



<details>
<summary>All 6 named declarations in IkePeerSessionAgreement</summary>

| Kind | Declaration |
| --- | --- |
| `structure` | [`Endpoint`](../TDN/Models/IkePeerSessionAgreement.lean#L5) |
| `def` | [`Peer`](../TDN/Models/IkePeerSessionAgreement.lean#L23) |
| `def` | [`sendName`](../TDN/Models/IkePeerSessionAgreement.lean#L40) |
| `def` | [`receiveName`](../TDN/Models/IkePeerSessionAgreement.lean#L44) |
| `theorem` | [`reciprocal_peers_agree_on_directional_record`](../TDN/Models/IkePeerSessionAgreement.lean#L48) |
| `theorem` | [`reciprocal_peers_share_key_under_derivation_contract`](../TDN/Models/IkePeerSessionAgreement.lean#L53) |

Explicit instances:

- [Instance at line 36](../TDN/Models/IkePeerSessionAgreement.lean#L36)

</details>

## Events and general trace arguments

[PrerequisiteEventHistory](#prerequisiteeventhistory), [FindStepInForwardingTrace](#findstepinforwardingtrace), [TracePushPopBalance](#tracepushpopbalance), [SubgraphScopedTraces](#subgraphscopedtraces)

### PrerequisiteEventHistory

Source: [PrerequisiteEventHistory.lean](../TDN/Models/PrerequisiteEventHistory.lean). Namespace: `TDN.Admission`.

`PrerequisiteEventHistory` defines a generic history in which selected events require a prior supporting event. `Step.record` adds a new event only if each triggered obligation has a matching event in the existing history. The trigger and matching relation are caller-supplied predicates.

[`all_admitted_events_have_prerequisites`](../TDN/Models/PrerequisiteEventHistory.lean#L33) proves that every triggered event in a history reached from empty has a supporting event in the retained history. The transition rule enforces the prior-history condition. Timestamp ordering can be included in the supplied prerequisite relation when required.



<details>
<summary>All 5 named declarations in PrerequisiteEventHistory</summary>

| Kind | Declaration |
| --- | --- |
| `inductive` | [`AdmissionStep`](../TDN/Models/PrerequisiteEventHistory.lean#L5) |
| `def` | [`lts`](../TDN/Models/PrerequisiteEventHistory.lean#L11) |
| `def` | [`HasPrerequisites`](../TDN/Models/PrerequisiteEventHistory.lean#L14) |
| `lemma` | [`step_preserves_prerequisites`](../TDN/Models/PrerequisiteEventHistory.lean#L18) |
| `theorem` | [`all_admitted_events_have_prerequisites`](../TDN/Models/PrerequisiteEventHistory.lean#L33) |

</details>

### FindStepInForwardingTrace

Source: [FindStepInForwardingTrace.lean](../TDN/Models/FindStepInForwardingTrace.lean). Namespace: `TDN.TraceEvents`.

`FindStepInForwardingTrace` finds a particular kind of step within a finite execution. [`Contains`](../TDN/Models/FindStepInForwardingTrace.lean#L5) decomposes the action list into an earlier trace, one witnessed step, and a later trace. The event predicate can inspect the states on both sides and the action itself.

[`changing_predicate_has_event`](../TDN/Models/FindStepInForwardingTrace.lean#L13) proves that a property holding initially and failing finally must be lost at some actual step. [`map_event`](../TDN/Models/FindStepInForwardingTrace.lean#L31) strengthens the description of an already located event using a one-step argument. The execution-event modules reuse those results to locate encryption and decryption operations.



<details>
<summary>All 3 named declarations in FindStepInForwardingTrace</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`Contains`](../TDN/Models/FindStepInForwardingTrace.lean#L5) |
| `theorem` | [`changing_predicate_has_event`](../TDN/Models/FindStepInForwardingTrace.lean#L13) |
| `theorem` | [`map_event`](../TDN/Models/FindStepInForwardingTrace.lean#L31) |

</details>

### TracePushPopBalance

Source: [TracePushPopBalance.lean](../TDN/Models/TracePushPopBalance.lean). Namespace: `TDN.TracePushPopBalance`.

`TracePushPopBalance` adds a one-step arithmetic balance across a finite trace. For a tunnel stack, each step adds or removes a known number of layers. The caller supplies each count and shows how the step changes the stack size.

[`trace_balance`](../TDN/Models/TracePushPopBalance.lean#L7) proves the complete-run balance. [`increase_requires_pushes`](../TDN/Models/TracePushPopBalance.lean#L21) bounds the increase in stack size by the total number of layers added. `EncapDecapBalance` instantiates the measure with envelope count and the additions and removals with encryption and decryption events. Other applications can reuse the same proofs with a different measure.



<details>
<summary>All 2 named declarations in TracePushPopBalance</summary>

| Kind | Declaration |
| --- | --- |
| `theorem` | [`trace_balance`](../TDN/Models/TracePushPopBalance.lean#L7) |
| `theorem` | [`increase_requires_pushes`](../TDN/Models/TracePushPopBalance.lean#L21) |

</details>

### SubgraphScopedTraces

Source: [SubgraphScopedTraces.lean](../TDN/Models/SubgraphScopedTraces.lean). Namespace: `TDN.SubgraphScopedTraces`.

`SubgraphScopedTraces.within` retains only steps whose starting and ending states satisfy a supplied scope predicate. [`project_trace`](../TDN/Models/SubgraphScopedTraces.lean#L8) proves that every restricted trace is also an original trace.

[`actual_event_in_scope`](../TDN/Models/SubgraphScopedTraces.lean#L16) transfers an event witness to the original system and retains the scope conditions at the event's endpoints. Boundary-decryption proofs instantiate the predicate with membership in one component. A caller must separately establish that the execution being analyzed stays within that scope.

Imported modules include [FindStepInForwardingTrace](../TDN/Models/FindStepInForwardingTrace.lean).

<details>
<summary>All 3 named declarations in SubgraphScopedTraces</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`within`](../TDN/Models/SubgraphScopedTraces.lean#L5) |
| `theorem` | [`project_trace`](../TDN/Models/SubgraphScopedTraces.lean#L8) |
| `theorem` | [`actual_event_in_scope`](../TDN/Models/SubgraphScopedTraces.lean#L16) |

</details>

## Packet sizes and cover traffic

[BlockAlignedEspLength](#blockalignedesplength), [ConstantRateCoverTraffic](#constantratecovertraffic)

### BlockAlignedEspLength

Source: [BlockAlignedEspLength.lean](../TDN/Models/BlockAlignedEspLength.lean). Namespace: `TDN.PacketLength`.

`BlockAlignedEspLength` computes a wire length from payload bytes, trailer bytes, padding alignment, and fixed overhead. [`alignedWireLength`](../TDN/Models/BlockAlignedEspLength.lean#L7) rounds the payload plus trailer upward to an alignment boundary, then adds the fixed overhead.

[`aligned_wire_length_monotone`](../TDN/Models/BlockAlignedEspLength.lean#L10) proves that larger payloads cannot produce a smaller modeled wire length. [`all_sizes_fit_from_maximum`](../TDN/Models/BlockAlignedEspLength.lean#L19) therefore reduces a bound for every payload size to one check at the maximum. The caller supplies the actual overheads, MTU, and payload limit. A meaningful protocol application also uses a positive alignment and accounts for each encapsulation layer.



<details>
<summary>All 3 named declarations in BlockAlignedEspLength</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`alignedWireLength`](../TDN/Models/BlockAlignedEspLength.lean#L7) |
| `theorem` | [`aligned_wire_length_monotone`](../TDN/Models/BlockAlignedEspLength.lean#L10) |
| `theorem` | [`all_sizes_fit_from_maximum`](../TDN/Models/BlockAlignedEspLength.lean#L19) |

</details>

### ConstantRateCoverTraffic

Source: [ConstantRateCoverTraffic.lean](../TDN/Models/ConstantRateCoverTraffic.lean). Namespace: `TDN.CoverTraffic`.

`ConstantRateCoverTraffic` models a bounded packet queue serviced by scheduled transmission attempts. [`Config`](../TDN/Models/ConstantRateCoverTraffic.lean#L7) specifies record size, header size, queue limit, and interval. [`enqueue`](../TDN/Models/ConstantRateCoverTraffic.lean#L27) retains only nonempty packets that fit and arrive while the queue has room. A tick consumes the head or an empty payload, records an attempted padded length, advances the deadline, and increments the sequence.

[`all_traces_have_bounded_queues_and_fixed_records`](../TDN/Models/ConstantRateCoverTraffic.lean#L143) proves the queue bound and fixed attempted record size under a valid configuration. [`equal_schedule_gives_equal_size_observations`](../TDN/Models/ConstantRateCoverTraffic.lean#L149) proves equal time/size/success observations for two safe states when their attempt times and success flags already match. The schedule equality is a premise. The results do not guarantee periodic delivery by a real scheduler or hide losses, timing differences, or other traffic features.



<details>
<summary>All 23 named declarations in ConstantRateCoverTraffic</summary>

| Kind | Declaration |
| --- | --- |
| `structure` | [`ScheduleConfig`](../TDN/Models/ConstantRateCoverTraffic.lean#L7) |
| `def` | [`ScheduleConfig.Valid`](../TDN/Models/ConstantRateCoverTraffic.lean#L14) |
| `abbrev` | [`Packet`](../TDN/Models/ConstantRateCoverTraffic.lean#L21) |
| `def` | [`QueueValid`](../TDN/Models/ConstantRateCoverTraffic.lean#L23) |
| `def` | [`enqueue`](../TDN/Models/ConstantRateCoverTraffic.lean#L27) |
| `def` | [`payload`](../TDN/Models/ConstantRateCoverTraffic.lean#L31) |
| `def` | [`paddedBytes`](../TDN/Models/ConstantRateCoverTraffic.lean#L36) |
| `lemma` | [`padding_gives_fixed_length`](../TDN/Models/ConstantRateCoverTraffic.lean#L39) |
| `lemma` | [`enqueue_preserves_queue`](../TDN/Models/ConstantRateCoverTraffic.lean#L46) |
| `lemma` | [`tail_preserves_queue`](../TDN/Models/ConstantRateCoverTraffic.lean#L63) |
| `lemma` | [`payload_fits`](../TDN/Models/ConstantRateCoverTraffic.lean#L76) |
| `structure` | [`Attempt`](../TDN/Models/ConstantRateCoverTraffic.lean#L83) |
| `structure` | [`SchedulerState`](../TDN/Models/ConstantRateCoverTraffic.lean#L89) |
| `def` | [`initial`](../TDN/Models/ConstantRateCoverTraffic.lean#L96) |
| `def` | [`nextDeadline`](../TDN/Models/ConstantRateCoverTraffic.lean#L98) |
| `lemma` | [`deadline_advances`](../TDN/Models/ConstantRateCoverTraffic.lean#L102) |
| `inductive` | [`SchedulerAction`](../TDN/Models/ConstantRateCoverTraffic.lean#L107) |
| `inductive` | [`SchedulerStep`](../TDN/Models/ConstantRateCoverTraffic.lean#L112) |
| `def` | [`lts`](../TDN/Models/ConstantRateCoverTraffic.lean#L124) |
| `def` | [`Safe`](../TDN/Models/ConstantRateCoverTraffic.lean#L126) |
| `lemma` | [`step_preserves_size_and_capacity`](../TDN/Models/ConstantRateCoverTraffic.lean#L129) |
| `theorem` | [`all_traces_have_bounded_queues_and_fixed_records`](../TDN/Models/ConstantRateCoverTraffic.lean#L143) |
| `theorem` | [`equal_schedule_gives_equal_size_observations`](../TDN/Models/ConstantRateCoverTraffic.lean#L149) |

Explicit instances:

- [Instance at line 17](../TDN/Models/ConstantRateCoverTraffic.lean#L17)

</details>

## Device processing, source bytes, and boundary checks

### BigEndianByteCodec

Source: [BigEndianByteCodec.lean](../TDN/Models/BigEndianByteCodec.lean).

Converts integers to fixed-width bytes and reads integer fields back. The proofs require each value to fit its chosen width. These results support source headers, fragment fields and ESP headers without depending on a network configuration.

<details>
<summary>All 13 named declarations in BigEndianByteCodec</summary>

| Kind | Declaration |
| --- | --- |
| `lemma` | [`unsigned_accumulator`](../TDN/Models/BigEndianByteCodec.lean#L6) |
| `lemma` | [`unsigned_append`](../TDN/Models/BigEndianByteCodec.lean#L17) |
| `lemma` | [`unsigned_bound`](../TDN/Models/BigEndianByteCodec.lean#L23) |
| `lemma` | [`field_bound`](../TDN/Models/BigEndianByteCodec.lean#L33) |
| `def` | [`encodeUnsigned`](../TDN/Models/BigEndianByteCodec.lean#L42) |
| `lemma` | [`encode_unsigned_length`](../TDN/Models/BigEndianByteCodec.lean#L46) |
| `theorem` | [`encode_unsigned_decodes`](../TDN/Models/BigEndianByteCodec.lean#L52) |
| `theorem` | [`field_encoded_segment`](../TDN/Models/BigEndianByteCodec.lean#L71) |
| `lemma` | [`field_append_before`](../TDN/Models/BigEndianByteCodec.lean#L80) |
| `lemma` | [`field_append_after`](../TDN/Models/BigEndianByteCodec.lean#L88) |
| `lemma` | [`field_encode_unsigned`](../TDN/Models/BigEndianByteCodec.lean#L93) |
| `lemma` | [`field_two_bytes`](../TDN/Models/BigEndianByteCodec.lean#L99) |
| `lemma` | [`decoded_fragment_offset_from_field`](../TDN/Models/BigEndianByteCodec.lean#L115) |

</details>

### PerimeterWireToModelCorrespondence

Source: [PerimeterWireToModelCorrespondence.lean](../TDN/Models/PerimeterWireToModelCorrespondence.lean).

Connects a packet observed at a physical boundary to the modeled operations that produced it. The outbound argument follows filtering, any selected IPsec operation, and routing until transmission is ready. The inbound argument requires a real modeled decryption step for the corresponding policy annotation. The caller supplies the configuration and a permitted native execution.

<details>
<summary>All 18 named declarations in PerimeterWireToModelCorrespondence</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`BoundaryPacket`](../TDN/Models/PerimeterWireToModelCorrespondence.lean#L6) |
| `lemma` | [`boundary_packet_keeps_endpoints`](../TDN/Models/PerimeterWireToModelCorrespondence.lean#L13) |
| `lemma` | [`ipsec_output_has_configured_outer_header`](../TDN/Models/PerimeterWireToModelCorrespondence.lean#L20) |
| `lemma` | [`ipsec_input_has_configured_outer_header`](../TDN/Models/PerimeterWireToModelCorrespondence.lean#L42) |
| `lemma` | [`outer_route_keeps_boundary_header`](../TDN/Models/PerimeterWireToModelCorrespondence.lean#L74) |
| `lemma` | [`wire_keeps_boundary_header`](../TDN/Models/PerimeterWireToModelCorrespondence.lean#L84) |
| `inductive` | [`OutboundSuffix`](../TDN/Models/PerimeterWireToModelCorrespondence.lean#L91) |
| `lemma` | [`outbound_suffix_has_ready_state`](../TDN/Models/PerimeterWireToModelCorrespondence.lean#L100) |
| `lemma` | [`ipsec_suffix_boundary_packet_uses_installed_policy`](../TDN/Models/PerimeterWireToModelCorrespondence.lean#L110) |
| `inductive` | [`FirstReadyRun`](../TDN/Models/PerimeterWireToModelCorrespondence.lean#L128) |
| `lemma` | [`first_ready_run_is_native_forwarding`](../TDN/Models/PerimeterWireToModelCorrespondence.lean#L137) |
| `lemma` | [`first_ready_run_finishes_ready`](../TDN/Models/PerimeterWireToModelCorrespondence.lean#L146) |
| `lemma` | [`first_ready_run_from_ready_is_identity`](../TDN/Models/PerimeterWireToModelCorrespondence.lean#L153) |
| `lemma` | [`dropped_state_has_no_first_ready_run`](../TDN/Models/PerimeterWireToModelCorrespondence.lean#L160) |
| `lemma` | [`first_ready_run_from_encapsulated_is_one_route`](../TDN/Models/PerimeterWireToModelCorrespondence.lean#L170) |
| `theorem` | [`first_ready_run_from_filtered_is_native_suffix`](../TDN/Models/PerimeterWireToModelCorrespondence.lean#L186) |
| `theorem` | [`outbound_policy_annotation_forces_actual_ipsec`](../TDN/Models/PerimeterWireToModelCorrespondence.lean#L206) |
| `theorem` | [`inbound_policy_annotation_requires_actual_decryption`](../TDN/Models/PerimeterWireToModelCorrespondence.lean#L221) |

</details>

### BoundedByteChunking

Source: [BoundedByteChunking.lean](../TDN/Models/BoundedByteChunking.lean).

Splits a byte list into bounded, nonempty pieces. The proofs show that concatenating the pieces restores the original bytes and that each piece respects the capacity. The supplied recursion bound must allow the complete input to be processed.

<details>
<summary>All 6 named declarations in BoundedByteChunking</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`bytePartition`](../TDN/Models/BoundedByteChunking.lean#L5) |
| `lemma` | [`byte_partition_nonempty`](../TDN/Models/BoundedByteChunking.lean#L11) |
| `lemma` | [`byte_partition_restores_bytes`](../TDN/Models/BoundedByteChunking.lean#L19) |
| `lemma` | [`byte_partition_piece_bound`](../TDN/Models/BoundedByteChunking.lean#L29) |
| `inductive` | [`BoundedPartition`](../TDN/Models/BoundedByteChunking.lean#L56) |
| `theorem` | [`byte_partition_is_bounded`](../TDN/Models/BoundedByteChunking.lean#L65) |

</details>

### InnermostPacketReconstruction

Source: [InnermostPacketReconstruction.lean](../TDN/Models/InnermostPacketReconstruction.lean).

`canonicalRoot` reconstructs a representative source packet from a modeled frame. For IP traffic, the packet fields determine the network and transport headers, while the stored payload determines the application bytes. For Ethernet traffic, it rebuilds the Ethernet header and decodes the stored payload. The proof shows that the rebuilt packet satisfies the modeled decoding conditions and preserves the application bytes and original header identities. Reconstructed IPv4 identification and fragment flags are set to zero. The construction gives later byte-length proofs a source packet they can compute from the current frame.

<details>
<summary>All 6 named declarations in InnermostPacketReconstruction</summary>

| Kind | Declaration |
| --- | --- |
| `lemma` | [`matched_transport_template`](../TDN/Models/InnermostPacketReconstruction.lean#L7) |
| `def` | [`canonicalIPRoot`](../TDN/Models/InnermostPacketReconstruction.lean#L36) |
| `theorem` | [`standard_ip_root_decodes`](../TDN/Models/InnermostPacketReconstruction.lean#L45) |
| `lemma` | [`matched_ethernet_header_bounds`](../TDN/Models/InnermostPacketReconstruction.lean#L113) |
| `def` | [`canonicalRoot`](../TDN/Models/InnermostPacketReconstruction.lean#L134) |
| `theorem` | [`standard_root_properties`](../TDN/Models/InnermostPacketReconstruction.lean#L143) |

</details>

### DecodedIpHeaderBounds

Source: [DecodedIpHeaderBounds.lean](../TDN/Models/DecodedIpHeaderBounds.lean).

Extracts address, protocol, header-size and representability conditions from a decoded source datagram. The results let later proofs use the decoder conditions without inspecting the original byte list repeatedly.

<details>
<summary>All 3 named declarations in DecodedIpHeaderBounds</summary>

| Kind | Declaration |
| --- | --- |
| `lemma` | [`matched_network_header_properties`](../TDN/Models/DecodedIpHeaderBounds.lean#L5) |
| `lemma` | [`matched_transport_icmp_representable`](../TDN/Models/DecodedIpHeaderBounds.lean#L45) |
| `theorem` | [`decoded_ip_header_properties`](../TDN/Models/DecodedIpHeaderBounds.lean#L62) |

</details>

### EspAeadWireCodec

Source: [EspAeadWireCodec.lean](../TDN/Models/EspAeadWireCodec.lean).

Builds the modeled ESP header, IV, padding, trailer and protected bytes. The general proofs establish the exact encoded length and successful decoding after encoding. The caller supplies an encryption function together with proofs of its output length and successful decoding after encryption. Cryptographic secrecy and nonce freshness need separate arguments.

<details>
<summary>All 18 named declarations in EspAeadWireCodec</summary>

| Kind | Declaration |
| --- | --- |
| `structure` | [`GCMPrimitive`](../TDN/Models/EspAeadWireCodec.lean#L9) |
| `def` | [`paddingLength`](../TDN/Models/EspAeadWireCodec.lean#L19) |
| `lemma` | [`padding_length_bound`](../TDN/Models/EspAeadWireCodec.lean#L22) |
| `lemma` | [`padded_length`](../TDN/Models/EspAeadWireCodec.lean#L26) |
| `def` | [`padding`](../TDN/Models/EspAeadWireCodec.lean#L32) |
| `lemma` | [`padding_length`](../TDN/Models/EspAeadWireCodec.lean#L35) |
| `def` | [`protectedPlaintext`](../TDN/Models/EspAeadWireCodec.lean#L39) |
| `lemma` | [`protected_plaintext_length`](../TDN/Models/EspAeadWireCodec.lean#L43) |
| `def` | [`espAAD`](../TDN/Models/EspAeadWireCodec.lean#L51) |
| `lemma` | [`aad_length`](../TDN/Models/EspAeadWireCodec.lean#L54) |
| `def` | [`encodeESP`](../TDN/Models/EspAeadWireCodec.lean#L58) |
| `def` | [`openESP`](../TDN/Models/EspAeadWireCodec.lean#L65) |
| `lemma` | [`encoded_esp_length`](../TDN/Models/EspAeadWireCodec.lean#L69) |
| `lemma` | [`open_encoded_esp`](../TDN/Models/EspAeadWireCodec.lean#L78) |
| `def` | [`unpadESP`](../TDN/Models/EspAeadWireCodec.lean#L104) |
| `lemma` | [`unpad_protected_plaintext`](../TDN/Models/EspAeadWireCodec.lean#L111) |
| `def` | [`decodeESP`](../TDN/Models/EspAeadWireCodec.lean#L150) |
| `theorem` | [`decode_encoded_esp`](../TDN/Models/EspAeadWireCodec.lean#L154) |

</details>

### EthernetAndVlanWireCodec

Source: [EthernetAndVlanWireCodec.lean](../TDN/Models/EthernetAndVlanWireCodec.lean).

Constructs Ethernet headers with supported VLAN tags. The matching theorem proves that the generated bytes contain the supplied addresses, EtherType and tag fields when those fields fit their encoded widths.

<details>
<summary>All 6 named declarations in EthernetAndVlanWireCodec</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`encodeVLANs`](../TDN/Models/EthernetAndVlanWireCodec.lean#L5) |
| `lemma` | [`encoded_vlan_length`](../TDN/Models/EthernetAndVlanWireCodec.lean#L9) |
| `lemma` | [`encoded_vlan_fields`](../TDN/Models/EthernetAndVlanWireCodec.lean#L15) |
| `def` | [`encodeEthernetHeader`](../TDN/Models/EthernetAndVlanWireCodec.lean#L42) |
| `lemma` | [`encoded_ethernet_header_length`](../TDN/Models/EthernetAndVlanWireCodec.lean#L46) |
| `theorem` | [`encoded_ethernet_header_matches`](../TDN/Models/EthernetAndVlanWireCodec.lean#L51) |

</details>

### L2BridgeMtuPreservation

Source: [L2BridgeMtuPreservation.lean](../TDN/Models/L2BridgeMtuPreservation.lean).

Preserves a plain Ethernet payload size bound across the supported native steps. Link and bridge conditions require a receiving interface to support the sending interface’s MTU. The supporting reassembly lemma recovers the payload bound from a valid single Ethernet frame.

<details>
<summary>All 5 named declarations in L2BridgeMtuPreservation</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`EthernetSizeBound`](../TDN/Models/L2BridgeMtuPreservation.lean#L8) |
| `structure` | [`EthernetMtuChecks`](../TDN/Models/L2BridgeMtuPreservation.lean#L12) |
| `lemma` | [`ethernet_no_visible`](../TDN/Models/L2BridgeMtuPreservation.lean#L16) |
| `theorem` | [`device_step_preserves_ethernet_size`](../TDN/Models/L2BridgeMtuPreservation.lean#L22) |
| `lemma` | [`ethernet_reassembly_size`](../TDN/Models/L2BridgeMtuPreservation.lean#L73) |

</details>

### HopLimitUpdatedDatagramCodec

Source: [HopLimitUpdatedDatagramCodec.lean](../TDN/Models/HopLimitUpdatedDatagramCodec.lean).

Updates a source datagram header to reflect the hop limit after forwarding. The proofs retain the other modeled header fields and the source transport header. The serializer initializes fields outside the modeled comparison, including checksums; its matching claim follows the fields listed in the formal decoder.

<details>
<summary>All 5 named declarations in HopLimitUpdatedDatagramCodec</summary>

| Kind | Declaration |
| --- | --- |
| `lemma` | [`HeaderIdentity.actual_is_nominal_with_hop`](../TDN/Models/HopLimitUpdatedDatagramCodec.lean#L5) |
| `def` | [`forwardedNetworkHeader`](../TDN/Models/HopLimitUpdatedDatagramCodec.lean#L17) |
| `lemma` | [`forwarded_network_header_matches`](../TDN/Models/HopLimitUpdatedDatagramCodec.lean#L23) |
| `lemma` | [`forwarded_transport_header_matches`](../TDN/Models/HopLimitUpdatedDatagramCodec.lean#L62) |
| `lemma` | [`initial_forwarded_network_bytes`](../TDN/Models/HopLimitUpdatedDatagramCodec.lean#L71) |

</details>

### FragmentOffsetAndLengthPlan

Source: [FragmentOffsetAndLengthPlan.lean](../TDN/Models/FragmentOffsetAndLengthPlan.lean).

Constructs fragment records from a bounded byte partition. The proofs account for offsets, nonempty pieces, alignment, total length and restoration of the original data. The caller supplies the fragment-header encoder and its field conditions.

<details>
<summary>All 8 named declarations in FragmentOffsetAndLengthPlan</summary>

| Kind | Declaration |
| --- | --- |
| `abbrev` | [`FragmentHeaderEncoder`](../TDN/Models/FragmentOffsetAndLengthPlan.lean#L6) |
| `def` | [`makeFragments`](../TDN/Models/FragmentOffsetAndLengthPlan.lean#L8) |
| `lemma` | [`made_fragments_as_pieces`](../TDN/Models/FragmentOffsetAndLengthPlan.lean#L16) |
| `structure` | [`FragmentPlanFacts`](../TDN/Models/FragmentOffsetAndLengthPlan.lean#L24) |
| `theorem` | [`made_fragments_follow_plan`](../TDN/Models/FragmentOffsetAndLengthPlan.lean#L33) |
| `lemma` | [`BoundedPartition.chunks_nonempty`](../TDN/Models/FragmentOffsetAndLengthPlan.lean#L69) |
| `lemma` | [`BoundedPartition.restores_bytes`](../TDN/Models/FragmentOffsetAndLengthPlan.lean#L74) |
| `theorem` | [`made_fragments_are_valid_pieces`](../TDN/Models/FragmentOffsetAndLengthPlan.lean#L85) |

</details>

### HeaderAwareEncryptionOrder

Source: [HeaderAwareEncryptionOrder.lean](../TDN/Models/HeaderAwareEncryptionOrder.lean).

Proves the order of Inner and Outer encryption while retaining the headers used by the actual modeled filters. A final two-layer stack identifies an earlier Inner encryption followed by an Outer encryption. The caller supplies the initial stack, placement conditions, and local header-processing conditions.

<details>
<summary>All 2 named declarations in HeaderAwareEncryptionOrder</summary>

| Kind | Declaration |
| --- | --- |
| `lemma` | [`headered_encryption_output_layout`](../TDN/Models/HeaderAwareEncryptionOrder.lean#L7) |
| `theorem` | [`headered_nested_stack_requires_ordered_encryptions`](../TDN/Models/HeaderAwareEncryptionOrder.lean#L17) |

</details>

### HeaderAwareEncapPreservation

Source: [HeaderAwareEncapPreservation.lean](../TDN/Models/HeaderAwareEncapPreservation.lean).

Maintains the expected encryption layers as packets move through routing, filtering, encapsulation and decryption. The argument uses the header currently visible to each operation. Checked local conditions and the initial invariant imply that every finite execution preserves the expected stack.

<details>
<summary>All 23 named declarations in HeaderAwareEncapPreservation</summary>

| Kind | Declaration |
| --- | --- |
| `lemma` | [`HeaderIdentity.source`](../TDN/Models/HeaderAwareEncapPreservation.lean#L6) |
| `lemma` | [`HeaderIdentity.destination`](../TDN/Models/HeaderAwareEncapPreservation.lean#L11) |
| `lemma` | [`TunnelFrame.forwarded_visible`](../TDN/Models/HeaderAwareEncapPreservation.lean#L16) |
| `lemma` | [`TunnelFrame.pop_visible`](../TDN/Models/HeaderAwareEncapPreservation.lean#L26) |
| `abbrev` | [`withoutHeaderProcessing`](../TDN/Models/HeaderAwareEncapPreservation.lean#L37) |
| `abbrev` | [`HeaderedLocalConditions`](../TDN/Models/HeaderAwareEncapPreservation.lean#L39) |
| `lemma` | [`l2_tunnel_bodies_without_headers`](../TDN/Models/HeaderAwareEncapPreservation.lean#L42) |
| `def` | [`HeaderedLocalHeader`](../TDN/Models/HeaderAwareEncapPreservation.lean#L46) |
| `def` | [`HeaderedAcceptedHook`](../TDN/Models/HeaderAwareEncapPreservation.lean#L50) |
| `def` | [`HeaderedStackInvariant`](../TDN/Models/HeaderAwareEncapPreservation.lean#L57) |
| `lemma` | [`selected_associations_same_header`](../TDN/Models/HeaderAwareEncapPreservation.lean#L78) |
| `lemma` | [`headered_hook_stack_effect`](../TDN/Models/HeaderAwareEncapPreservation.lean#L85) |
| `lemma` | [`_root_.TDN.DeviceDatapath.receive_preserves_headered_stack`](../TDN/Models/HeaderAwareEncapPreservation.lean#L106) |
| `lemma` | [`_root_.TDN.IpRouting.steps_preserves_headered_stack`](../TDN/Models/HeaderAwareEncapPreservation.lean#L122) |
| `lemma` | [`_root_.TDN.NetfilterAcl.steps_preserves_headered_stack`](../TDN/Models/HeaderAwareEncapPreservation.lean#L179) |
| `lemma` | [`_root_.TDN.IpsecXfrm.steps_preserves_headered_stack`](../TDN/Models/HeaderAwareEncapPreservation.lean#L212) |
| `lemma` | [`_root_.TDN.MacsecSecY.steps_preserves_headered_stack`](../TDN/Models/HeaderAwareEncapPreservation.lean#L257) |
| `lemma` | [`_root_.TDN.L2Tunnel.steps_preserves_headered_stack`](../TDN/Models/HeaderAwareEncapPreservation.lean#L307) |
| `lemma` | [`_root_.TDN.L2Bridge.steps_preserves_headered_stack`](../TDN/Models/HeaderAwareEncapPreservation.lean#L340) |
| `lemma` | [`_root_.TDN.L2Bridge.transmit_preserves_headered_stack`](../TDN/Models/HeaderAwareEncapPreservation.lean#L357) |
| `lemma` | [`_root_.TDN.DeviceDatapath.deliver_preserves_headered_stack`](../TDN/Models/HeaderAwareEncapPreservation.lean#L371) |
| `lemma` | [`headered_step_preserves_stack`](../TDN/Models/HeaderAwareEncapPreservation.lean#L386) |
| `theorem` | [`headered_traces_preserve_stack`](../TDN/Models/HeaderAwareEncapPreservation.lean#L408) |

</details>

### NetfilterHookChains

Source: [NetfilterHookChains.lean](../TDN/Models/NetfilterHookChains.lean).

Adds the actual receiving or sending interface to a rule program. The proofs show how the added interface conditions affect evaluation and preserve the corresponding native admission decision. A caller provides the original rules, interface names and interface context.

<details>
<summary>All 14 named declarations in NetfilterHookChains</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`PacketAclRule.withContext`](../TDN/Models/NetfilterHookChains.lean#L5) |
| `def` | [`contextProgram`](../TDN/Models/NetfilterHookChains.lean#L8) |
| `lemma` | [`context_rule_matches`](../TDN/Models/NetfilterHookChains.lean#L11) |
| `theorem` | [`context_program_evaluation`](../TDN/Models/NetfilterHookChains.lean#L20) |
| `lemma` | [`context_rule_requires_context`](../TDN/Models/NetfilterHookChains.lean#L34) |
| `theorem` | [`context_program_rejects_wrong_context`](../TDN/Models/NetfilterHookChains.lean#L40) |
| `def` | [`Program.withContext`](../TDN/Models/NetfilterHookChains.lean#L59) |
| `lemma` | [`Program.context_evaluation`](../TDN/Models/NetfilterHookChains.lean#L62) |
| `def` | [`IfacePolicy.withContext`](../TDN/Models/NetfilterHookChains.lean#L68) |
| `def` | [`contextPolicies`](../TDN/Models/NetfilterHookChains.lean#L72) |
| `lemma` | [`lookup_context_policies`](../TDN/Models/NetfilterHookChains.lean#L76) |
| `theorem` | [`contextual_link_admission_preserves_actual_hook`](../TDN/Models/NetfilterHookChains.lean#L90) |
| `def` | [`TunnelForwardingModel.withLinkContext`](../TDN/Models/NetfilterHookChains.lean#L114) |
| `theorem` | [`link_context_preserves_native_admission`](../TDN/Models/NetfilterHookChains.lean#L118) |

</details>

### Ipv4AndIpv6FragmentBuilder

Source: [Ipv4AndIpv6FragmentBuilder.lean](../TDN/Models/Ipv4AndIpv6FragmentBuilder.lean).

Chooses fragment capacities from the IP header size and MTU, then constructs IPv4 or IPv6 fragments. The reassembly theorem proves that the resulting fragments reconstruct the datagram within the supplied size and header conditions.

<details>
<summary>All 8 named declarations in Ipv4AndIpv6FragmentBuilder</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`fragmentHeaderSize`](../TDN/Models/Ipv4AndIpv6FragmentBuilder.lean#L9) |
| `def` | [`fragmentCapacity`](../TDN/Models/Ipv4AndIpv6FragmentBuilder.lean#L12) |
| `def` | [`encodeIPFragmentHeader`](../TDN/Models/Ipv4AndIpv6FragmentBuilder.lean#L15) |
| `lemma` | [`fragment_capacity_bounds`](../TDN/Models/Ipv4AndIpv6FragmentBuilder.lean#L21) |
| `theorem` | [`encoded_ip_fragment_is_valid`](../TDN/Models/Ipv4AndIpv6FragmentBuilder.lean#L36) |
| `def` | [`EncodedDatagram.fragmentIP`](../TDN/Models/Ipv4AndIpv6FragmentBuilder.lean#L104) |
| `theorem` | [`EncodedDatagram.fragment_ip_reassembles`](../TDN/Models/Ipv4AndIpv6FragmentBuilder.lean#L109) |
| `theorem` | [`EncodedDatagram.fragment_ip_reassembles_from_header`](../TDN/Models/Ipv4AndIpv6FragmentBuilder.lean#L137) |

</details>

### IpsecOnlyEncapInvariant

Source: [IpsecOnlyEncapInvariant.lean](../TDN/Models/IpsecOnlyEncapInvariant.lean).

Tracks whether a packet contains only the supported IPsec layers and a plain inner body. The preservation lemma rules out introducing unsupported MACsec or L2 tunnel wrappers when those mechanisms are absent from the supplied configuration.

<details>
<summary>All 3 named declarations in IpsecOnlyEncapInvariant</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`EncapStack.IPsecOnly`](../TDN/Models/IpsecOnlyEncapInvariant.lean#L5) |
| `lemma` | [`TunnelForwardingModel.visible_implies_body_header`](../TDN/Models/IpsecOnlyEncapInvariant.lean#L16) |
| `lemma` | [`step_preserves_ipsec_body_shape`](../TDN/Models/IpsecOnlyEncapInvariant.lean#L27) |

</details>

### RecursiveEspWireCodec

Source: [RecursiveEspWireCodec.lean](../TDN/Models/RecursiveEspWireCodec.lean).

Serializes and decodes nested IPsec bodies while preserving their original payload and modeled headers. The reusable results connect the encoded byte length to the recursive IPsec size calculation. The caller supplies the encryption function and its required length and decoding properties, supported IPv4 tunnel parameters and coherent visible and hidden headers.

<details>
<summary>All 17 named declarations in RecursiveEspWireCodec</summary>

| Kind | Declaration |
| --- | --- |
| `structure` | [`Parameters`](../TDN/Models/RecursiveEspWireCodec.lean#L8) |
| `structure` | [`Codec`](../TDN/Models/RecursiveEspWireCodec.lean#L15) |
| `def` | [`KnownIPv4SaTuple`](../TDN/Models/RecursiveEspWireCodec.lean#L22) |
| `def` | [`nextHeader`](../TDN/Models/RecursiveEspWireCodec.lean#L26) |
| `lemma` | [`next_header_bound`](../TDN/Models/RecursiveEspWireCodec.lean#L31) |
| `def` | [`networkLength`](../TDN/Models/RecursiveEspWireCodec.lean#L38) |
| `def` | [`leafNetwork`](../TDN/Models/RecursiveEspWireCodec.lean#L44) |
| `def` | [`encodeBody`](../TDN/Models/RecursiveEspWireCodec.lean#L48) |
| `def` | [`decodeBody`](../TDN/Models/RecursiveEspWireCodec.lean#L63) |
| `def` | [`encodeFrame`](../TDN/Models/RecursiveEspWireCodec.lean#L78) |
| `def` | [`decodeFrame`](../TDN/Models/RecursiveEspWireCodec.lean#L82) |
| `lemma` | [`known_outer_header_size`](../TDN/Models/RecursiveEspWireCodec.lean#L87) |
| `theorem` | [`initial_body_serialization`](../TDN/Models/RecursiveEspWireCodec.lean#L100) |
| `lemma` | [`source_ip_body_from_original`](../TDN/Models/RecursiveEspWireCodec.lean#L115) |
| `lemma` | [`esp_network_length_at_least_inner`](../TDN/Models/RecursiveEspWireCodec.lean#L128) |
| `theorem` | [`decode_encoded_body`](../TDN/Models/RecursiveEspWireCodec.lean#L135) |
| `theorem` | [`encoded_body_network_length`](../TDN/Models/RecursiveEspWireCodec.lean#L194) |

</details>

### IpsecIngressDecapLemmas

Source: [IpsecIngressDecapLemmas.lean](../TDN/Models/IpsecIngressDecapLemmas.lean).

Connects admitted decryption and subsequent routing to the installed IPsec policy and visible header. The lemmas retain endpoint addresses and authentication facts through the receiving path. They require coherent headers and the recorded policy, association and processing relations.

<details>
<summary>All 6 named declarations in IpsecIngressDecapLemmas</summary>

| Kind | Declaration |
| --- | --- |
| `lemma` | [`coherent_ipsec_visible_fields`](../TDN/Models/IpsecIngressDecapLemmas.lean#L5) |
| `def` | [`IPsecInputAtom`](../TDN/Models/IpsecIngressDecapLemmas.lean#L20) |
| `def` | [`IPsecInputPossible`](../TDN/Models/IpsecIngressDecapLemmas.lean#L33) |
| `lemma` | [`admitted_decryption_has_possible_rule`](../TDN/Models/IpsecIngressDecapLemmas.lean#L43) |
| `lemma` | [`coherent_same_body_has_same_visible_source`](../TDN/Models/IpsecIngressDecapLemmas.lean#L75) |
| `lemma` | [`ingress_route_detailed_authentication`](../TDN/Models/IpsecIngressDecapLemmas.lean#L96) |

Explicit instances:

- [Instance at line 29](../TDN/Models/IpsecIngressDecapLemmas.lean#L29)
- [Instance at line 38](../TDN/Models/IpsecIngressDecapLemmas.lean#L38)

</details>

### IpsecOverEthernetWireCodec

Source: [IpsecOverEthernetWireCodec.lean](../TDN/Models/IpsecOverEthernetWireCodec.lean).

`linkEncoding` gives a modeled frame an Ethernet representation. IP traffic receives an Ethernet header with the appropriate IPv4 or IPv6 EtherType and the bytes produced by the IPsec emission model. The Ethernet source and destination fields are zero placeholders. An existing Ethernet body retains its modeled header and payload. `encoded_link_describes_reachable_ipsec_frame` proves that the resulting header and byte layout describe a reachable frame, assuming source decoding, consistent headers and the established packet-size limits. That connection lets bridge-rule checks operate on the represented transmitted frame.

<details>
<summary>All 4 named declarations in IpsecOverEthernetWireCodec</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`IPLinkHeader`](../TDN/Models/IpsecOverEthernetWireCodec.lean#L7) |
| `def` | [`linkEncoding`](../TDN/Models/IpsecOverEthernetWireCodec.lean#L11) |
| `lemma` | [`ip_link_header_decoded`](../TDN/Models/IpsecOverEthernetWireCodec.lean#L21) |
| `theorem` | [`encoded_link_describes_reachable_ipsec_frame`](../TDN/Models/IpsecOverEthernetWireCodec.lean#L31) |

</details>

### Ipv4OptionsIpsecMasks

Source: [Ipv4OptionsIpsecMasks.lean](../TDN/Models/Ipv4OptionsIpsecMasks.lean).

Extends the finite IPsec packet descriptions with IPv4-header options. Its matching lemma connects the resulting rule conditions to the packet fields. The supplied source, destination, interface and header-word values determine the supported packet class.

<details>
<summary>All 2 named declarations in Ipv4OptionsIpsecMasks</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`IpsecForm.maskWithOptions`](../TDN/Models/Ipv4OptionsIpsecMasks.lean#L5) |
| `lemma` | [`IpsecForm.mask_with_options_matches`](../TDN/Models/Ipv4OptionsIpsecMasks.lean#L10) |

</details>

### IkeAndEspPacketFormats

Source: [IkeAndEspPacketFormats.lean](../TDN/Models/IkeAndEspPacketFormats.lean).

Describes the supported ESP and UDP request/reply forms used in the boundary-rule proofs. Each form fixes its protocol, relevant ports and framing conditions. The proofs relate decoded packet bytes to those forms and their finite rule descriptions.

<details>
<summary>All 13 named declarations in IkeAndEspPacketFormats</summary>

| Kind | Declaration |
| --- | --- |
| `inductive` | [`IpsecForm`](../TDN/Models/IkeAndEspPacketFormats.lean#L6) |
| `def` | [`IpsecForm.all`](../TDN/Models/IkeAndEspPacketFormats.lean#L10) |
| `def` | [`IpsecForm.protocol`](../TDN/Models/IkeAndEspPacketFormats.lean#L12) |
| `def` | [`IpsecForm.sourcePort`](../TDN/Models/IkeAndEspPacketFormats.lean#L16) |
| `def` | [`IpsecForm.destinationPort`](../TDN/Models/IkeAndEspPacketFormats.lean#L21) |
| `def` | [`IpsecForm.requestFraming`](../TDN/Models/IkeAndEspPacketFormats.lean#L26) |
| `def` | [`IpsecForm.replyFraming`](../TDN/Models/IkeAndEspPacketFormats.lean#L30) |
| `def` | [`IpsecForm.Matches`](../TDN/Models/IkeAndEspPacketFormats.lean#L34) |
| `lemma` | [`request_framing_has_form`](../TDN/Models/IkeAndEspPacketFormats.lean#L41) |
| `lemma` | [`reply_framing_has_form`](../TDN/Models/IkeAndEspPacketFormats.lean#L58) |
| `lemma` | [`decoded_ipsec_has_form`](../TDN/Models/IkeAndEspPacketFormats.lean#L75) |
| `def` | [`IpsecForm.mask`](../TDN/Models/IkeAndEspPacketFormats.lean#L96) |
| `lemma` | [`IpsecForm.mask_matches`](../TDN/Models/IkeAndEspPacketFormats.lean#L105) |

</details>

### IpsecEgressFragmentAndEmit

Source: [IpsecEgressFragmentAndEmit.lean](../TDN/Models/IpsecEgressFragmentAndEmit.lean).

Constructs the emitted datagram from the current plain or nested IPsec packet body. The proofs bind its raw length and visible header to the serializer, then establish reconstruction from the MTU-selected fragments. The result uses the same encryption primitive and field-comparison assumptions as the source and ESP encoders.

<details>
<summary>All 13 named declarations in IpsecEgressFragmentAndEmit</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`protectedData`](../TDN/Models/IpsecEgressFragmentAndEmit.lean#L8) |
| `def` | [`bareEmission`](../TDN/Models/IpsecEgressFragmentAndEmit.lean#L16) |
| `def` | [`wireEmission`](../TDN/Models/IpsecEgressFragmentAndEmit.lean#L36) |
| `lemma` | [`bare_emission_raw`](../TDN/Models/IpsecEgressFragmentAndEmit.lean#L42) |
| `lemma` | [`wire_emission_raw`](../TDN/Models/IpsecEgressFragmentAndEmit.lean#L49) |
| `lemma` | [`wire_emission_body`](../TDN/Models/IpsecEgressFragmentAndEmit.lean#L58) |
| `lemma` | [`wire_emission_network`](../TDN/Models/IpsecEgressFragmentAndEmit.lean#L67) |
| `lemma` | [`wire_ethernet_size`](../TDN/Models/IpsecEgressFragmentAndEmit.lean#L77) |
| `lemma` | [`wire_fitting_fragment_count`](../TDN/Models/IpsecEgressFragmentAndEmit.lean#L83) |
| `lemma` | [`forwarded_header_unfragmented`](../TDN/Models/IpsecEgressFragmentAndEmit.lean#L103) |
| `lemma` | [`bare_emission_ip_properties`](../TDN/Models/IpsecEgressFragmentAndEmit.lean#L119) |
| `lemma` | [`reachable_visible_representable`](../TDN/Models/IpsecEgressFragmentAndEmit.lean#L210) |
| `theorem` | [`wire_ip_reassembles`](../TDN/Models/IpsecEgressFragmentAndEmit.lean#L244) |

</details>

### Ipv4FragmentHeaderCodec

Source: [Ipv4FragmentHeaderCodec.lean](../TDN/Models/Ipv4FragmentHeaderCodec.lean).

Constructs IPv4 fragment headers and proves their identification, offset, length and more-fragments fields. The theorem requires representable addresses and header values, valid fragment alignment and a bounded total length.

<details>
<summary>All 5 named declarations in Ipv4FragmentHeaderCodec</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`ipv4FragmentFlags`](../TDN/Models/Ipv4FragmentHeaderCodec.lean#L5) |
| `def` | [`encodeIPv4Fragment`](../TDN/Models/Ipv4FragmentHeaderCodec.lean#L8) |
| `lemma` | [`ipv4_fragment_flags_bound`](../TDN/Models/Ipv4FragmentHeaderCodec.lean#L13) |
| `theorem` | [`encoded_ipv4_fragment_fields`](../TDN/Models/Ipv4FragmentHeaderCodec.lean#L17) |
| `lemma` | [`encoded_ipv4_fragment_size`](../TDN/Models/Ipv4FragmentHeaderCodec.lean#L39) |

</details>

### Ipv6FragmentExtHeaderCodec

Source: [Ipv6FragmentExtHeaderCodec.lean](../TDN/Models/Ipv6FragmentExtHeaderCodec.lean).

Constructs the supported IPv6 base and fragment headers. The field theorem connects the encoded bytes to the next-header value, payload length, fragment offset and more-fragments bit under the supplied bounds.

<details>
<summary>All 4 named declarations in Ipv6FragmentExtHeaderCodec</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`fragmentMoreBit`](../TDN/Models/Ipv6FragmentExtHeaderCodec.lean#L5) |
| `def` | [`encodeIPv6FragmentHeader`](../TDN/Models/Ipv6FragmentExtHeaderCodec.lean#L7) |
| `lemma` | [`encoded_ipv6_fragment_header_length`](../TDN/Models/Ipv6FragmentExtHeaderCodec.lean#L15) |
| `theorem` | [`encoded_ipv6_fragment_fields`](../TDN/Models/Ipv6FragmentExtHeaderCodec.lean#L20) |

</details>

### L2FrameFilter

Source: [L2FrameFilter.lean](../TDN/Models/L2FrameFilter.lean).

Represents ordered link-layer filtering at a named input or output interface. A frame record connects Ethernet bytes, IP fields and MACsec framing to a modeled body. Admission requires a present interface policy and acceptance by the selected directional program.

<details>
<summary>All 12 named declarations in L2FrameFilter</summary>

| Kind | Declaration |
| --- | --- |
| `structure` | [`Program`](../TDN/Models/L2FrameFilter.lean#L5) |
| `structure` | [`IfacePolicy`](../TDN/Models/L2FrameFilter.lean#L10) |
| `def` | [`Program.PermitsPacket`](../TDN/Models/L2FrameFilter.lean#L15) |
| `structure` | [`EthernetFrame`](../TDN/Models/L2FrameFilter.lean#L18) |
| `def` | [`EthernetFrame.Packet`](../TDN/Models/L2FrameFilter.lean#L24) |
| `def` | [`EthernetFrame.Decoded`](../TDN/Models/L2FrameFilter.lean#L32) |
| `def` | [`MACsecFraming`](../TDN/Models/L2FrameFilter.lean#L35) |
| `def` | [`EthernetFrame.DescribesBody`](../TDN/Models/L2FrameFilter.lean#L45) |
| `def` | [`lookup`](../TDN/Models/L2FrameFilter.lean#L70) |
| `def` | [`Admitted`](../TDN/Models/L2FrameFilter.lean#L73) |
| `def` | [`payloadCode`](../TDN/Models/L2FrameFilter.lean#L88) |
| `def` | [`EthernetFrame.Describes`](../TDN/Models/L2FrameFilter.lean#L91) |

Explicit instances:

- [Instance at line 41](../TDN/Models/L2FrameFilter.lean#L41)
- [Instance at line 61](../TDN/Models/L2FrameFilter.lean#L61)
- [Instance at line 66](../TDN/Models/L2FrameFilter.lean#L66)
- [Instance at line 78](../TDN/Models/L2FrameFilter.lean#L78)
- [Instance at line 83](../TDN/Models/L2FrameFilter.lean#L83)

</details>

### SwapLocalAddressBindings

Source: [SwapLocalAddressBindings.lean](../TDN/Models/SwapLocalAddressBindings.lean).

Replaces the local-address predicate in an execution configuration and proves which policy decisions remain unchanged. The proofs make their equality conditions explicit for the packet and input, forwarding or output decision in question.

<details>
<summary>All 6 named declarations in SwapLocalAddressBindings</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`TunnelForwardingModel.withLocalAddresses`](../TDN/Models/SwapLocalAddressBindings.lean#L5) |
| `lemma` | [`local_address_projection_preserves_policy_packet`](../TDN/Models/SwapLocalAddressBindings.lean#L8) |
| `lemma` | [`local_address_projection_preserves_input_admission`](../TDN/Models/SwapLocalAddressBindings.lean#L13) |
| `lemma` | [`local_address_projection_preserves_forward_decision`](../TDN/Models/SwapLocalAddressBindings.lean#L19) |
| `lemma` | [`local_address_projection_preserves_input_decision`](../TDN/Models/SwapLocalAddressBindings.lean#L30) |
| `lemma` | [`local_address_projection_preserves_output_decision`](../TDN/Models/SwapLocalAddressBindings.lean#L41) |

</details>

### MultiProtocolHeaderInvariants

Source: [MultiProtocolHeaderInvariants.lean](../TDN/Models/MultiProtocolHeaderInvariants.lean).

Tracks the visible and hidden headers through forwarding, IPsec, MACsec and L2 tunnel operations. The step lemma proves header consistency for one operation, and the execution theorem extends that result to any finite run. Generated header bounds and initial header consistency remain required inputs.

<details>
<summary>All 29 named declarations in MultiProtocolHeaderInvariants</summary>

| Kind | Declaration |
| --- | --- |
| `lemma` | [`HeaderIdentity.decrement`](../TDN/Models/MultiProtocolHeaderInvariants.lean#L5) |
| `lemma` | [`EncapStack.well_formed_visible`](../TDN/Models/MultiProtocolHeaderInvariants.lean#L12) |
| `lemma` | [`EncapStack.well_formed_set_active`](../TDN/Models/MultiProtocolHeaderInvariants.lean#L19) |
| `lemma` | [`TunnelFrame.well_formed_visible`](../TDN/Models/MultiProtocolHeaderInvariants.lean#L27) |
| `lemma` | [`TunnelFrame.forwarded_headers`](../TDN/Models/MultiProtocolHeaderInvariants.lean#L39) |
| `lemma` | [`TunnelFrame.push_ipsec_headers`](../TDN/Models/MultiProtocolHeaderInvariants.lean#L49) |
| `lemma` | [`TunnelFrame.push_l2_tunnel_headers`](../TDN/Models/MultiProtocolHeaderInvariants.lean#L56) |
| `lemma` | [`TunnelFrame.push_macsec_headers`](../TDN/Models/MultiProtocolHeaderInvariants.lean#L63) |
| `lemma` | [`TunnelFrame.push_macsec_pdu_headers`](../TDN/Models/MultiProtocolHeaderInvariants.lean#L68) |
| `lemma` | [`TunnelFrame.pop_macsec_pdu_headers`](../TDN/Models/MultiProtocolHeaderInvariants.lean#L73) |
| `lemma` | [`TunnelFrame.pop_ipsec_headers`](../TDN/Models/MultiProtocolHeaderInvariants.lean#L82) |
| `lemma` | [`TunnelFrame.pop_macsec_headers`](../TDN/Models/MultiProtocolHeaderInvariants.lean#L90) |
| `lemma` | [`TunnelFrame.pop_l2_tunnel_headers`](../TDN/Models/MultiProtocolHeaderInvariants.lean#L98) |
| `lemma` | [`unwrap_l2_tunnel_has_body`](../TDN/Models/MultiProtocolHeaderInvariants.lean#L106) |
| `def` | [`HeaderBounds`](../TDN/Models/MultiProtocolHeaderInvariants.lean#L124) |
| `lemma` | [`_root_.TDN.DeviceDatapath.receive_preserves_headers`](../TDN/Models/MultiProtocolHeaderInvariants.lean#L127) |
| `lemma` | [`_root_.TDN.IpRouting.steps_preserves_headers`](../TDN/Models/MultiProtocolHeaderInvariants.lean#L135) |
| `lemma` | [`_root_.TDN.NetfilterAcl.steps_preserves_headers`](../TDN/Models/MultiProtocolHeaderInvariants.lean#L146) |
| `lemma` | [`_root_.TDN.IpsecXfrm.steps_preserves_headers`](../TDN/Models/MultiProtocolHeaderInvariants.lean#L156) |
| `lemma` | [`_root_.TDN.MacsecSecY.steps_preserves_headers`](../TDN/Models/MultiProtocolHeaderInvariants.lean#L171) |
| `lemma` | [`_root_.TDN.L2Tunnel.steps_preserves_headers`](../TDN/Models/MultiProtocolHeaderInvariants.lean#L191) |
| `lemma` | [`_root_.TDN.L2Bridge.steps_preserves_headers`](../TDN/Models/MultiProtocolHeaderInvariants.lean#L205) |
| `lemma` | [`_root_.TDN.L2Bridge.transmit_preserves_headers`](../TDN/Models/MultiProtocolHeaderInvariants.lean#L214) |
| `lemma` | [`_root_.TDN.DeviceDatapath.deliver_preserves_headers`](../TDN/Models/MultiProtocolHeaderInvariants.lean#L222) |
| `lemma` | [`step_preserves_headers`](../TDN/Models/MultiProtocolHeaderInvariants.lean#L231) |
| `theorem` | [`all_traces_preserve_headers`](../TDN/Models/MultiProtocolHeaderInvariants.lean#L249) |
| `lemma` | [`field_byte_bound`](../TDN/Models/MultiProtocolHeaderInvariants.lean#L263) |
| `lemma` | [`matched_network_hop_bound`](../TDN/Models/MultiProtocolHeaderInvariants.lean#L274) |
| `lemma` | [`decoded_source_headers`](../TDN/Models/MultiProtocolHeaderInvariants.lean#L285) |

</details>

### InnerHeaderPreservation

Source: [InnerHeaderPreservation.lean](../TDN/Models/InnerHeaderPreservation.lean).

Shows that the original packet header survives modeled wrapping, unwrapping and forwarding. The single-step result is lifted to every finite execution. The result concerns the original header retained by the model.

<details>
<summary>All 3 named declarations in InnerHeaderPreservation</summary>

| Kind | Declaration |
| --- | --- |
| `lemma` | [`unwrap_preserves_original_header`](../TDN/Models/InnerHeaderPreservation.lean#L6) |
| `lemma` | [`step_preserves_original_header`](../TDN/Models/InnerHeaderPreservation.lean#L19) |
| `theorem` | [`all_traces_preserve_original_header`](../TDN/Models/InnerHeaderPreservation.lean#L27) |

</details>

### InterfaceInventoryClosure

Source: [InterfaceInventoryClosure.lean](../TDN/Models/InterfaceInventoryClosure.lean).

Keeps every reachable packet state within an explicit interface inventory. Local conditions cover each possible interface change. The general execution theorem reuses those conditions across any finite run.

<details>
<summary>All 3 named declarations in InterfaceInventoryClosure</summary>

| Kind | Declaration |
| --- | --- |
| `structure` | [`IfaceConditions`](../TDN/Models/InterfaceInventoryClosure.lean#L5) |
| `lemma` | [`step_preserves_iface_inventory`](../TDN/Models/InterfaceInventoryClosure.lean#L16) |
| `theorem` | [`all_traces_stay_in_iface_inventory`](../TDN/Models/InterfaceInventoryClosure.lean#L54) |

</details>

### ExecutableAclMatchers

Source: [ExecutableAclMatchers.lean](../TDN/Models/ExecutableAclMatchers.lean).

Provides decidability instances for concrete rule acceptance and association-to-policy binding. The instances let Lean compute these finite conditions when a network application supplies concrete records.

<details>
<summary>All 0 named declarations in ExecutableAclMatchers</summary>

| Kind | Declaration |
| --- | --- |

Explicit instances:

- [Instance at line 5](../TDN/Models/ExecutableAclMatchers.lean#L5)
- [Instance at line 10](../TDN/Models/ExecutableAclMatchers.lean#L10)

</details>

### NetfilterToRoutingLemmas

Source: [NetfilterToRoutingLemmas.lean](../TDN/Models/NetfilterToRoutingLemmas.lean).

Preserves interface, source-address and authentication facts between arrival, route selection and filtering. Several lemmas show that route and association choices depend on the specified address fields. These facts connect finite rule checks to arbitrary eligible packets.

<details>
<summary>All 8 named declarations in NetfilterToRoutingLemmas</summary>

| Kind | Declaration |
| --- | --- |
| `lemma` | [`ingress_has_native_ifaces`](../TDN/Models/NetfilterToRoutingLemmas.lean#L6) |
| `lemma` | [`route_from_ingress_preserves_local_state`](../TDN/Models/NetfilterToRoutingLemmas.lean#L15) |
| `lemma` | [`association_matches_depends_on_addresses`](../TDN/Models/NetfilterToRoutingLemmas.lean#L29) |
| `lemma` | [`selected_associations_depend_on_addresses`](../TDN/Models/NetfilterToRoutingLemmas.lean#L35) |
| `lemma` | [`selected_route_depends_on_destination`](../TDN/Models/NetfilterToRoutingLemmas.lean#L42) |
| `def` | [`addressPoint`](../TDN/Models/NetfilterToRoutingLemmas.lean#L48) |
| `lemma` | [`decrypted_route_has_authentication`](../TDN/Models/NetfilterToRoutingLemmas.lean#L53) |
| `lemma` | [`ingress_route_authentication`](../TDN/Models/NetfilterToRoutingLemmas.lean#L61) |

</details>

### PerStageMtuInvariants

Source: [PerStageMtuInvariants.lean](../TDN/Models/PerStageMtuInvariants.lean).

States the size conditions needed at each packet-processing phase. Its main theorem proves that one permitted native step preserves those conditions. The proof accounts for source datagrams, ordered filtering, route selection, successful decryption and the length added by nested ESP.

<details>
<summary>All 13 named declarations in PerStageMtuInvariants</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`BodySizeBudget`](../TDN/Models/PerStageMtuInvariants.lean#L9) |
| `lemma` | [`body_budget_has_length`](../TDN/Models/PerStageMtuInvariants.lean#L19) |
| `lemma` | [`decoded_source_body_budget`](../TDN/Models/PerStageMtuInvariants.lean#L49) |
| `def` | [`AuthenticationSizeBound`](../TDN/Models/PerStageMtuInvariants.lean#L64) |
| `def` | [`FilteredSizeBound`](../TDN/Models/PerStageMtuInvariants.lean#L69) |
| `def` | [`SizeRouted`](../TDN/Models/PerStageMtuInvariants.lean#L77) |
| `def` | [`ReadySizeBound`](../TDN/Models/PerStageMtuInvariants.lean#L82) |
| `def` | [`SizeInvariant`](../TDN/Models/PerStageMtuInvariants.lean#L88) |
| `structure` | [`SizeChecks`](../TDN/Models/PerStageMtuInvariants.lean#L107) |
| `lemma` | [`filtered_size_from_checks`](../TDN/Models/PerStageMtuInvariants.lean#L140) |
| `lemma` | [`authentication_bound_empty`](../TDN/Models/PerStageMtuInvariants.lean#L193) |
| `lemma` | [`size_ready_if_not_required`](../TDN/Models/PerStageMtuInvariants.lean#L198) |
| `theorem` | [`device_step_preserves_size_budget`](../TDN/Models/PerStageMtuInvariants.lean#L206) |

</details>

### FirewallRuleLengthGuards

Source: [FirewallRuleLengthGuards.lean](../TDN/Models/FirewallRuleLengthGuards.lean).

Derives size bounds from ordered firewall rules. A bound can come from the accepting rule, an earlier oversized-packet denial, or the size established by authenticated decryption. The program theorem proves the bound for every accepted packet under its explicit route and policy conditions.

<details>
<summary>All 9 named declarations in FirewallRuleLengthGuards</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`EarlierSizeGuard`](../TDN/Models/FirewallRuleLengthGuards.lean#L5) |
| `def` | [`SizeBoundAtom`](../TDN/Models/FirewallRuleLengthGuards.lean#L16) |
| `def` | [`RuleSizeBound`](../TDN/Models/FirewallRuleLengthGuards.lean#L26) |
| `def` | [`RouteExcludesPolicy`](../TDN/Models/FirewallRuleLengthGuards.lean#L38) |
| `lemma` | [`route_and_policy_overlap`](../TDN/Models/FirewallRuleLengthGuards.lean#L45) |
| `lemma` | [`checked_rule_size_bound`](../TDN/Models/FirewallRuleLengthGuards.lean#L51) |
| `def` | [`SizedRuleCheck`](../TDN/Models/FirewallRuleLengthGuards.lean#L89) |
| `def` | [`SizedProgramChecks`](../TDN/Models/FirewallRuleLengthGuards.lean#L99) |
| `theorem` | [`checked_program_size_bounds`](../TDN/Models/FirewallRuleLengthGuards.lean#L127) |

Explicit instances:

- [Instance at line 10](../TDN/Models/FirewallRuleLengthGuards.lean#L10)
- [Instance at line 21](../TDN/Models/FirewallRuleLengthGuards.lean#L21)
- [Instance at line 31](../TDN/Models/FirewallRuleLengthGuards.lean#L31)
- [Instance at line 41](../TDN/Models/FirewallRuleLengthGuards.lean#L41)
- [Instance at line 108](../TDN/Models/FirewallRuleLengthGuards.lean#L108)
- [Instance at line 115](../TDN/Models/FirewallRuleLengthGuards.lean#L115)

</details>

### IpAndTransportHeaderCodec

Source: [IpAndTransportHeaderCodec.lean](../TDN/Models/IpAndTransportHeaderCodec.lean).

Constructs the modeled IPv4, IPv6, UDP, TCP and ICMP header fields and proves that the decoder reads them back. Width and length bounds prevent truncation. Checksums and unused fields are initialized to zero, and the matching condition covers the listed field comparisons and sizes. Protocol checksum validation remains separate.

<details>
<summary>All 17 named declarations in IpAndTransportHeaderCodec</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`encodeIPv4Header`](../TDN/Models/IpAndTransportHeaderCodec.lean#L5) |
| `lemma` | [`encoded_ipv4_header_length`](../TDN/Models/IpAndTransportHeaderCodec.lean#L15) |
| `theorem` | [`encoded_ipv4_header_matches`](../TDN/Models/IpAndTransportHeaderCodec.lean#L22) |
| `def` | [`encodeIPv6Header`](../TDN/Models/IpAndTransportHeaderCodec.lean#L42) |
| `lemma` | [`encoded_ipv6_header_length`](../TDN/Models/IpAndTransportHeaderCodec.lean#L47) |
| `theorem` | [`encoded_ipv6_header_matches`](../TDN/Models/IpAndTransportHeaderCodec.lean#L51) |
| `def` | [`encodeUDPHeader`](../TDN/Models/IpAndTransportHeaderCodec.lean#L68) |
| `lemma` | [`encoded_udp_header_length`](../TDN/Models/IpAndTransportHeaderCodec.lean#L72) |
| `theorem` | [`encoded_udp_header_matches`](../TDN/Models/IpAndTransportHeaderCodec.lean#L76) |
| `def` | [`encodeICMPHeader`](../TDN/Models/IpAndTransportHeaderCodec.lean#L87) |
| `lemma` | [`encoded_icmp_header_length`](../TDN/Models/IpAndTransportHeaderCodec.lean#L90) |
| `theorem` | [`encoded_icmp_header_matches`](../TDN/Models/IpAndTransportHeaderCodec.lean#L94) |
| `def` | [`encodeTCPHeader`](../TDN/Models/IpAndTransportHeaderCodec.lean#L107) |
| `lemma` | [`encoded_tcp_header_length`](../TDN/Models/IpAndTransportHeaderCodec.lean#L113) |
| `theorem` | [`encoded_tcp_header_matches`](../TDN/Models/IpAndTransportHeaderCodec.lean#L118) |
| `lemma` | [`encoded_ipv4_flags`](../TDN/Models/IpAndTransportHeaderCodec.lean#L142) |
| `lemma` | [`encoded_ipv4_identity`](../TDN/Models/IpAndTransportHeaderCodec.lean#L148) |

</details>

### RawPacketDecodeAndHooks

Source: [RawPacketDecodeAndHooks.lean](../TDN/Models/RawPacketDecodeAndHooks.lean).

Defines raw packet decoding, IP and link-layer filter contexts, and the observed processing inventory. The inventory records interface names, header generation and supported encryption-size or encapsulation settings. These definitions state the conditions needed to connect byte observations with packet-processing proofs.

<details>
<summary>All 38 named declarations in RawPacketDecodeAndHooks</summary>

| Kind | Declaration |
| --- | --- |
| `inductive` | [`Hook`](../TDN/Models/RawPacketDecodeAndHooks.lean#L6) |
| `inductive` | [`RawPacket`](../TDN/Models/RawPacketDecodeAndHooks.lean#L10) |
| `def` | [`RawPacket.Bytes`](../TDN/Models/RawPacketDecodeAndHooks.lean#L15) |
| `def` | [`RawPacket.Decoded`](../TDN/Models/RawPacketDecodeAndHooks.lean#L19) |
| `def` | [`RawPacket.Complete`](../TDN/Models/RawPacketDecodeAndHooks.lean#L36) |
| `def` | [`RawPacket.Fragment`](../TDN/Models/RawPacketDecodeAndHooks.lean#L45) |
| `inductive` | [`DecodeOutcome`](../TDN/Models/RawPacketDecodeAndHooks.lean#L56) |
| `def` | [`DecodeOutcome.Valid`](../TDN/Models/RawPacketDecodeAndHooks.lean#L60) |
| `def` | [`Ingress`](../TDN/Models/RawPacketDecodeAndHooks.lean#L67) |
| `def` | [`inputPacket`](../TDN/Models/RawPacketDecodeAndHooks.lean#L72) |
| `def` | [`InputAdmitted`](../TDN/Models/RawPacketDecodeAndHooks.lean#L77) |
| `structure` | [`Context`](../TDN/Models/RawPacketDecodeAndHooks.lean#L83) |
| `def` | [`Context.Packet`](../TDN/Models/RawPacketDecodeAndHooks.lean#L90) |
| `def` | [`Context.AtHook`](../TDN/Models/RawPacketDecodeAndHooks.lean#L98) |
| `structure` | [`LinkContext`](../TDN/Models/RawPacketDecodeAndHooks.lean#L118) |
| `structure` | [`L2TunnelEncoding`](../TDN/Models/RawPacketDecodeAndHooks.lean#L124) |
| `def` | [`L2TunnelEncoding.header`](../TDN/Models/RawPacketDecodeAndHooks.lean#L130) |
| `def` | [`L2TunnelEncoding.session`](../TDN/Models/RawPacketDecodeAndHooks.lean#L133) |
| `def` | [`l2TunnelNetworkOrder`](../TDN/Models/RawPacketDecodeAndHooks.lean#L136) |
| `def` | [`L2TunnelEncoding.Valid`](../TDN/Models/RawPacketDecodeAndHooks.lean#L139) |
| `structure` | [`L2TunnelBinding`](../TDN/Models/RawPacketDecodeAndHooks.lean#L151) |
| `structure` | [`MKAEndpoint`](../TDN/Models/RawPacketDecodeAndHooks.lean#L159) |
| `structure` | [`IpsecSizeBinding`](../TDN/Models/RawPacketDecodeAndHooks.lean#L166) |
| `def` | [`IpsecSizeBinding.EncodedSize`](../TDN/Models/RawPacketDecodeAndHooks.lean#L172) |
| `def` | [`IpsecSizeBinding.Valid`](../TDN/Models/RawPacketDecodeAndHooks.lean#L175) |
| `structure` | [`Inventory`](../TDN/Models/RawPacketDecodeAndHooks.lean#L185) |
| `inductive` | [`UDPMode`](../TDN/Models/RawPacketDecodeAndHooks.lean#L194) |
| `structure` | [`UDPBinding`](../TDN/Models/RawPacketDecodeAndHooks.lean#L198) |
| `def` | [`UDPBinding.Tuple`](../TDN/Models/RawPacketDecodeAndHooks.lean#L215) |
| `def` | [`UDPBinding.Framing`](../TDN/Models/RawPacketDecodeAndHooks.lean#L220) |
| `def` | [`UDPBinding.WellFormed`](../TDN/Models/RawPacketDecodeAndHooks.lean#L229) |
| `def` | [`words16`](../TDN/Models/RawPacketDecodeAndHooks.lean#L258) |
| `def` | [`ChecksumValid`](../TDN/Models/RawPacketDecodeAndHooks.lean#L263) |
| `def` | [`networkOrder`](../TDN/Models/RawPacketDecodeAndHooks.lean#L266) |
| `def` | [`pseudoHeader`](../TDN/Models/RawPacketDecodeAndHooks.lean#L269) |
| `def` | [`optionsValid`](../TDN/Models/RawPacketDecodeAndHooks.lean#L277) |
| `def` | [`IPv4OptionsValid`](../TDN/Models/RawPacketDecodeAndHooks.lean#L287) |
| `def` | [`RawPacket.PreHookValid`](../TDN/Models/RawPacketDecodeAndHooks.lean#L290) |

Explicit instances:

- [Instance at line 147](../TDN/Models/RawPacketDecodeAndHooks.lean#L147)
- [Instance at line 181](../TDN/Models/RawPacketDecodeAndHooks.lean#L181)
- [Instance at line 243](../TDN/Models/RawPacketDecodeAndHooks.lean#L243)
- [Instance at line 248](../TDN/Models/RawPacketDecodeAndHooks.lean#L248)
- [Instance at line 253](../TDN/Models/RawPacketDecodeAndHooks.lean#L253)
- [Instance at line 310](../TDN/Models/RawPacketDecodeAndHooks.lean#L310)
- [Instance at line 315](../TDN/Models/RawPacketDecodeAndHooks.lean#L315)
- [Instance at line 318](../TDN/Models/RawPacketDecodeAndHooks.lean#L318)
- [Instance at line 322](../TDN/Models/RawPacketDecodeAndHooks.lean#L322)
- [Instance at line 326](../TDN/Models/RawPacketDecodeAndHooks.lean#L326)

</details>

### EndpointTransmitSpec

Source: [EndpointTransmitSpec.lean](../TDN/Models/EndpointTransmitSpec.lean).

Defines an application request, its network and transport headers, emitted datagrams, fragments and possible source errors. The validity conditions require correct header fields, payload preservation and reconstruction from fragments. A concrete source processor must prove those conditions for all its outcomes. Header validity also requires that hop limits and protocol fields fit their encoded widths, that IPv6 next-header metadata agrees with the selected protocol, and that ICMP has no synthetic transport ports.

<details>
<summary>All 35 named declarations in EndpointTransmitSpec</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`unsigned`](../TDN/Models/EndpointTransmitSpec.lean#L6) |
| `def` | [`field`](../TDN/Models/EndpointTransmitSpec.lean#L9) |
| `def` | [`protocolNumber`](../TDN/Models/EndpointTransmitSpec.lean#L12) |
| `inductive` | [`Mode`](../TDN/Models/EndpointTransmitSpec.lean#L19) |
| `structure` | [`Request`](../TDN/Models/EndpointTransmitSpec.lean#L24) |
| `def` | [`Request.Overhead`](../TDN/Models/EndpointTransmitSpec.lean#L34) |
| `def` | [`HeaderRepresentable`](../TDN/Models/EndpointTransmitSpec.lean#L37) |
| `def` | [`Request.HeadersRepresentable`](../TDN/Models/EndpointTransmitSpec.lean#L44) |
| `def` | [`Request.TemplateValid`](../TDN/Models/EndpointTransmitSpec.lean#L49) |
| `def` | [`Request.PayloadMatches`](../TDN/Models/EndpointTransmitSpec.lean#L72) |
| `def` | [`Request.ProtocolLimit`](../TDN/Models/EndpointTransmitSpec.lean#L78) |
| `def` | [`Request.PacketSize`](../TDN/Models/EndpointTransmitSpec.lean#L84) |
| `def` | [`Request.MtuOverhead`](../TDN/Models/EndpointTransmitSpec.lean#L87) |
| `def` | [`Request.mtuPayloadBytes`](../TDN/Models/EndpointTransmitSpec.lean#L92) |
| `def` | [`NetworkHeaderMatches`](../TDN/Models/EndpointTransmitSpec.lean#L95) |
| `def` | [`TransportHeaderMatches`](../TDN/Models/EndpointTransmitSpec.lean#L114) |
| `def` | [`EthernetHeaderMatches`](../TDN/Models/EndpointTransmitSpec.lean#L126) |
| `structure` | [`EncodedFragment`](../TDN/Models/EndpointTransmitSpec.lean#L135) |
| `def` | [`EncodedFragment.Raw`](../TDN/Models/EndpointTransmitSpec.lean#L141) |
| `def` | [`EncodedFragment.mtuPayloadBytes`](../TDN/Models/EndpointTransmitSpec.lean#L144) |
| `def` | [`EncodedFragment.AsPiece`](../TDN/Models/EndpointTransmitSpec.lean#L149) |
| `def` | [`EncodedFragment.IPv4Fields`](../TDN/Models/EndpointTransmitSpec.lean#L152) |
| `def` | [`EncodedFragment.IPv6Fields`](../TDN/Models/EndpointTransmitSpec.lean#L160) |
| `structure` | [`EncodedDatagram`](../TDN/Models/EndpointTransmitSpec.lean#L174) |
| `def` | [`EncodedDatagram.Data`](../TDN/Models/EndpointTransmitSpec.lean#L181) |
| `def` | [`EncodedDatagram.Raw`](../TDN/Models/EndpointTransmitSpec.lean#L184) |
| `def` | [`EncodedDatagram.mtuPayloadBytes`](../TDN/Models/EndpointTransmitSpec.lean#L187) |
| `def` | [`EncodedDatagram.Decoded`](../TDN/Models/EndpointTransmitSpec.lean#L192) |
| `def` | [`EncodedDatagram.HeaderFrom`](../TDN/Models/EndpointTransmitSpec.lean#L206) |
| `def` | [`EncodedDatagram.Reassembles`](../TDN/Models/EndpointTransmitSpec.lean#L219) |
| `def` | [`EncodedDatagram.ValidFor`](../TDN/Models/EndpointTransmitSpec.lean#L241) |
| `inductive` | [`Error`](../TDN/Models/EndpointTransmitSpec.lean#L252) |
| `inductive` | [`Outcome`](../TDN/Models/EndpointTransmitSpec.lean#L256) |
| `def` | [`Outcome.Valid`](../TDN/Models/EndpointTransmitSpec.lean#L260) |
| `structure` | [`Processing`](../TDN/Models/EndpointTransmitSpec.lean#L277) |

</details>

### PayloadToNatEncoding

Source: [PayloadToNatEncoding.lean](../TDN/Models/PayloadToNatEncoding.lean).

Encodes payload bytes as a natural number and proves that distinct byte lists remain distinguishable. The decoding theorem recovers the original bytes. These results connect symbolic packet identity to the bytes stored in a frame observation.

<details>
<summary>All 8 named declarations in PayloadToNatEncoding</summary>

| Kind | Declaration |
| --- | --- |
| `lemma` | [`payload_code_concat`](../TDN/Models/PayloadToNatEncoding.lean#L6) |
| `lemma` | [`payload_code_as_digits`](../TDN/Models/PayloadToNatEncoding.lean#L10) |
| `lemma` | [`digits_payload_code`](../TDN/Models/PayloadToNatEncoding.lean#L17) |
| `theorem` | [`payload_code_injective`](../TDN/Models/PayloadToNatEncoding.lean#L29) |
| `lemma` | [`EthernetFrame.Describes.plain_ethernet_payload`](../TDN/Models/PayloadToNatEncoding.lean#L43) |
| `lemma` | [`EthernetFrame.Describes.plain_ip_payload`](../TDN/Models/PayloadToNatEncoding.lean#L51) |
| `def` | [`decodePayload`](../TDN/Models/PayloadToNatEncoding.lean#L65) |
| `lemma` | [`decode_payload_payload_code`](../TDN/Models/PayloadToNatEncoding.lean#L68) |

</details>

### PlannedDatagramFragmentation

Source: [PlannedDatagramFragmentation.lean](../TDN/Models/PlannedDatagramFragmentation.lean).

Applies a fragment plan to a datagram and proves reassembly. A separate result shows that a packet larger than the MTU needs multiple pieces. The proof relies on the bounded partition and fragment-header conditions.

<details>
<summary>All 7 named declarations in PlannedDatagramFragmentation</summary>

| Kind | Declaration |
| --- | --- |
| `lemma` | [`made_fragments_length`](../TDN/Models/PlannedDatagramFragmentation.lean#L5) |
| `lemma` | [`partition_of_oversized_packet_has_multiple_chunks`](../TDN/Models/PlannedDatagramFragmentation.lean#L12) |
| `def` | [`EncodedDatagram.withPlannedFragments`](../TDN/Models/PlannedDatagramFragmentation.lean#L24) |
| `lemma` | [`EncodedDatagram.planned_body`](../TDN/Models/PlannedDatagramFragmentation.lean#L30) |
| `lemma` | [`EncodedDatagram.planned_data`](../TDN/Models/PlannedDatagramFragmentation.lean#L33) |
| `lemma` | [`EncodedDatagram.planned_raw`](../TDN/Models/PlannedDatagramFragmentation.lean#L36) |
| `theorem` | [`EncodedDatagram.planned_fragments_reassemble`](../TDN/Models/PlannedDatagramFragmentation.lean#L39) |

</details>

### AclFlowCoverageMasks

Source: [AclFlowCoverageMasks.lean](../TDN/Models/AclFlowCoverageMasks.lean).

Describes a set of packets using finite conditions on addresses, protocols, ports and interfaces. The coverage proof checks ordered rules and establishes that every packet satisfying the description is allowed. Rejected earlier conditions remain part of the proof, so an accepting rule cannot hide a preceding denial.

<details>
<summary>All 10 named declarations in AclFlowCoverageMasks</summary>

| Kind | Declaration |
| --- | --- |
| `structure` | [`AclFlowSelector`](../TDN/Models/AclFlowCoverageMasks.lean#L5) |
| `def` | [`AclFlowSelector.Matches`](../TDN/Models/AclFlowCoverageMasks.lean#L22) |
| `def` | [`AclFlowSelector.Allows`](../TDN/Models/AclFlowCoverageMasks.lean#L38) |
| `lemma` | [`AclFlowSelector.allowed_atom_holds`](../TDN/Models/AclFlowCoverageMasks.lean#L57) |
| `def` | [`AclFlowSelector.Rejects`](../TDN/Models/AclFlowCoverageMasks.lean#L86) |
| `lemma` | [`AclFlowSelector.rejected_atom_fails`](../TDN/Models/AclFlowCoverageMasks.lean#L101) |
| `def` | [`AclFlowSelector.IsPermittedByAclChain`](../TDN/Models/AclFlowCoverageMasks.lean#L132) |
| `def` | [`AclFlowSelector.checkPermittedByAclChain`](../TDN/Models/AclFlowCoverageMasks.lean#L138) |
| `lemma` | [`AclFlowSelector.finite_covers_correct`](../TDN/Models/AclFlowCoverageMasks.lean#L145) |
| `theorem` | [`AclFlowSelector.covered_packets_are_allowed`](../TDN/Models/AclFlowCoverageMasks.lean#L156) |

Explicit instances:

- [Instance at line 34](../TDN/Models/AclFlowCoverageMasks.lean#L34)
- [Instance at line 54](../TDN/Models/AclFlowCoverageMasks.lean#L54)
- [Instance at line 98](../TDN/Models/AclFlowCoverageMasks.lean#L98)
- [Instance at line 153](../TDN/Models/AclFlowCoverageMasks.lean#L153)

</details>

### RawIkeAndUdpEspByteOffsets

Source: [RawIkeAndUdpEspByteOffsets.lean](../TDN/Models/RawIkeAndUdpEspByteOffsets.lean).

Derives supported IKE and UDP-encapsulated ESP framing from the original packet bytes. The lemmas connect byte offsets and lengths with the packet fields used by filter proofs. They require the relevant decoding and eligibility premises.

<details>
<summary>All 4 named declarations in RawIkeAndUdpEspByteOffsets</summary>

| Kind | Declaration |
| --- | --- |
| `lemma` | [`two_byte_field`](../TDN/Models/RawIkeAndUdpEspByteOffsets.lean#L6) |
| `lemma` | [`decoded_ipv4_udp_framing`](../TDN/Models/RawIkeAndUdpEspByteOffsets.lean#L27) |
| `lemma` | [`eligible_ike_has_framing`](../TDN/Models/RawIkeAndUdpEspByteOffsets.lean#L59) |
| `lemma` | [`eligible_udpesp_has_framing`](../TDN/Models/RawIkeAndUdpEspByteOffsets.lean#L98) |

</details>

### EndpointTransmitContract

Source: [EndpointTransmitContract.lean](../TDN/Models/EndpointTransmitContract.lean).

Separates the conditions for successful packet generation from the conditions for source errors. The main theorem combines both sets of conditions and establishes validity for every result returned by a supplied source processor.

<details>
<summary>All 4 named declarations in EndpointTransmitContract</summary>

| Kind | Declaration |
| --- | --- |
| `structure` | [`EmissionConditions`](../TDN/Models/EndpointTransmitContract.lean#L5) |
| `structure` | [`ErrorConditions`](../TDN/Models/EndpointTransmitContract.lean#L36) |
| `lemma` | [`emitted_datagram_valid`](../TDN/Models/EndpointTransmitContract.lean#L50) |
| `theorem` | [`processing_outcomes_valid`](../TDN/Models/EndpointTransmitContract.lean#L66) |

</details>

### OriginIpDatagramCodec

Source: [OriginIpDatagramCodec.lean](../TDN/Models/OriginIpDatagramCodec.lean).

Builds an IP source datagram from an application request. The proofs preserve its payload, selected addresses and transport fields, source fragment flags and declared lengths. Valid request templates and size bounds provide the required encoding premises.

<details>
<summary>All 10 named declarations in OriginIpDatagramCodec</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`sourceFlags`](../TDN/Models/OriginIpDatagramCodec.lean#L6) |
| `lemma` | [`source_flags_fit`](../TDN/Models/OriginIpDatagramCodec.lean#L9) |
| `lemma` | [`source_flags_are_not_fragments`](../TDN/Models/OriginIpDatagramCodec.lean#L13) |
| `lemma` | [`source_flags_match_df`](../TDN/Models/OriginIpDatagramCodec.lean#L18) |
| `def` | [`sourceHeader`](../TDN/Models/OriginIpDatagramCodec.lean#L23) |
| `def` | [`encodeSourceDatagram`](../TDN/Models/OriginIpDatagramCodec.lean#L30) |
| `lemma` | [`Request.ip_template_parts`](../TDN/Models/OriginIpDatagramCodec.lean#L39) |
| `theorem` | [`source_ip_datagram_decodes`](../TDN/Models/OriginIpDatagramCodec.lean#L55) |
| `lemma` | [`source_ip_datagram_flags`](../TDN/Models/OriginIpDatagramCodec.lean#L145) |
| `theorem` | [`source_ip_whole_datagram_valid`](../TDN/Models/OriginIpDatagramCodec.lean#L153) |

</details>

### OriginEthernetFrameCodec

Source: [OriginEthernetFrameCodec.lean](../TDN/Models/OriginEthernetFrameCodec.lean).

Builds an Ethernet source datagram from a header and payload. The proofs establish the supported header interpretation, payload identity and valid whole-frame emission within the supplied MTU.

<details>
<summary>All 4 named declarations in OriginEthernetFrameCodec</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`encodeSourceEthernet`](../TDN/Models/OriginEthernetFrameCodec.lean#L6) |
| `lemma` | [`source_ethernet_mtu_bytes`](../TDN/Models/OriginEthernetFrameCodec.lean#L10) |
| `theorem` | [`source_ethernet_datagram_decodes`](../TDN/Models/OriginEthernetFrameCodec.lean#L13) |
| `theorem` | [`source_ethernet_whole_datagram_valid`](../TDN/Models/OriginEthernetFrameCodec.lean#L27) |

</details>

### OriginL3L4HeaderCodec

Source: [OriginL3L4HeaderCodec.lean](../TDN/Models/OriginL3L4HeaderCodec.lean).

Selects the network and transport encoders for a supported source request. The template conditions spell out the supported protocols and field bounds. The matching theorems connect those conditions to the generated bytes.

<details>
<summary>All 9 named declarations in OriginL3L4HeaderCodec</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`TransportTemplate`](../TDN/Models/OriginL3L4HeaderCodec.lean#L6) |
| `def` | [`encodeTransportHeader`](../TDN/Models/OriginL3L4HeaderCodec.lean#L11) |
| `theorem` | [`source_transport_header_matches`](../TDN/Models/OriginL3L4HeaderCodec.lean#L16) |
| `lemma` | [`transport_template_protocol_bound`](../TDN/Models/OriginL3L4HeaderCodec.lean#L44) |
| `def` | [`NetworkTemplate`](../TDN/Models/OriginL3L4HeaderCodec.lean#L55) |
| `def` | [`networkHeaderSize`](../TDN/Models/OriginL3L4HeaderCodec.lean#L61) |
| `def` | [`networkProtocolLimit`](../TDN/Models/OriginL3L4HeaderCodec.lean#L64) |
| `def` | [`encodeNetworkHeader`](../TDN/Models/OriginL3L4HeaderCodec.lean#L67) |
| `theorem` | [`source_network_header_matches`](../TDN/Models/OriginL3L4HeaderCodec.lean#L71) |

</details>

### ValidHeaderFieldWidths

Source: [ValidHeaderFieldWidths.lean](../TDN/Models/ValidHeaderFieldWidths.lean).

Proves that a valid emitted datagram requires fields that fit their packet encodings. The results identify necessary hop-limit, protocol and header conditions for source requests.

<details>
<summary>All 2 named declarations in ValidHeaderFieldWidths</summary>

| Kind | Declaration |
| --- | --- |
| `lemma` | [`EncodedDatagram.valid_source_hop_bound`](../TDN/Models/ValidHeaderFieldWidths.lean#L5) |
| `lemma` | [`EncodedDatagram.valid_source_header_representable`](../TDN/Models/ValidHeaderFieldWidths.lean#L24) |

</details>

### OriginHostIpFragmentation

Source: [OriginHostIpFragmentation.lean](../TDN/Models/OriginHostIpFragmentation.lean).

Connects source-request encoding to IP fragmentation. The resulting datagram preserves the application payload and source fields, and its fragments satisfy the source-validity condition for the configured MTU.

<details>
<summary>All 3 named declarations in OriginHostIpFragmentation</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`encodeFragmentedSourceDatagram`](../TDN/Models/OriginHostIpFragmentation.lean#L6) |
| `lemma` | [`source_ip_fragmentation_preserves`](../TDN/Models/OriginHostIpFragmentation.lean#L11) |
| `theorem` | [`source_ip_fragmented_datagram_valid`](../TDN/Models/OriginHostIpFragmentation.lean#L23) |

</details>

### OriginStreamSegmentation

Source: [OriginStreamSegmentation.lean](../TDN/Models/OriginStreamSegmentation.lean).

Splits stream data into source datagrams that fit the MTU and protocol-length limits. The validity theorem accounts for every segment and preserves the complete application byte sequence. Datagram requests retain the corresponding fragmentation behavior.

<details>
<summary>All 6 named declarations in OriginStreamSegmentation</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`Request.segmentCapacity`](../TDN/Models/OriginStreamSegmentation.lean#L5) |
| `lemma` | [`Request.ip_overhead_bounds`](../TDN/Models/OriginStreamSegmentation.lean#L8) |
| `lemma` | [`Request.segment_capacity_positive`](../TDN/Models/OriginStreamSegmentation.lean#L22) |
| `def` | [`sourceIPDatagrams`](../TDN/Models/OriginStreamSegmentation.lean#L29) |
| `lemma` | [`source_whole_application`](../TDN/Models/OriginStreamSegmentation.lean#L36) |
| `theorem` | [`source_ip_datagrams_valid`](../TDN/Models/OriginStreamSegmentation.lean#L40) |

</details>

### OriginEndpointTransmitter

Source: [OriginEndpointTransmitter.lean](../TDN/Models/OriginEndpointTransmitter.lean).

Implements the modeled source processor for supported IP and Ethernet requests. It emits datagrams or reports an invalid template, invalid MTU, excessive protocol length or a forbidden oversized datagram. Its general correctness theorem requires an MTU of at least 1280 and establishes the specified result for every request.

<details>
<summary>All 8 named declarations in OriginEndpointTransmitter</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`processSource`](../TDN/Models/OriginEndpointTransmitter.lean#L10) |
| `theorem` | [`source_processing_valid_for_representable_headers`](../TDN/Models/OriginEndpointTransmitter.lean#L26) |
| `def` | [`sourceProcessing`](../TDN/Models/OriginEndpointTransmitter.lean#L96) |
| `lemma` | [`Request.template_headers_representable`](../TDN/Models/OriginEndpointTransmitter.lean#L99) |
| `theorem` | [`source_processing_valid`](../TDN/Models/OriginEndpointTransmitter.lean#L107) |
| `lemma` | [`source_ip_emission_shape`](../TDN/Models/OriginEndpointTransmitter.lean#L114) |
| `lemma` | [`source_ethernet_emission_shape`](../TDN/Models/OriginEndpointTransmitter.lean#L133) |
| `lemma` | [`source_ip_datagrams_have_source_headers`](../TDN/Models/OriginEndpointTransmitter.lean#L149) |

Explicit instances:

- [Instance at line 6](../TDN/Models/OriginEndpointTransmitter.lean#L6)

</details>

### OriginTransmitterSatisfiesContract

Source: [OriginTransmitterSatisfiesContract.lean](../TDN/Models/OriginTransmitterSatisfiesContract.lean).

Packages the source processor correctness results into its successful-emission and error conditions. Other proofs can reuse those conditions without repeating the source processor case analysis.

<details>
<summary>All 2 named declarations in OriginTransmitterSatisfiesContract</summary>

| Kind | Declaration |
| --- | --- |
| `theorem` | [`source_processing_emission_conditions`](../TDN/Models/OriginTransmitterSatisfiesContract.lean#L6) |
| `theorem` | [`source_processing_error_conditions`](../TDN/Models/OriginTransmitterSatisfiesContract.lean#L44) |

</details>

### MultiStepTraceBridge

Source: [MultiStepTraceBridge.lean](../TDN/Models/MultiStepTraceBridge.lean).

Maps detailed executions to a simpler transition system. Actions omitted by the mapping must preserve the represented state. The general theorem constructs the corresponding simpler execution from the per-step mapping condition.

<details>
<summary>All 6 named declarations in MultiStepTraceBridge</summary>

| Kind | Declaration |
| --- | --- |
| `theorem` | [`optional_actions`](../TDN/Models/MultiStepTraceBridge.lean#L5) |
| `theorem` | [`action_member_has_actual_step`](../TDN/Models/MultiStepTraceBridge.lean#L30) |
| `theorem` | [`project_forwarding`](../TDN/Models/MultiStepTraceBridge.lean#L44) |
| `def` | [`finish`](../TDN/Models/MultiStepTraceBridge.lean#L63) |
| `def` | [`Checks`](../TDN/Models/MultiStepTraceBridge.lean#L67) |
| `theorem` | [`reaches`](../TDN/Models/MultiStepTraceBridge.lean#L78) |

Explicit instances:

- [Instance at line 71](../TDN/Models/MultiStepTraceBridge.lean#L71)

</details>

### UnfragmentedOrSegmentedEmit

Source: [UnfragmentedOrSegmentedEmit.lean](../TDN/Models/UnfragmentedOrSegmentedEmit.lean).

Emits a datagram as one fragment when it fits and constructs fragments when necessary. The proofs show that both choices reassemble to the original bytes. The one-fragment lemma connects a proved MTU bound to the packet-sizing requirement.

<details>
<summary>All 19 named declarations in UnfragmentedOrSegmentedEmit</summary>

| Kind | Declaration |
| --- | --- |
| `def` | [`EncodedDatagram.wholeFragment`](../TDN/Models/UnfragmentedOrSegmentedEmit.lean#L5) |
| `def` | [`EncodedDatagram.asWhole`](../TDN/Models/UnfragmentedOrSegmentedEmit.lean#L8) |
| `lemma` | [`EncodedDatagram.as_whole_body`](../TDN/Models/UnfragmentedOrSegmentedEmit.lean#L11) |
| `lemma` | [`EncodedDatagram.as_whole_application`](../TDN/Models/UnfragmentedOrSegmentedEmit.lean#L14) |
| `lemma` | [`EncodedDatagram.as_whole_raw`](../TDN/Models/UnfragmentedOrSegmentedEmit.lean#L17) |
| `lemma` | [`EncodedDatagram.as_whole_mtu_bytes`](../TDN/Models/UnfragmentedOrSegmentedEmit.lean#L20) |
| `lemma` | [`EncodedDatagram.as_whole_decoded`](../TDN/Models/UnfragmentedOrSegmentedEmit.lean#L23) |
| `lemma` | [`EncodedDatagram.as_whole_header_from`](../TDN/Models/UnfragmentedOrSegmentedEmit.lean#L27) |
| `lemma` | [`EncodedDatagram.as_whole_fragment_count`](../TDN/Models/UnfragmentedOrSegmentedEmit.lean#L31) |
| `lemma` | [`EncodedDatagram.whole_fragment_mtu_bytes`](../TDN/Models/UnfragmentedOrSegmentedEmit.lean#L34) |
| `lemma` | [`EncodedDatagram.whole_fragment_pieces_valid`](../TDN/Models/UnfragmentedOrSegmentedEmit.lean#L40) |
| `def` | [`EncodedDatagram.UnfragmentedHeader`](../TDN/Models/UnfragmentedOrSegmentedEmit.lean#L47) |
| `lemma` | [`EncodedDatagram.decoded_header_is_unfragmented`](../TDN/Models/UnfragmentedOrSegmentedEmit.lean#L55) |
| `theorem` | [`EncodedDatagram.whole_packet_reassembles_from_header`](../TDN/Models/UnfragmentedOrSegmentedEmit.lean#L68) |
| `theorem` | [`EncodedDatagram.whole_packet_reassembles`](../TDN/Models/UnfragmentedOrSegmentedEmit.lean#L92) |
| `def` | [`EncodedDatagram.fragmentOnlyWhenNeeded`](../TDN/Models/UnfragmentedOrSegmentedEmit.lean#L117) |
| `lemma` | [`EncodedDatagram.needed_fragmentation_preserves_raw`](../TDN/Models/UnfragmentedOrSegmentedEmit.lean#L120) |
| `lemma` | [`EncodedDatagram.fitting_packet_uses_one_fragment`](../TDN/Models/UnfragmentedOrSegmentedEmit.lean#L125) |
| `theorem` | [`EncodedDatagram.fragment_only_when_needed_reassembles`](../TDN/Models/UnfragmentedOrSegmentedEmit.lean#L130) |

</details>

## Indexed route and ACL checks

The [construction tools](../scripts/construction/README.md#generate-route-and-acl-lookup-hints) prepare two records from the captured tables. Lean checks whether a `FibRouteLookup` includes every winning route and whether an `AclPermitLookup` establishes that the firewall permits the selected traffic.

### IndexedLookupTree

Source: [TDN/Models/IndexedLookupTree.lean](../TDN/Models/IndexedLookupTree.lean)

`LookupTree` stores records in a binary tree. `lookup_mem` proves that a successful indexed lookup returns an actual leaf. `check_with_sound` checks a supplied entry for every leaf and rejects missing branches. A balanced tree supports a lookup in a number of steps proportional to the logarithm of its leaf count.

`NatIndex` follows the bits of a numeric key. `OrderedIndex` compares a key with the value stored at each branch. These structures select proposed witnesses. The calling checker verifies the retrieved record, so an incorrectly constructed index cannot justify an incorrect result.

<details>
<summary>All 10 named declarations in IndexedLookupTree</summary>

| Kind | Declaration |
| --- | --- |
| `inductive` | [`LookupTree`](../TDN/Models/IndexedLookupTree.lean#L8) |
| `def` | [`values`](../TDN/Models/IndexedLookupTree.lean#L16) |
| `def` | [`lookup`](../TDN/Models/IndexedLookupTree.lean#L21) |
| `lemma` | [`lookup_mem`](../TDN/Models/IndexedLookupTree.lean#L27) |
| `def` | [`checkWith`](../TDN/Models/IndexedLookupTree.lean#L42) |
| `theorem` | [`check_with_sound`](../TDN/Models/IndexedLookupTree.lean#L49) |
| `inductive` | [`NatIndex`](../TDN/Models/IndexedLookupTree.lean#L73) |
| `def` | [`NatIndex.lookup`](../TDN/Models/IndexedLookupTree.lean#L78) |
| `inductive` | [`OrderedIndex`](../TDN/Models/IndexedLookupTree.lean#L86) |
| `def` | [`OrderedIndex.lookup`](../TDN/Models/IndexedLookupTree.lean#L91) |

</details>

### FibRouteLookupHints

Source: [TDN/Models/FibRouteLookupHints.lean](../TDN/Models/FibRouteLookupHints.lean)

`FibRouteLookup` supplies the selected routes for one destination address. Every matching captured route is compared with a proposed best route for its incoming interface. Every equal-priority alternative must be retained. Retained records also have checked indices into the original table.

`checked_route_hint_selects_exact_routes` proves that the retained routes are exactly those permitted by `SelectedFibRoute`. The theorem preserves routing-table priority, longest-prefix matching, metric comparisons, and equal-cost alternatives. A new snapshot supplies new records and indices while reusing the same proof.

<details>
<summary>All 7 named declarations in FibRouteLookupHints</summary>

| Kind | Declaration |
| --- | --- |
| `structure` | [`FibRouteLookup`](../TDN/Models/FibRouteLookupHints.lean#L8) |
| `def` | [`FibRouteLookup.best`](../TDN/Models/FibRouteLookupHints.lean#L16) |
| `def` | [`FibRouteLookup.Covers`](../TDN/Models/FibRouteLookupHints.lean#L20) |
| `def` | [`FibRouteLookup.Retains`](../TDN/Models/FibRouteLookupHints.lean#L34) |
| `def` | [`FibRouteLookup.check`](../TDN/Models/FibRouteLookupHints.lean#L45) |
| `lemma` | [`route_hint_covers`](../TDN/Models/FibRouteLookupHints.lean#L49) |
| `theorem` | [`checked_route_hint_selects_exact_routes`](../TDN/Models/FibRouteLookupHints.lean#L70) |

Explicit instances:

- [Instance at line 29](../TDN/Models/FibRouteLookupHints.lean#L29)
- [Instance at line 40](../TDN/Models/FibRouteLookupHints.lean#L40)

</details>

### AclPermitLookupHints

Source: [TDN/Models/AclPermitLookupHints.lean](../TDN/Models/AclPermitLookupHints.lean)

`AclRuleIndex` divides an ordered ACL into earlier rules and a remaining tree containing only allow rules. An `AclPermitLookup` names an allow rule and one rejecting condition for each earlier deny rule. The caller establishes that the indexed rules reconstruct the captured ACL.

`checked_acl_hint_proves_permit` derives `IsPermittedByAclChain` after checking the selected allow rule and every earlier deny rule. The proof preserves first-match behavior. The selected-rule lookup uses a balanced tree; checking earlier deny rules remains necessary.

<details>
<summary>All 10 named declarations in AclPermitLookupHints</summary>

| Kind | Declaration |
| --- | --- |
| `structure` | [`AclRuleIndex`](../TDN/Models/AclPermitLookupHints.lean#L8) |
| `structure` | [`AclPermitLookup`](../TDN/Models/AclPermitLookupHints.lean#L13) |
| `def` | [`AclRuleIndex.rules`](../TDN/Models/AclPermitLookupHints.lean#L18) |
| `def` | [`AclRuleIndex.Valid`](../TDN/Models/AclPermitLookupHints.lean#L20) |
| `def` | [`checkAclPrefix`](../TDN/Models/AclPermitLookupHints.lean#L25) |
| `lemma` | [`checked_acl_prefix_is_safe`](../TDN/Models/AclPermitLookupHints.lean#L33) |
| `lemma` | [`allow_only_rules_permit`](../TDN/Models/AclPermitLookupHints.lean#L52) |
| `lemma` | [`safe_prefix_preserves_permit`](../TDN/Models/AclPermitLookupHints.lean#L66) |
| `def` | [`checkAclPermit`](../TDN/Models/AclPermitLookupHints.lean#L75) |
| `theorem` | [`checked_acl_hint_proves_permit`](../TDN/Models/AclPermitLookupHints.lean#L81) |

Explicit instances:

- [Instance at line 23](../TDN/Models/AclPermitLookupHints.lean#L23)

</details>

## Validation and maintenance

The active library is checked by `lake build`. The [scope guide](theory_scope.md) records which modules and regression cases were retired. The remaining tests exercise the packet, path, authentication, and encryption arguments. The all-theorem axiom audit runs through `scripts/construction/audit_axioms.lean`.

The catalog lists every explicit named declaration and every explicit decidability instance in the inspected source files. The source links identify the current declaration lines. When adding or renaming a module, update its explanation, declaration index, imports, and the counts at the beginning of the document. When changing a theorem's premises, update the corresponding explanation of what a caller must supply.

Build a module and its dependencies from the repository root with:

```sh
lake build TDN.Models.MultiProtocolEncapPreservation
```

Inspect a declaration in Lean by importing its module and using its namespace-qualified name:

```lean
import TDN.Models.MultiProtocolEncapPreservation

#check TDN.MultiProtocolForwarding.all_traces_preserve_stack
#print TDN.MultiProtocolForwarding.LocalConditions
```

`#check` shows the declaration's type, including its parameters, premises, and conclusion. `#print` shows the definition or theorem body, which helps trace how the result depends on the smaller declarations listed in the catalog.
