import TDN.Requirements.BuildDeviceAndIfaceInventory
import TDN.Requirements.DeriveDataPlaneFromDeviceRecords

namespace TDN.Requirements.DeriveEndpointInputOutputRules
open Compliance

inductive AddressView where
  | internet | link
  deriving DecidableEq

def AddressView.read (view : AddressView) (interface : Interface) : Option Nat :=
  match view with
  | .internet => interface.address
  | .link => interface.macAddress

def EthernetTypeAtom : PacketPolicy.MatchCondition → Prop
  | .etherTypes _ => True
  | _ => False

instance (atom : PacketPolicy.MatchCondition) : Decidable (EthernetTypeAtom atom) := by
  cases atom <;> unfold EthernetTypeAtom <;> infer_instance

def AddressView.RuleGuard (view : AddressView) (rule : PacketPolicy.PacketAclRule) : Prop :=
  match view with
  | .internet => DeriveDataPlaneFromDeviceRecords.RuleIPGuard rule
  | .link => .protocol "ethernet" ∈ rule.matchConditions ∧ ∃ atom ∈ rule.matchConditions, EthernetTypeAtom atom

instance (view : AddressView) (rule : PacketPolicy.PacketAclRule) :
    Decidable (view.RuleGuard rule) := by
  cases view <;> unfold AddressView.RuleGuard <;> infer_instance

lemma matching_rule_selects_address_view (view : AddressView) (rule : PacketPolicy.PacketAclRule)
    (guard : view.RuleGuard rule) (packet : PacketPolicy.Packet)
    (matched : rule.toFilter.accepts packet = true) (interface : Interface) :
    interface.PacketAddress packet = view.read interface := by
  cases view with
  | internet =>
    have ip := DeriveDataPlaneFromDeviceRecords.ip_rule_cannot_match_ethernet rule packet guard matched
    simp [Interface.PacketAddress, AddressView.read, ip]
  | link =>
    obtain ⟨protocolAtom, atom, member, typed⟩ := guard
    have ethernet : packet.protocol = "ethernet" :=
      PacketPolicy.matching_condition matched protocolAtom
    have matchesAtom := PacketPolicy.matching_condition matched member
    cases atom <;> simp only [EthernetTypeAtom] at typed
    case etherTypes values =>
      obtain ⟨value, typeEq, _⟩ := matchesAtom
      simp [Interface.PacketAddress, AddressView.read, ethernet, typeEq]

structure EndpointPair where
  view : AddressView
  source : String
  destination : String
  sourceAddress : Nat
  destinationAddress : Nat
  deriving DecidableEq

def EndpointPair.Bound (pair : EndpointPair) (net : MscNetwork) : Prop :=
  (∃ interface ∈ net.interfaces, interface.device = pair.source ∧
    interface.zone = .gray ∧ pair.view.read interface = some pair.sourceAddress) ∧
  ∃ interface ∈ net.interfaces, interface.device = pair.destination ∧
    interface.zone = .gray ∧ pair.view.read interface = some pair.destinationAddress

instance (pair : EndpointPair) (net : MscNetwork) : Decidable (pair.Bound net) := by
  unfold EndpointPair.Bound
  infer_instance

def RangeExcludesNodes (net : MscNetwork) (nodes : String → Prop)
    (view : AddressView) (low high : Nat) : Prop :=
  ∀ interface ∈ net.interfaces, nodes interface.device →
    match view.read interface with
    | none => True
    | some address => address < low ∨ high < address

instance (net : MscNetwork) (nodes : String → Prop) [DecidablePred nodes]
    (view : AddressView) (low high : Nat) :
    Decidable (RangeExcludesNodes net nodes view low high) := by
  unfold RangeExcludesNodes
  have (interface : Interface) : Decidable (match view.read interface with
      | none => True | some address => address < low ∨ high < address) := by
    cases view.read interface <;> infer_instance
  infer_instance

def RangeExclusionAtom (net : MscNetwork) (nodes : String → Prop)
    (view : AddressView) : PacketPolicy.MatchCondition → Prop
  | .sourceRange low high | .destinationRange low high =>
      RangeExcludesNodes net nodes view low high
  | _ => False

instance (net : MscNetwork) (nodes : String → Prop) [DecidablePred nodes]
    (view : AddressView) (atom : PacketPolicy.MatchCondition) :
    Decidable (RangeExclusionAtom net nodes view atom) := by
  cases atom <;> unfold RangeExclusionAtom <;> infer_instance

def RuleEndpointGuard (net : MscNetwork) (nodes : String → Prop)
    (pairs : List EndpointPair) (rule : PacketPolicy.PacketAclRule) : Prop :=
  (∃ pair ∈ pairs, pair.view.RuleGuard rule ∧
    .sourceRange pair.sourceAddress pair.sourceAddress ∈ rule.matchConditions ∧
    .destinationRange pair.destinationAddress pair.destinationAddress ∈ rule.matchConditions) ∨
  ∃ view ∈ [AddressView.internet, .link], view.RuleGuard rule ∧
    ∃ atom ∈ rule.matchConditions, RangeExclusionAtom net nodes view atom

instance (net : MscNetwork) (nodes : String → Prop) [DecidablePred nodes]
    (pairs : List EndpointPair) (rule : PacketPolicy.PacketAclRule) :
    Decidable (RuleEndpointGuard net nodes pairs rule) := by
  unfold RuleEndpointGuard
  infer_instance

lemma address_inventory_owner_uniqueness (net : MscNetwork)
    (coherent : net.AddressInventoryWellFormed) (packet : PacketPolicy.Packet)
    (address : Nat) (first : Interface) (firstMember : first ∈ net.interfaces)
    (second : Interface) (secondMember : second ∈ net.interfaces)
    (firstAddress : first.PacketAddress packet = some address)
    (secondAddress : second.PacketAddress packet = some address) :
    first.device = second.device := by
  unfold Interface.PacketAddress at firstAddress secondAddress
  split at firstAddress
  · rename_i link
    simp only [link] at secondAddress
    exact coherent.2.1 first firstMember second secondMember address firstAddress secondAddress
  · rename_i ip
    simp only [ip, ↓reduceIte] at secondAddress
    exact coherent.2.2.1 first firstMember second secondMember address firstAddress secondAddress

lemma matched_bound_pair_recovers_metadata (net : MscNetwork)
    (coherent : net.AddressInventoryWellFormed) (pair : EndpointPair) (bound : pair.Bound net)
    (rule : PacketPolicy.PacketAclRule) (guard : pair.view.RuleGuard rule)
    (sourceAtom : .sourceRange pair.sourceAddress pair.sourceAddress ∈ rule.matchConditions)
    (destinationAtom : .destinationRange pair.destinationAddress pair.destinationAddress ∈ rule.matchConditions)
    (traffic : Traffic) (supported : net.Supported traffic)
    (matched : rule.toFilter.accepts traffic.packet = true) :
    traffic.sourceDevice = some pair.source ∧ traffic.destinationDevice = some pair.destination ∧
    (∃ interface ∈ net.interfaces, interface.device = pair.source ∧
      interface.zone = .gray ∧ interface.PacketAddress traffic.packet = some traffic.packet.source) ∧
    ∃ interface ∈ net.interfaces, interface.device = pair.destination ∧
      interface.zone = .gray ∧ interface.PacketAddress traffic.packet = some traffic.packet.destination := by
  obtain ⟨source, sourceMember, sourceOwner, sourceGray, sourceAddress⟩ := bound.1
  obtain ⟨destination, destinationMember, destinationOwner, destinationGray, destinationAddress⟩ := bound.2
  have sourceBounds := PacketPolicy.matching_condition matched sourceAtom
  have destinationBounds := PacketPolicy.matching_condition matched destinationAtom
  change pair.sourceAddress ≤ traffic.packet.source ∧ traffic.packet.source ≤ pair.sourceAddress at sourceBounds
  change pair.destinationAddress ≤ traffic.packet.destination ∧ traffic.packet.destination ≤ pair.destinationAddress at destinationBounds
  have sourceEq : traffic.packet.source = pair.sourceAddress := by omega
  have destinationEq : traffic.packet.destination = pair.destinationAddress := by omega
  have sourcePacket : source.PacketAddress traffic.packet = some traffic.packet.source := by
    rw [matching_rule_selects_address_view pair.view rule guard traffic.packet matched source, sourceEq]
    exact sourceAddress
  have destinationPacket : destination.PacketAddress traffic.packet = some traffic.packet.destination := by
    rw [matching_rule_selects_address_view pair.view rule guard traffic.packet matched destination, destinationEq]
    exact destinationAddress
  refine ⟨?_, ?_, ⟨source, sourceMember, sourceOwner, sourceGray, sourcePacket⟩,
    destination, destinationMember, destinationOwner, destinationGray, destinationPacket⟩
  · exact (congrArg Traffic.sourceDevice supported.1).trans
      ((packet_owner_of_interface net traffic.packet source sourceMember _ sourcePacket
        (address_inventory_owner_uniqueness net coherent traffic.packet _)).trans
          (congrArg some sourceOwner))
  · exact (congrArg Traffic.destinationDevice supported.1).trans
      ((packet_owner_of_interface net traffic.packet destination destinationMember _ destinationPacket
        (address_inventory_owner_uniqueness net coherent traffic.packet _)).trans
          (congrArg some destinationOwner))

lemma exclusion_cannot_match_node_endpoints (net : MscNetwork) (nodes : String → Prop)
    (view : AddressView) (rule : PacketPolicy.PacketAclRule) (guard : view.RuleGuard rule)
    (traffic : Traffic) (supported : net.Supported traffic)
    (source destination : String)
    (sourceMetadata : traffic.sourceDevice = some source)
    (destinationMetadata : traffic.destinationDevice = some destination)
    (sourceNode : nodes source) (destinationNode : nodes destination)
    (exclusion : ∃ atom ∈ rule.matchConditions, RangeExclusionAtom net nodes view atom)
    (matched : rule.toFilter.accepts traffic.packet = true) : False := by
  have sourceOwner : net.PacketOwner traffic.packet traffic.packet.source = some source :=
    (congrArg Traffic.sourceDevice supported.1).symm.trans sourceMetadata
  have destinationOwner : net.PacketOwner traffic.packet traffic.packet.destination = some destination :=
    (congrArg Traffic.destinationDevice supported.1).symm.trans destinationMetadata
  obtain ⟨sourceInterface, sourceMember, sourceDevice, sourceAddress⟩ :=
    packet_owner_has_interface net traffic.packet traffic.packet.source source sourceOwner
  obtain ⟨destinationInterface, destinationMember, destinationDevice, destinationAddress⟩ :=
    packet_owner_has_interface net traffic.packet traffic.packet.destination destination destinationOwner
  rw [matching_rule_selects_address_view view rule guard traffic.packet matched sourceInterface] at sourceAddress
  rw [matching_rule_selects_address_view view rule guard traffic.packet matched destinationInterface] at destinationAddress
  obtain ⟨atom, member, excluded⟩ := exclusion
  have matchesAtom := PacketPolicy.matching_condition matched member
  cases atom <;> simp only [RangeExclusionAtom] at excluded
  case sourceRange low high =>
    have outside := excluded sourceInterface sourceMember (sourceDevice ▸ sourceNode)
    simp only [sourceAddress] at outside
    change low ≤ traffic.packet.source ∧ traffic.packet.source ≤ high at matchesAtom
    omega
  case destinationRange low high =>
    have outside := excluded destinationInterface destinationMember (destinationDevice ▸ destinationNode)
    simp only [destinationAddress] at outside
    change low ≤ traffic.packet.destination ∧ traffic.packet.destination ≤ high at matchesAtom
    omega

lemma guarded_rule_preserves_endpoint_relation (net : MscNetwork)
    (coherent : net.AddressInventoryWellFormed) (nodes : String → Prop)
    (relation : String → String → Prop) (pairs : List EndpointPair)
    (bindings : ∀ pair ∈ pairs, pair.Bound net ∧ relation pair.source pair.destination)
    (rule : PacketPolicy.PacketAclRule) (guard : RuleEndpointGuard net nodes pairs rule)
    (traffic : Traffic) (supported : net.Supported traffic)
    (source destination : String)
    (sourceMetadata : traffic.sourceDevice = some source)
    (destinationMetadata : traffic.destinationDevice = some destination)
    (sourceNode : nodes source) (destinationNode : nodes destination)
    (matched : rule.toFilter.accepts traffic.packet = true) :
    relation source destination := by
  rcases guard with ⟨pair, member, view, sourceAtom, destinationAtom⟩ |
    ⟨view, _, checked, atom, member, exclusion⟩
  · have records := bindings pair member
    obtain ⟨actualSource, actualDestination, _, _⟩ :=
      matched_bound_pair_recovers_metadata net coherent pair records.1 rule view
        sourceAtom destinationAtom traffic supported matched
    have sourceEq := Option.some.inj (sourceMetadata.symm.trans actualSource)
    have destinationEq := Option.some.inj (destinationMetadata.symm.trans actualDestination)
    exact sourceEq.symm ▸ destinationEq.symm ▸ records.2
  · exact False.elim (exclusion_cannot_match_node_endpoints net nodes view rule checked
      traffic supported source destination sourceMetadata destinationMetadata
      sourceNode destinationNode ⟨atom, member, exclusion⟩ matched)

end TDN.Requirements.DeriveEndpointInputOutputRules

namespace TDN.Requirements.DeriveEndpointInputOutputRules
open Compliance

def admissionPrograms (net : MscNetwork) (inventory : PacketProcessing.Inventory) (interface : String) :
    List LinkAdmission.Program :=
  (net.policies.filter (fun policy => policy.interface == interface)).map (fun policy => ⟨policy.rules, policy.defaultVerdict⟩) ++
  (inventory.ifaces.filter (fun iface => inventory.ifaceName iface == interface)).flatMap (fun iface =>
    match LinkAdmission.lookup inventory.configuration.linkPolicies iface with
    | none => []
    | some policy => [policy.inbound, policy.outbound])

lemma admitted_packet_has_inventory_program (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (interface : String) (direction : Direction) (traffic : Traffic)
    (accepted : net.PermitsOnInterface interface direction traffic) :
    ∃ program ∈ admissionPrograms net inventory interface, program.PermitsPacket traffic.packet := by
  obtain ⟨hook, _, _, admission⟩ := accepted
  by_cases link : hook = .link
  · subst hook
    obtain ⟨_, actual, same, iface, member, name, policy, selected, admits⟩ := admission
    have actualEq : actual = inventory := same.symm.trans present
    clear same
    subst actual
    refine ⟨if direction = .outbound then policy.outbound else policy.inbound, ?_, by simpa using admits⟩
    apply List.mem_append_right
    apply List.mem_flatMap.mpr
    refine ⟨iface, List.mem_filter.mpr ⟨member, by simpa using name⟩, ?_⟩
    simp only [selected]
    cases direction <;> simp
  · simp only [link, ↓reduceIte] at admission
    obtain ⟨policy, member, name, _, _, _, admits⟩ := admission
    refine ⟨⟨policy.rules, policy.defaultVerdict⟩, ?_, admits⟩
    exact List.mem_append_left _ (List.mem_map.mpr ⟨policy, List.mem_filter.mpr ⟨member, by simpa using name⟩, rfl⟩)

def ProgramRuleChecks (guard : PacketPolicy.PacketAclRule → Prop) (program : LinkAdmission.Program) : Prop :=
  program.fallback = .deny ∧ ∀ rule ∈ program.rules, rule.verdict = .allow → guard rule

instance (guard : PacketPolicy.PacketAclRule → Prop) [DecidablePred guard]
    (program : LinkAdmission.Program) : Decidable (ProgramRuleChecks guard program) := by
  unfold ProgramRuleChecks
  infer_instance

lemma admitted_packet_has_checked_rule (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (guard : PacketPolicy.PacketAclRule → Prop) (interface : String)
    (checks : ∀ program ∈ admissionPrograms net inventory interface, ProgramRuleChecks guard program)
    (direction : Direction) (traffic : Traffic)
    (accepted : net.PermitsOnInterface interface direction traffic) :
    ∃ rule, guard rule ∧ rule.toFilter.accepts traffic.packet = true := by
  obtain ⟨program, member, admits⟩ :=
    admitted_packet_has_inventory_program net inventory present interface direction traffic accepted
  have checked := checks program member
  change Filter.evaluate (program.rules.map PacketPolicy.PacketAclRule.toFilter) program.fallback
    traffic.packet = .allow at admits
  rw [checked.1] at admits
  obtain ⟨rule, ruleMember, matched, allow⟩ := Filter.allowed_has_matching_allow
    (program.rules.map PacketPolicy.PacketAclRule.toFilter) traffic.packet admits
  obtain ⟨source, sourceMember, same⟩ := List.mem_map.mp ruleMember
  subst rule
  exact ⟨source, checked.2 source sourceMember allow, matched⟩

lemma accepted_endpoints_have_named_pair (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (nodes : String → Prop) (pairs : List EndpointPair) (interface : String)
    (checks : ∀ program ∈ admissionPrograms net inventory interface,
      ProgramRuleChecks (RuleEndpointGuard net nodes pairs) program)
    (direction : Direction) (traffic : Traffic)
    (accepted : net.PermitsOnInterface interface direction traffic)
    (source destination : String)
    (sourceMetadata : traffic.sourceDevice = some source)
    (destinationMetadata : traffic.destinationDevice = some destination)
    (sourceNode : nodes source) (destinationNode : nodes destination) :
    ∃ pair ∈ pairs, ∃ rule, pair.view.RuleGuard rule ∧
      .sourceRange pair.sourceAddress pair.sourceAddress ∈ rule.matchConditions ∧
      .destinationRange pair.destinationAddress pair.destinationAddress ∈ rule.matchConditions ∧
      rule.toFilter.accepts traffic.packet = true := by
  obtain ⟨rule, guard, matched⟩ := admitted_packet_has_checked_rule net inventory present
    (RuleEndpointGuard net nodes pairs) interface checks direction traffic accepted
  rcases guard with ⟨pair, member, view, sourceAtom, destinationAtom⟩ |
    ⟨view, _, viewGuard, exclusion⟩
  · exact ⟨pair, member, rule, view, sourceAtom, destinationAtom, matched⟩
  · exact False.elim (exclusion_cannot_match_node_endpoints net nodes view rule viewGuard
      traffic (accepted_traffic_supported net interface direction traffic accepted)
      source destination sourceMetadata destinationMetadata sourceNode destinationNode
      exclusion matched)

lemma accepted_endpoints_preserve_local_relation (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (coherent : net.AddressInventoryWellFormed) (nodes : String → Prop)
    (relation : String → String → Prop) (pairs : List EndpointPair)
    (bindings : ∀ pair ∈ pairs, pair.Bound net ∧ relation pair.source pair.destination) (interface : String)
    (checks : ∀ program ∈ admissionPrograms net inventory interface,
      ProgramRuleChecks (RuleEndpointGuard net nodes pairs) program)
    (direction : Direction) (traffic : Traffic)
    (accepted : net.PermitsOnInterface interface direction traffic)
    (source destination : String)
    (sourceMetadata : traffic.sourceDevice = some source)
    (destinationMetadata : traffic.destinationDevice = some destination)
    (sourceNode : nodes source) (destinationNode : nodes destination) :
    relation source destination := by
  obtain ⟨rule, guard, matched⟩ := admitted_packet_has_checked_rule net inventory present
    (RuleEndpointGuard net nodes pairs) interface checks direction traffic accepted
  exact guarded_rule_preserves_endpoint_relation net coherent nodes relation pairs bindings rule
    guard traffic (accepted_traffic_supported net interface direction traffic accepted)
    source destination sourceMetadata destinationMetadata sourceNode destinationNode matched

end TDN.Requirements.DeriveEndpointInputOutputRules

namespace TDN.Requirements.DeriveEndpointInputOutputRules
open Compliance

def SameLevelComponents (net : MscNetwork) (source destination : String) : Prop :=
  ∃ first ∈ net.devices, ∃ second ∈ net.devices,
    first.id = source ∧ second.id = destination ∧
    first.layer = some .inner ∧ second.layer = some .inner ∧
    first.level = second.level ∧ net.intendedPeer source destination

lemma matched_same_level_pair_is_inner_traffic (net : MscNetwork)
    (coherent : net.AddressInventoryWellFormed) (pair : EndpointPair) (bound : pair.Bound net)
    (peers : SameLevelComponents net pair.source pair.destination)
    (rule : PacketPolicy.PacketAclRule) (guard : pair.view.RuleGuard rule)
    (sourceAtom : .sourceRange pair.sourceAddress pair.sourceAddress ∈ rule.matchConditions)
    (destinationAtom : .destinationRange pair.destinationAddress pair.destinationAddress ∈ rule.matchConditions)
    (traffic : Traffic) (supported : net.Supported traffic)
    (matched : rule.toFilter.accepts traffic.packet = true) : net.SameLevelInner traffic := by
  obtain ⟨first, firstMember, second, secondMember, firstId, secondId,
    firstLayer, secondLayer, sameLevel, peer⟩ := peers
  obtain ⟨sourceMetadata, destinationMetadata, sourceInterface, destinationInterface⟩ :=
    matched_bound_pair_recovers_metadata net coherent pair bound rule guard sourceAtom
      destinationAtom traffic supported matched
  refine ⟨first, firstMember, second, secondMember, firstLayer, secondLayer, sameLevel, ?_, Or.inl ?_⟩
  · simpa [firstId, secondId] using peer
  · rw [firstId, secondId]
    exact ⟨sourceMetadata, destinationMetadata, sourceInterface, destinationInterface⟩

end TDN.Requirements.DeriveEndpointInputOutputRules
