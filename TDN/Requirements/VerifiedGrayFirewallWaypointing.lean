import TDN.Requirements.MscRequirements
import TDN.Requirements.DeriveEndpointInputOutputRules
import Cslib.Foundations.Data.List.IsChainFromTo

namespace TDN.Requirements.Msc
open Compliance DeriveEndpointInputOutputRules

def GrayEndpointNode (net : MscNetwork) (node : String) : Prop :=
  net.IsLayer node .inner ∨ net.grayWorkstation node ∨
    net.GrayService node .certificationAuthority ∨ net.GrayService node .revocationService

def GrayEndpointRelation (net : MscNetwork) (topology : GrayTopology)
    (source destination : String) : Prop :=
  (net.IsLayer source .inner → net.IsLayer destination .inner →
    SameLevelComponents net source destination) ∧
  (GrayManagement net topology source → net.IsLayer destination .inner →
    net.deviceLevel? destination ≠ some topology.highest → False) ∧
  (GrayManagement net topology destination → net.IsLayer source .inner →
    net.deviceLevel? source ≠ some topology.highest → False)

lemma bound_gray_endpoint_rules_filter_inner_peers (net : MscNetwork)
    (topology : GrayTopology) (inventory : PacketProcessing.Inventory)
    (present : net.processing = inventory) (coherent : net.AddressInventoryWellFormed)
    (pairs : List EndpointPair)
    (bindings : ∀ pair ∈ pairs, pair.Bound net ∧
      GrayEndpointRelation net topology pair.source pair.destination)
    (interface : Interface) (indices : policyIndicesChecked net = true)
    (member : interface ∈ net.interfaces)
    (checks : ∀ program ∈ admissionPrograms net inventory interface.id,
      ProgramRuleChecks (RuleEndpointGuard net (GrayEndpointNode net) pairs) program) :
    net.PolicyCoverage interface ∧ ∀ direction traffic,
      net.PermitsOnInterface interface.id direction traffic → InnerEndpoints net traffic →
      net.SameLevelInner traffic := by
  refine ⟨policy_coverage_from_checked_indices net indices interface member, ?_⟩
  intro direction traffic accepted endpoints
  obtain ⟨source, destination, sourceMetadata, destinationMetadata, sourceInner, destinationInner⟩ := endpoints
  obtain ⟨pair, pairMember, rule, guard, sourceAtom, destinationAtom, matched⟩ :=
    accepted_endpoints_have_named_pair net inventory present (GrayEndpointNode net) pairs
      interface.id checks direction traffic accepted source destination
      sourceMetadata destinationMetadata (Or.inl sourceInner) (Or.inl destinationInner)
  have records := bindings pair pairMember
  obtain ⟨sourceId, destinationId, firstInterface, secondInterface⟩ :=
    matched_bound_pair_recovers_metadata net coherent pair records.1 rule guard sourceAtom
      destinationAtom traffic (accepted_traffic_supported net interface.id direction traffic accepted) matched
  have sourceEq : source = pair.source := Option.some.inj (sourceMetadata.symm.trans sourceId)
  have destinationEq : destination = pair.destination :=
    Option.some.inj (destinationMetadata.symm.trans destinationId)
  obtain ⟨first, firstMember, second, secondMember, firstId, secondId,
      firstLayer, secondLayer, sameLevel, peer⟩ :=
    records.2.1 (sourceEq ▸ sourceInner) (destinationEq ▸ destinationInner)
  refine ⟨first, firstMember, second, secondMember, firstLayer, secondLayer,
    sameLevel, ?_, Or.inl ?_⟩
  · simpa [firstId, secondId] using peer
  · rw [firstId, secondId]
    exact ⟨sourceId, destinationId, firstInterface, secondInterface⟩

lemma bound_gray_endpoint_rules_reject_lower_management (net : MscNetwork)
    (topology : GrayTopology) (inventory : PacketProcessing.Inventory)
    (present : net.processing = inventory) (coherent : net.AddressInventoryWellFormed)
    (localCABinding : ∀ node, topology.localCA node → net.GrayService node .certificationAuthority)
    (pairs : List EndpointPair)
    (bindings : ∀ pair ∈ pairs, pair.Bound net ∧
      GrayEndpointRelation net topology pair.source pair.destination)
    (interface : Interface)
    (checks : ∀ program ∈ admissionPrograms net inventory interface.id,
      ProgramRuleChecks (RuleEndpointGuard net (GrayEndpointNode net) pairs) program)
    (direction : Direction) (traffic : Traffic)
    (accepted : net.PermitsOnInterface interface.id direction traffic)
    (manager component : String) (managed : GrayManagement net topology manager)
    (inner : net.IsLayer component .inner) (lower : net.deviceLevel? component ≠ some topology.highest) :
    ¬ ((traffic.sourceDevice = some manager ∧ traffic.destinationDevice = some component) ∨
      (traffic.sourceDevice = some component ∧ traffic.destinationDevice = some manager)) := by
  have managerNode : GrayEndpointNode net manager := by
    rcases managed with workstation | localCA
    · exact Or.inr (Or.inl workstation)
    · exact Or.inr (Or.inr (Or.inl (localCABinding manager localCA)))
  have componentNode : GrayEndpointNode net component := Or.inl inner
  rintro (⟨source, destination⟩ | ⟨source, destination⟩)
  · have relation := accepted_endpoints_preserve_local_relation net inventory present coherent
      (GrayEndpointNode net) (GrayEndpointRelation net topology) pairs bindings interface.id
      checks direction traffic accepted manager component source destination managerNode componentNode
    exact relation.2.1 managed inner lower
  · have relation := accepted_endpoints_preserve_local_relation net inventory present coherent
      (GrayEndpointNode net) (GrayEndpointRelation net topology) pairs bindings interface.id
      checks direction traffic accepted component manager source destination componentNode managerNode
    exact relation.2.2 managed inner lower

structure GrayPathWitness where
  firewall : String
  inner : String
  outer : String
  toFirewall : List String
  fromFirewall : List String

def GrayPathWitness.Checked (witness : GrayPathWitness) (net : MscNetwork) (topology : GrayTopology) : Prop :=
  net.IsDevice witness.firewall .grayFirewall ∧ net.IsLayer witness.inner .inner ∧ net.IsLayer witness.outer .outer ∧
  witness.toFirewall.IsChainFromTo topology.edge witness.inner witness.firewall ∧
  witness.fromFirewall.IsChainFromTo topology.edge witness.firewall witness.outer

lemma device_kinds_unique (net : MscNetwork)
    (identifiers : ∀ first ∈ net.devices, ∀ second ∈ net.devices,
      first.id = second.id → first = second)
    (node : String) (first second : DeviceKind)
    (firstKind : net.IsDevice node first) (secondKind : net.IsDevice node second) :
    first = second := by
  obtain ⟨a, aMember, aId, aKind⟩ := firstKind
  obtain ⟨b, bMember, bId, bKind⟩ := secondKind
  have same := identifiers a aMember b bMember (aId.trans bId.symm)
  exact aKind.symm.trans ((congrArg Device.kind same).trans bKind)

lemma inner_nodes_are_not_gray_firewalls (net : MscNetwork) (wellFormed : net.WellFormed)
    (kinds : ∀ device ∈ net.devices, device.layer = some .inner → device.kind ≠ .grayFirewall)
    (node : String) (inner : net.IsLayer node .inner) : ¬ net.IsDevice node .grayFirewall := by
  obtain ⟨device, member, deviceId, layer⟩ := inner
  rintro ⟨other, otherMember, otherId, otherKind⟩
  have same := wellFormed.2.1 device member other otherMember (deviceId.trans otherId.symm)
  exact kinds device member layer ((congrArg Device.kind same).trans otherKind)

lemma service_nodes_are_not_gray_firewalls (net : MscNetwork) (wellFormed : net.WellFormed)
    (node : String) (service : net.grayWorkstation node ∨ net.GrayService node .certificationAuthority ∨
      net.GrayService node .revocationService) : ¬ net.IsDevice node .grayFirewall := by
  intro firewall
  rcases service with workstation | ca | revocation
  · cases device_kinds_unique net wellFormed.2.1 node _ _ workstation.1 firewall
  · cases device_kinds_unique net wellFormed.2.1 node _ _ ca.1 firewall
  · cases device_kinds_unique net wellFormed.2.1 node _ _ revocation.1 firewall

theorem gray_firewall_path_coverage_from_edge_inventory_and_rule_atoms
    (net : MscNetwork) (wellFormed : net.WellFormed) (topology : GrayTopology) (inventory : PacketProcessing.Inventory)
    (present : net.processing = inventory)
    (addressChecked : addressRecordsChecked net = true)
    (indices : policyIndicesChecked net = true)
    (localCABinding : ∀ node, topology.localCA node → net.GrayService node .certificationAuthority)
    (innerKinds : ∀ device ∈ net.devices, device.layer = some .inner →
      device.kind ≠ .grayFirewall)
    (edges : List (String × String))
    (edgeBinding : ∀ first second, topology.edge first second ↔ (first, second) ∈ edges)
    (edgeChecks : ∀ edge ∈ edges, ¬ net.IsDevice edge.1 .grayFirewall →
      ¬ net.IsDevice edge.2 .grayFirewall → net.deviceLevel? edge.1 = net.deviceLevel? edge.2)
    (managementLevels : ∀ device ∈ net.devices,
      GrayManagement net topology device.id → device.level = topology.highest)
    (highestLevels : ∀ device ∈ net.devices, device.layer = some .inner →
      topology.dominates topology.highest device.level)
    (physicalProtection : ∀ device ∈ net.devices, device.kind = .grayFirewall →
      net.authority.protectsAsClassified device.id)
    (firewallPresence : ∀ first ∈ net.devices, ∀ second ∈ net.devices,
      first.layer = some .inner → second.layer = some .inner →
      first.level ≠ second.level → ∃ firewall ∈ net.devices, firewall.kind = .grayFirewall)
    (pairs : List EndpointPair)
    (pairChecks : ∀ pair ∈ pairs, pair.Bound net ∧
      GrayEndpointRelation net topology pair.source pair.destination)
    (ruleChecks : ∀ interface ∈ net.interfaces,
      ((net.IsLayer interface.device .outer ∧ interface.zone = .gray) ∨
        net.IsDevice interface.device .grayFirewall) →
      ∀ program ∈ admissionPrograms net inventory interface.id,
        ProgramRuleChecks (RuleEndpointGuard net (GrayEndpointNode net) pairs) program)
    (paths : List GrayPathWitness)
    (pathChecks : ∀ witness ∈ paths, witness.Checked net topology)
    (pathCoverage : ∀ device ∈ net.devices, device.kind = .grayFirewall →
      ∃ witness ∈ paths, witness.firewall = device.id) :
    gray_firewall_path_coverage net.architecture topology := by
  have address := address_inventory_from_checked_records net addressChecked
  have localEdges : ∀ first second, topology.edge first second →
      ¬ net.IsDevice first .grayFirewall → ¬ net.IsDevice second .grayFirewall →
      net.deviceLevel? first = net.deviceLevel? second := by
    intro first second edge
    exact edgeChecks (first, second) ((edgeBinding first second).mp edge)
  have managerIsService (node : String) (manager : GrayManagement net topology node) :
      net.grayWorkstation node ∨ net.GrayService node .certificationAuthority ∨ net.GrayService node .revocationService :=
    manager.elim Or.inl (fun localCA => Or.inr (Or.inl (localCABinding node localCA)))
  have managerHighest (node : String) (manager : GrayManagement net topology node) :
      net.deviceLevel? node = some topology.highest := by
    have present : ∃ device ∈ net.devices, device.id = node := by
      rcases manager with workstation | localCA
      · obtain ⟨device, member, same, _⟩ := workstation.1
        exact ⟨device, member, same⟩
      · obtain ⟨device, member, same, _⟩ := (localCABinding node localCA).1
        exact ⟨device, member, same⟩
    obtain ⟨device, member, rfl⟩ := present
    rw [net.deviceLevel?_of_mem wellFormed device member, managementLevels device member manager]
  have innerDominated (node : String) (inner : net.IsLayer node .inner) :
      Option.Rel topology.dominates (some topology.highest) (net.deviceLevel? node) := by
    obtain ⟨device, member, rfl, layer⟩ := inner
    rw [net.deviceLevel?_of_mem wellFormed device member]
    exact .some (highestLevels device member layer)
  have filters (node : String) (role : net.IsLayer node .outer ∨ net.IsDevice node .grayFirewall) :
      FiltersIntendedPeers net node := by
    intro interface member owner gray
    apply bound_gray_endpoint_rules_filter_inner_peers net topology inventory present address
      pairs pairChecks interface indices member
    apply ruleChecks interface member
    exact role.elim (fun outer => Or.inl ⟨owner ▸ outer, gray⟩) (fun firewall => Or.inr (owner ▸ firewall))
  have firewallChecks (node : String) (firewall : net.IsDevice node .grayFirewall) :
      FiltersIntendedPeers net node ∧ net.authority.protectsAsClassified node := by
    refine ⟨filters node (Or.inr firewall), ?_⟩
    obtain ⟨device, member, rfl, kind⟩ := firewall
    exact physicalProtection device member kind
  have presentFirewall : (∃ a b, net.IsLayer a .inner ∧ net.IsLayer b .inner ∧
      net.deviceLevel? a ≠ net.deviceLevel? b) → ∃ firewall, net.IsDevice firewall .grayFirewall := by
    rintro ⟨_, _, ⟨a, ma, rfl, la⟩, ⟨b, mb, rfl, lb⟩, different⟩
    rw [net.deviceLevel?_of_mem wellFormed a ma, net.deviceLevel?_of_mem wellFormed b mb] at different
    obtain ⟨firewall, member, kind⟩ := firewallPresence a ma b mb la lb (fun eq => different (congrArg some eq))
    exact ⟨firewall.id, firewall, member, rfl, kind⟩
  have core := TDN.Requirements.gray_firewall_paths_from_local_separation topology.edge
    (fun node => net.IsDevice node .grayFirewall) (fun node => net.IsLayer node .inner)
    (GrayManagement net topology) net.deviceLevel? (some topology.highest) (Option.Rel topology.dominates)
    (FiltersIntendedPeers net) net.authority.protectsAsClassified localEdges
    (inner_nodes_are_not_gray_firewalls net wellFormed innerKinds)
    (fun node manager => service_nodes_are_not_gray_firewalls net wellFormed node (managerIsService node manager))
    managerHighest innerDominated firewallChecks presentFirewall
  refine ⟨wellFormed, address, localCABinding, core, ?_, fun node outer => filters node (Or.inl outer), ?_, ?_⟩
  · intro service component role _ different
    exact Waypointing.waypointing_of_edge_invariant topology.edge (fun node => net.IsDevice node .grayFirewall)
      net.deviceLevel? localEdges (service_nodes_are_not_gray_firewalls net wellFormed service role) different
  · intro firewall role interface member owner direction traffic accepted manager component managed inner lower
    exact bound_gray_endpoint_rules_reject_lower_management net topology inventory present address
      localCABinding pairs pairChecks interface (ruleChecks interface member (Or.inr (owner ▸ role)))
      direction traffic accepted manager component managed inner lower
  · rintro firewall ⟨device, member, rfl, kind⟩
    obtain ⟨witness, witnessMember, witnessId⟩ := pathCoverage device member kind
    obtain ⟨_, inner, outer, toFirewall, fromFirewall⟩ := pathChecks witness witnessMember
    exact ⟨witness.outer, witness.inner, outer, inner, witnessId ▸ toFirewall.reflTransGen,
      witnessId ▸ fromFirewall.reflTransGen⟩

end TDN.Requirements.Msc
