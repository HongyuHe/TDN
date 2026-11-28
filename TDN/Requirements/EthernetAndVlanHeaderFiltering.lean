import TDN.Requirements.VerifiedIpHeaderAndMulticastFiltering

namespace TDN.Requirements.Msc
open Compliance

set_option maxRecDepth 4000 in
lemma byte_field_two (bytes : List UInt8) (length : 4 ≤ bytes.length) :
    PacketPolicy.byteField bytes 2 2 =
      (bytes[2]?.getD 0).toNat * 256 + (bytes[3]?.getD 0).toNat := by
  cases bytes with
  | nil => simp at length
  | cons first bytes =>
    cases bytes with
    | nil => simp at length
    | cons second bytes =>
      cases bytes with
      | nil => simp at length
      | cons third bytes =>
        cases bytes with
        | nil => simp at length
        | cons fourth bytes => simp [PacketPolicy.byteField]

lemma mka_framing_is_control_protocol (packet : PacketPolicy.Packet) (actor : Nat)
    (framing : packet.MKAFraming actor) : PacketMKA packet := by
  obtain ⟨ethernet, etherType, source, bytes, payload, length, kind, declared, sci⟩ := framing
  refine ⟨⟨ethernet, by simp [etherType]⟩, etherType, ?_, ?_, ?_⟩
  · simpa [payload] using (show 4 ≤ bytes.length by omega)
  · simpa [payload] using kind
  · simpa [payload, byte_field_two bytes (by omega)] using declared

def MKAObservationRecords (net : MscNetwork) (actor : Nat) : Prop :=
  (∀ service ∈ net.services, service.protocol ≠ "ethernet") ∧
  ∀ device ∈ net.devices, device.kind = .revocationService →
    ∀ interface ∈ net.interfaces, interface.device = device.id →
      interface.macAddress ≠ some (actor / 65536) ∧
      interface.macAddress ≠ some 1652522221571

instance (net : MscNetwork) (actor : Nat) : Decidable (MKAObservationRecords net actor) := by
  unfold MKAObservationRecords
  infer_instance

lemma registered_service_none_on_ethernet (net : MscNetwork) (packet : PacketPolicy.Packet)
    (records : ∀ service ∈ net.services, service.protocol ≠ "ethernet")
    (ethernet : packet.protocol = "ethernet") : net.RegisteredService packet = none := by
  unfold MscNetwork.RegisteredService
  have absent : net.services.find? (fun service =>
      service.protocol == packet.protocol &&
        ((net.PacketOwner packet packet.destination == some service.device &&
          packet.destinationPort == service.port) ||
         (net.PacketOwner packet packet.source == some service.device &&
          packet.sourcePort == service.port))) = none := by
    apply List.find?_eq_none.mpr
    intro service member
    simp [ethernet, records service member]
  rw [absent]
  rfl

lemma mka_observation_class (net : MscNetwork) (packet : PacketPolicy.Packet) (actor : Nat)
    (records : MKAObservationRecords net actor)
    (framing : packet.MKAFraming actor)
    (destination : packet.destination = 1652522221571) :
    (net.Observe packet).trafficClass = .control := by
  have ethernet := framing.1
  have etherType := framing.2.1
  have source := framing.2.2.1
  have noService := registered_service_none_on_ethernet net packet records.1 ethernet
  have notRevocation : net.RevocationEndpoint packet = false := by
    unfold MscNetwork.RevocationEndpoint
    apply Bool.eq_false_iff.mpr
    intro hit
    obtain ⟨device, member, matchedDevice⟩ := List.any_eq_true.mp hit
    simp only [Bool.and_eq_true, beq_iff_eq, Bool.or_eq_true] at matchedDevice
    obtain ⟨⟨address, kind⟩, _⟩ := matchedDevice
    rcases address with address | address
    · obtain ⟨interface, present, owner, assigned⟩ :=
        packet_owner_has_interface net packet packet.destination device.id address
      have forbidden := (records.2 device member kind interface present owner).2
      apply forbidden
      simpa [Interface.PacketAddress, ethernet, etherType, destination] using assigned
    · obtain ⟨interface, present, owner, assigned⟩ :=
        packet_owner_has_interface net packet packet.source device.id address
      have forbidden := (records.2 device member kind interface present owner).1
      apply forbidden
      simpa [Interface.PacketAddress, ethernet, etherType, source] using assigned
  have notIKE : ¬ PacketIKE packet := by simp [PacketIKE, ethernet]
  have notUDPESP : ¬ PacketUDPESP packet := by simp [PacketUDPESP, ethernet]
  have control : PacketClass packet = .control := by
    have mka := mka_framing_is_control_protocol packet actor framing
    simp [PacketClass, PacketService, PacketPortService, notIKE, notUDPESP, ethernet, mka]
  simp only [MscNetwork.Observe, notRevocation, Bool.false_eq_true, ↓reduceIte]
  simp only [MscNetwork.ObservedClass, notIKE, notUDPESP, ↓reduceIte]
  split
  · rfl
  · simp [noService]

def UnicastLinkDestinationAtom : PacketPolicy.MatchCondition → Prop
  | .destinationRange low high => low = high ∧ high / 2^40 % 2 = 0
  | _ => False

instance (atom : PacketPolicy.MatchCondition) : Decidable (UnicastLinkDestinationAtom atom) := by
  cases atom <;> unfold UnicastLinkDestinationAtom <;> infer_instance

def LinkRuleHeaderGuard (net : MscNetwork) (inventory : PacketProcessing.Inventory)
    (interface : Interface) (iface : Nat) (rule : PacketPolicy.PacketAclRule) : Prop :=
  (∃ atom ∈ rule.matchConditions, UnicastLinkDestinationAtom atom) ∨
  ∃ endpoint ∈ inventory.mkaPeers,
    endpoint.destinationIface = iface ∧
    .mkaFraming endpoint.actorSCI ∈ rule.matchConditions ∧
    .destinationRange 1652522221571 1652522221571 ∈ rule.matchConditions ∧
    .payloadByteEquals 0 3 ∈ rule.matchConditions ∧
    MKAObservationRecords net endpoint.actorSCI ∧
    ∃ tunnel ∈ net.tunnels, tunnel.id = endpoint.tunnel ∧ tunnel.layer = .outer ∧
      tunnel.protocol = .macsec ∧
      inventory.componentName (inventory.configuration.ip.owner endpoint.sourceIface) = tunnel.sender ∧
      inventory.componentName (inventory.configuration.ip.owner endpoint.destinationIface) = tunnel.receiver ∧
      tunnel.receiver = interface.device ∧ net.intendedPeer tunnel.sender tunnel.receiver

instance (net : MscNetwork) [DecidableRel net.intendedPeer] (inventory : PacketProcessing.Inventory)
    (interface : Interface) (iface : Nat) (rule : PacketPolicy.PacketAclRule) :
    Decidable (LinkRuleHeaderGuard net inventory interface iface rule) := by
  unfold LinkRuleHeaderGuard
  infer_instance

lemma link_rule_multicast_restriction (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (interface : Interface) (iface : Nat) (name : inventory.ifaceName iface = interface.id)
    (rule : PacketPolicy.PacketAclRule) (traffic : Traffic) (supported : net.Supported traffic)
    (ethernet : traffic.packet.protocol = "ethernet")
    (guard : LinkRuleHeaderGuard net inventory interface iface rule)
    (approvedMKA : ∀ endpoint ∈ inventory.mkaPeers,
      inventory.ifaceName endpoint.destinationIface = interface.id →
      ∀ packet, packet.MKAFraming endpoint.actorSCI →
      packet.destination = 1652522221571 →
        net.policyApproved interface.device (net.Observe packet))
    (matched : rule.toFilter.accepts traffic.packet = true) :
    traffic.isMulticast = false ∨ NecessaryApprovedL2Control net interface traffic := by
  rcases guard with ⟨atom, member, unicast⟩ |
      ⟨endpoint, member, target, mkaAtom, destinationAtom, versionAtom, records,
        tunnel, tunnelMember, tunnelId, outer, macsec, sender, receiver, owner, peer⟩
  · have bounds := PacketPolicy.matching_condition matched member
    cases atom <;> simp only [UnicastLinkDestinationAtom] at unicast
    case destinationRange low high =>
      change low ≤ traffic.packet.destination ∧ traffic.packet.destination ≤ high at bounds
      have address : traffic.packet.destination = high := by omega
      left
      have same := congrArg Traffic.isMulticast supported.1
      simpa [MscNetwork.Observe, PacketMulticast, PacketIPVersion, ethernet, address, unicast.2] using same
  · have framing : traffic.packet.MKAFraming endpoint.actorSCI :=
      PacketPolicy.matching_condition matched mkaAtom
    have bounds := PacketPolicy.matching_condition matched destinationAtom
    change 1652522221571 ≤ traffic.packet.destination ∧ traffic.packet.destination ≤ 1652522221571 at bounds
    have address : traffic.packet.destination = 1652522221571 := by omega
    have version : (traffic.packet.payloadBytes.bind (fun bytes => bytes[0]?)) = some 3 :=
      PacketPolicy.matching_condition matched versionAtom
    right
    refine ⟨?_, ?_, address, inventory, present, endpoint, member, (congrArg inventory.ifaceName target).trans name,
      framing, version, tunnel, tunnelMember, tunnelId, outer, macsec, sender, receiver, owner, peer⟩
    · exact (congrArg Traffic.trafficClass supported.1).trans
        (mka_observation_class net traffic.packet endpoint.actorSCI records framing address)
    · exact (congrArg (net.policyApproved interface.device) supported.1).mpr
        (approvedMKA endpoint member ((congrArg inventory.ifaceName target).trans name)
          traffic.packet framing address)

end TDN.Requirements.Msc

namespace TDN.Requirements.Msc
open Compliance DeriveDataPlaneFromDeviceRecords

lemma header_atoms_force_admission_properties (net : MscNetwork)
    (device : Device) (interface : Interface) (policy : InterfacePolicy) (traffic : Traffic)
    (supported : net.Supported traffic)
    (checked : HeaderInterfacePolicyCheck net device interface policy)
    (admitted : policy.PermitsTraffic traffic) :
    (device.layer = some .outer → interface.zone = .black →
      traffic.isMulticast = false ∨ NecessaryApprovedL2Control net interface traffic) ∧
    (device.kind = .vpn → traffic.ipVersion = some 4 → traffic.ipProtocol ∈ [6, 17, 50, 1]) ∧
    (device.kind = .vpn → traffic.ipVersion = some 6 →
      traffic.packet.ipv6NextHeader ∈ [50, 6, 17, 58]) ∧
    (device.kind = .vpn → device.layer = some .outer → traffic.ipVersion = some 4 →
      net.dropIPv4Options device.id = true → traffic.packet.ipv4Ihl = 5) := by
  obtain ⟨rule, member, matched, allow⟩ :=
    policy_acceptance_has_matching_rule policy traffic checked.1 admitted
  obtain ⟨headerGuard, unicastGuard, optionGuard⟩ := checked.2 rule member allow
  have header := guarded_rule_has_permitted_header rule traffic.packet headerGuard matched
  have version : traffic.ipVersion = PacketIPVersion traffic.packet := by
    exact congrArg Traffic.ipVersion supported.1
  have protocol : traffic.ipProtocol = PacketIPProtocol traffic.packet := by
    exact congrArg Traffic.ipProtocol supported.1
  have multicast : traffic.isMulticast = PacketMulticast traffic.packet := by
    exact congrArg Traffic.isMulticast supported.1
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro outer black
    apply Or.inl
    rw [multicast]
    exact unicast_rule_is_not_multicast rule traffic.packet (unicastGuard outer black)
      (header.elim (fun v => Or.inl v.1) (fun v => Or.inr v.1)) matched
  · intro _ ipv4
    rw [version] at ipv4
    rw [protocol]
    rcases header with v4 | v6
    · exact v4.2
    · simp [v6.1] at ipv4
  · intro _ ipv6
    rw [version] at ipv6
    rcases header with v4 | v6
    · simp [v4.1] at ipv6
    · exact v6.2
  · intro vpn outer _ selected
    exact PacketPolicy.matching_condition matched
      (optionGuard vpn outer selected)

def LinkHeaderPolicyChecks (net : MscNetwork) (inventory : PacketProcessing.Inventory) : Prop :=
  ∀ interface ∈ net.interfaces, ∀ device ∈ net.devices,
    interface.device = device.id → HeaderFilterApplies device interface →
    ∀ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface.id →
      match LinkAdmission.lookup inventory.configuration.linkPolicies iface with
      | none => True
      | some policy => policy.inbound.fallback = .deny ∧
          ∀ rule ∈ policy.inbound.rules, rule.verdict = .allow →
            LinkRuleHeaderGuard net inventory interface iface rule

instance (net : MscNetwork) [DecidableRel net.intendedPeer]
    (inventory : PacketProcessing.Inventory) : Decidable (LinkHeaderPolicyChecks net inventory) := by
  unfold LinkHeaderPolicyChecks
  have (interface : Interface) (iface : Nat) :
      Decidable (match LinkAdmission.lookup inventory.configuration.linkPolicies iface with
        | none => True
        | some policy => policy.inbound.fallback = .deny ∧
            ∀ rule ∈ policy.inbound.rules, rule.verdict = .allow →
              LinkRuleHeaderGuard net inventory interface iface rule) := by
    cases LinkAdmission.lookup inventory.configuration.linkPolicies iface <;> infer_instance
  infer_instance

def LinkPolicyRecordChecks (net : MscNetwork) (inventory : PacketProcessing.Inventory) : Prop :=
  (∀ iface ∈ inventory.ifaces, net.LinkPath inventory iface →
    (LinkAdmission.lookup inventory.configuration.linkPolicies iface).isSome = true) ∧
  (∀ entry ∈ inventory.configuration.linkPolicies,
    entry.1 ∈ inventory.ifaces ∧ net.LinkPath inventory entry.1) ∧
  (∀ first ∈ inventory.configuration.linkPolicies,
    ∀ second ∈ inventory.configuration.linkPolicies, first.1 = second.1 → first = second)

instance (net : MscNetwork) (inventory : PacketProcessing.Inventory)
    [DecidableRel inventory.configuration.bridge] :
    Decidable (LinkPolicyRecordChecks net inventory) := by
  unfold LinkPolicyRecordChecks MscNetwork.LinkPath PacketProcessing.Inventory.LinkPath
  infer_instance

lemma link_policy_completeness_from_records (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (checks : LinkPolicyRecordChecks net inventory) : net.LinkPoliciesComplete := by
  subst inventory
  refine ⟨?_, checks.2.1, checks.2.2⟩
  intro iface member path
  exact Option.isSome_iff_exists.mp (checks.1 iface member path)

theorem ip_and_link_header_filtering_from_inventory_and_rule_atoms (net : MscNetwork) (wellFormed : net.WellFormed)
    (inventory : PacketProcessing.Inventory)
    (present : net.processing = inventory)
    (addressChecked : addressRecordsChecked net = true)
    (processingChecked : processingInventoryChecked net inventory = true)
    (lengthDefinition : (fun packet payload =>
      inventory.configuration.l3PacketBytes (.datagram packet) payload) =
        (fun packet _ => packet.l3PacketBytes))
    (localAddressDefinition : inventory.configuration.ip.localAddress = nativeLocalAddress net inventory)
    (indicesChecked : policyIndicesChecked net = true)
    (ipRulesChecked : headerPoliciesChecked net = true)
    (linkRecords : LinkPolicyRecordChecks net inventory)
    (linkRules : LinkHeaderPolicyChecks net inventory)
    (approvedMKA : ∀ interface ∈ net.interfaces, ∀ endpoint ∈ inventory.mkaPeers,
      inventory.ifaceName endpoint.destinationIface = interface.id →
      ∀ packet, packet.MKAFraming endpoint.actorSCI →
      packet.destination = 1652522221571 →
        net.policyApproved interface.device (net.Observe packet)) :
    ip_header_and_multicast_filtering net.architecture := by
  have address := address_inventory_from_checked_records net addressChecked
  have processing := processing_coherence_from_record_checks net inventory present processingChecked
    lengthDefinition localAddressDefinition
  have checks : HeaderPolicyChecks net := of_decide_eq_true ipRulesChecked
  refine ⟨wellFormed, address, processing,
    link_policy_completeness_from_records net inventory present linkRecords, ?_⟩
  intro interface interfaceMember _ device deviceMember _ owner applies
  refine ⟨policy_coverage_from_checked_indices net indicesChecked interface interfaceMember, ?_⟩
  intro traffic admitted
  have supported := accepted_traffic_supported net interface.id .inbound traffic admitted
  obtain ⟨hook, _, _, admission⟩ := admitted
  by_cases link : hook = .link
  · subst hook
    have operation : net.LinkOperation interface.id .inbound traffic := admission
    have ethernet : traffic.packet.protocol = "ethernet" := by
      by_contra notEthernet
      exact non_ethernet_has_no_link_operation net interface.id .inbound traffic notEthernet operation
    obtain ⟨_, actual, same, iface, ifaceMember, name, policy, selected, accepted⟩ := operation
    have sameInventory : actual = inventory := same.symm.trans present
    clear same
    subst actual
    have policyChecks := linkRules interface interfaceMember device deviceMember owner applies
      iface ifaceMember name
    rw [selected] at policyChecks
    have acceptedRule : ∃ rule ∈ policy.inbound.rules,
        rule.toFilter.accepts traffic.packet = true ∧ rule.verdict = .allow := by
      change Filter.evaluate (policy.inbound.rules.map PacketPolicy.PacketAclRule.toFilter)
        policy.inbound.fallback traffic.packet = .allow at accepted
      rw [policyChecks.1] at accepted
      obtain ⟨rule, member, matched, allow⟩ := Filter.allowed_has_matching_allow
        (policy.inbound.rules.map PacketPolicy.PacketAclRule.toFilter) traffic.packet accepted
      obtain ⟨original, originalMember, sameRule⟩ := List.mem_map.mp member
      subst rule
      exact ⟨original, originalMember, matched, allow⟩
    obtain ⟨rule, ruleMember, matched, allow⟩ := acceptedRule
    have version : traffic.ipVersion = none := by
      have sameVersion := congrArg Traffic.ipVersion supported.1
      simpa [MscNetwork.Observe, PacketIPVersion, ethernet] using sameVersion
    refine ⟨fun _ _ => link_rule_multicast_restriction net inventory present interface iface name
      rule traffic supported ethernet (policyChecks.2 rule ruleMember allow)
        (approvedMKA interface interfaceMember) matched, ?_, ?_, ?_⟩
    · intro _ impossible
      simp [version] at impossible
    · intro _ impossible
      simp [version] at impossible
    · intro _ _ impossible
      simp [version] at impossible
  · simp only [link, ↓reduceIte] at admission
    obtain ⟨policy, member, name, direction, _, _, accepted⟩ := admission
    exact header_atoms_force_admission_properties net device interface policy
      traffic supported (checks interface interfaceMember device deviceMember owner applies
        policy member name direction) accepted

end TDN.Requirements.Msc

namespace TDN.Compliance

instance (association : LayeredFrame.MacsecAssociation) (bytes : List UInt8) :
    Decidable (MACsecPayload association bytes) := by
  unfold MACsecPayload
  infer_instance

end TDN.Compliance
