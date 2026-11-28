import TDN.Requirements.VerifiedIpHeaderAndMulticastFiltering
import TDN.Requirements.DeriveEndpointInputOutputRules
import TDN.Models.NetfilterHookChains
import TDN.Requirements.NetfilterHookPacketContext
import TDN.Models.AclFlowCoverageMasks

namespace TDN.Requirements.Msc
open Compliance DeriveEndpointInputOutputRules

def IPsecPacket (packet : PacketPolicy.Packet) : Prop :=
  packet.protocol = "esp" ∨ PacketIKE packet ∨ PacketUDPESP packet

lemma request_framing_is_ipsec (packet : PacketPolicy.Packet)
    (framing : packet.IPsecUDPFramingWithOptions) : IPsecPacket packet := by
  obtain ⟨_, _, _, _, _, udp, bytes, payload, _, alternatives⟩ := framing
  rcases alternatives with ⟨port, header⟩ | ⟨port, length, nonzero | ⟨zero, header⟩⟩
  · exact Or.inr (Or.inl ⟨udp, Or.inl ⟨Or.inr port, by simpa [payload, PacketIKEHeader] using header⟩⟩)
  · exact Or.inr (Or.inr ⟨udp, Or.inr port, by simpa [payload] using length,
      by simpa [payload] using nonzero⟩)
  · exact Or.inr (Or.inl ⟨udp, Or.inr ⟨Or.inr port,
      by simpa [payload] using zero, by simpa [payload, PacketIKEHeader] using header⟩⟩)

lemma reply_framing_is_ipsec (packet : PacketPolicy.Packet)
    (framing : packet.IPsecUDPReplyFramingWithOptions) : IPsecPacket packet := by
  have request := request_framing_is_ipsec
    ({ packet with sourcePort := packet.destinationPort, destinationPort := packet.sourcePort } : PacketPolicy.Packet)
    framing
  simpa only [IPsecPacket, PacketIKE, PacketUDPESP, or_comm] using request

lemma ike_service_is_control (packet : PacketPolicy.Packet) (ike : PacketIKE packet) :
    PacketService packet = "ike" ∧ PacketClass packet = .control := by
  simp [PacketService, PacketClass, ike]

lemma ipsec_service_is_not_management (packet : PacketPolicy.Packet)
    (protocol : IPsecPacket packet) : PacketClass packet ≠ .management := by
  rcases protocol with esp | ike | udpESP
  · simp [PacketClass, PacketService, PacketPortService, PacketIKE, PacketUDPESP,
      PacketMKA, PacketARP, PacketIsEthernet, esp]
  · rw [(ike_service_is_control packet ike).2]
    decide
  · by_cases ike : PacketIKE packet
    · rw [(ike_service_is_control packet ike).2]
      decide
    · have udp := udpESP.1
      simp [PacketClass, PacketService, ike, udpESP, PacketMKA, PacketARP,
        PacketIsEthernet, udp]

def IPsecAtom : PacketPolicy.MatchCondition → Prop
  | .protocol name => name = "esp"
  | .ipsecUDPFramingWithOptions | .ipsecUDPReplyFramingWithOptions => True
  | _ => False

instance (atom : PacketPolicy.MatchCondition) : Decidable (IPsecAtom atom) := by
  cases atom <;> unfold IPsecAtom <;> infer_instance

def IPsecRule (rule : PacketPolicy.PacketAclRule) : Prop :=
  ∃ atom ∈ rule.matchConditions, IPsecAtom atom

instance (rule : PacketPolicy.PacketAclRule) : Decidable (IPsecRule rule) := by
  unfold IPsecRule
  infer_instance

lemma ipsec_rule_has_ipsec_packet (rule : PacketPolicy.PacketAclRule) (packet : PacketPolicy.Packet)
    (guard : IPsecRule rule) (matched : rule.toFilter.accepts packet = true) :
    IPsecPacket packet := by
  obtain ⟨atom, member, kind⟩ := guard
  have holds := PacketPolicy.matching_condition matched member
  cases atom <;> simp only [IPsecAtom] at kind
  case protocol name =>
    exact Or.inl (holds.trans kind)
  case ipsecUDPFramingWithOptions => exact request_framing_is_ipsec packet holds
  case ipsecUDPReplyFramingWithOptions => exact reply_framing_is_ipsec packet holds

structure InnerIpsecPair where
  endpoints : EndpointPair
  tunnel : String

def InnerIpsecPair.Bound (record : InnerIpsecPair) (net : MscNetwork) : Prop :=
  record.endpoints.Bound net ∧ record.endpoints.view = .internet ∧
  SameLevelComponents net record.endpoints.source record.endpoints.destination ∧
  ∃ tunnel ∈ net.tunnels, tunnel.id = record.tunnel ∧ tunnel.layer = .inner ∧
    tunnel.protocol = .ipsec ∧ tunnel.sender = record.endpoints.source ∧
    tunnel.receiver = record.endpoints.destination

def InnerIpsecPair.Guards (record : InnerIpsecPair) (rule : PacketPolicy.PacketAclRule) : Prop :=
  record.endpoints.view.RuleGuard rule ∧
  .sourceRange record.endpoints.sourceAddress record.endpoints.sourceAddress ∈ rule.matchConditions ∧
  .destinationRange record.endpoints.destinationAddress record.endpoints.destinationAddress ∈ rule.matchConditions ∧
  IPsecRule rule

instance (record : InnerIpsecPair) (rule : PacketPolicy.PacketAclRule) :
    Decidable (record.Guards rule) := by
  unfold InnerIpsecPair.Guards
  infer_instance

lemma matched_ipsec_pair_is_permitted_tunnel (net : MscNetwork)
    (coherent : net.AddressInventoryWellFormed) (record : InnerIpsecPair)
    (bound : record.Bound net) (rule : PacketPolicy.PacketAclRule) (guard : record.Guards rule)
    (traffic : Traffic) (supported : net.Supported traffic)
    (matched : rule.toFilter.accepts traffic.packet = true) :
    net.TunnelTraffic traffic ∧ net.SameLevelInner traffic ∧ net.AppropriateInnerTunnel traffic := by
  have protocol : IPsecProtocol traffic := ipsec_rule_has_ipsec_packet rule traffic.packet guard.2.2.2 matched
  have sameLevel := matched_same_level_pair_is_inner_traffic net coherent record.endpoints bound.1
    bound.2.2.1 rule guard.1 guard.2.1 guard.2.2.1 traffic supported matched
  obtain ⟨source, destination, sourceInterface, destinationInterface⟩ :=
    matched_bound_pair_recovers_metadata net coherent record.endpoints bound.1 rule guard.1
      guard.2.1 guard.2.2.1 traffic supported matched
  obtain ⟨tunnel, member, _, layer, mechanism, sender, receiver⟩ := bound.2.2.2
  refine ⟨Or.inl (Or.inl protocol), sameLevel, tunnel, member, layer, ?_, Or.inl ⟨mechanism, Or.inl protocol⟩⟩
  apply Or.inl
  rw [sender, receiver]
  exact ⟨source, destination, sourceInterface, destinationInterface⟩


def RuleMissesHook (name : String) (direction : Direction) (rule : PacketPolicy.PacketAclRule) : Prop :=
  ∃ atom ∈ rule.matchConditions,
    match atom, direction with
    | .ingress other, .inbound => name ≠ other
    | .egress other, .outbound => name ≠ other
    | _, _ => False

instance (name : String) (direction : Direction) (rule : PacketPolicy.PacketAclRule) :
    Decidable (RuleMissesHook name direction rule) := by
  unfold RuleMissesHook
  have (atom : PacketPolicy.MatchCondition) : Decidable
      (match atom, direction with
       | .ingress other, .inbound => name ≠ other
       | .egress other, .outbound => name ≠ other
       | _, _ => False) := by cases atom <;> cases direction <;> infer_instance
  infer_instance

lemma hook_mismatch_cannot_match (name : String) (direction : Direction)
    (hook : PacketProcessing.Hook) (packet : PacketPolicy.Packet)
    (context : PacketAtHook name direction hook packet)
    (rule : PacketPolicy.PacketAclRule) (missed : RuleMissesHook name direction rule) :
    rule.toFilter.accepts packet ≠ true := by
  intro matchesRule
  obtain ⟨atom, member, mismatch⟩ := missed
  have holds := PacketPolicy.matching_condition matchesRule member
  cases direction <;> cases hook <;> cases atom <;>
    simp_all [PacketAtHook, HookDirection, PacketPolicy.MatchCondition.matchesPacket]

def IPsecObservationChecks (net : MscNetwork) : Prop :=
  net.services = [] ∧ ∀ device ∈ net.devices, device.kind ≠ .workstation

lemma ipsec_observation_is_not_management (net : MscNetwork) (packet : PacketPolicy.Packet)
    (checks : IPsecObservationChecks net) (protocol : IPsecPacket packet) :
    (net.Observe packet).trafficClass ≠ .management ∧ (net.Observe packet).service ≠ "http" := by
  have workstation : net.devices.any (fun device => device.kind == .workstation &&
      (net.PacketOwner packet packet.source == some device.id ||
        net.PacketOwner packet packet.destination == some device.id)) = false := by
    apply List.any_eq_false.mpr
    intro device member
    simp [checks.2 device member]
  have observedClass : net.ObservedClass packet ≠ .management := by
    have packetClass := ipsec_service_is_not_management packet protocol
    unfold MscNetwork.ObservedClass
    split
    · decide
    · split
      · decide
      · split
        · decide
        · simp only [MscNetwork.RegisteredService, checks.1, List.find?_nil,
            Option.map_none, workstation, Bool.false_eq_true, ↓reduceIte]
          split
          · decide
          · exact packetClass
  constructor
  · change (if net.RevocationEndpoint packet then .protectedData else net.ObservedClass packet) ≠ .management
    split
    · decide
    · exact observedClass
  · change net.ObservedService packet ≠ "http"
    unfold MscNetwork.ObservedService
    split
    · decide
    · split
      · decide
      · simp only [MscNetwork.RegisteredService, checks.1, List.find?_nil, Option.map_none]
        rcases protocol with esp | ike | udpESP
        · simp [PacketService, PacketPortService, PacketIKE, PacketUDPESP, esp]
        · simp_all [PacketService]
        · simp_all [PacketService]

def OuterGrayHeaderRule (net : MscNetwork) (interface : Interface) (rule : PacketPolicy.PacketAclRule) : Prop :=
  RuleHeaderGuard rule ∧ ∀ device ∈ net.devices, device.id = interface.device →
    device.kind = .vpn → device.layer = some .outer → net.dropIPv4Options device.id = true →
      .ipv4Ihl 5 ∈ rule.matchConditions

lemma guarded_rule_has_eligible_header (net : MscNetwork) (interface : Interface)
    (rule : PacketPolicy.PacketAclRule) (guard : OuterGrayHeaderRule net interface rule)
    (traffic : Traffic) (supported : net.Supported traffic)
    (gray : interface.zone = .gray) (matched : rule.toFilter.accepts traffic.packet = true) :
    net.HeaderEligible interface traffic := by
  have header := guarded_rule_has_permitted_header rule traffic.packet guard.1 matched
  have version : traffic.ipVersion = PacketIPVersion traffic.packet := by rw [supported.1]; rfl
  have protocol : traffic.ipProtocol = PacketIPProtocol traffic.packet := by rw [supported.1]; rfl
  intro device member owner
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro _ v4
    rw [version] at v4
    rw [protocol]
    rcases header with h4 | h6
    · exact h4.2
    · simp [h6.1] at v4
  · intro _ v6
    rw [version] at v6
    rcases header with h4 | h6
    · simp [h4.1] at v6
    · exact h6.2
  · intro vpn outer _ selected
    exact PacketPolicy.matching_condition matched (guard.2 device member owner vpn outer selected)
  · intro _ black
    simp [gray] at black

def OuterGrayRuleChecks (net : MscNetwork) (interface : Interface) (name : String)
    (direction : Direction) (pairs : List InnerIpsecPair) (rule : PacketPolicy.PacketAclRule) : Prop :=
  RuleMissesHook name direction rule ∨
  ∃ record ∈ pairs, record.Guards rule ∧ OuterGrayHeaderRule net interface rule ∧
    (direction = .inbound → net.reachableSource interface.id record.endpoints.sourceAddress)

lemma checked_outer_gray_rule_is_safe (net : MscNetwork) (interface : Interface)
    (name : String) (direction : Direction) (hook : PacketProcessing.Hook)
    (pairs : List InnerIpsecPair) (bindings : ∀ record ∈ pairs, record.Bound net)
    (coherent : net.AddressInventoryWellFormed) (observations : IPsecObservationChecks net)
    (gray : interface.zone = .gray) (rule : PacketPolicy.PacketAclRule)
    (checks : OuterGrayRuleChecks net interface name direction pairs rule)
    (traffic : Traffic) (supported : net.Supported traffic)
    (context : PacketAtHook name direction hook traffic.packet)
    (matched : rule.toFilter.accepts traffic.packet = true) (cdpOnGray : Bool) :
    OuterGrayRestrictions net interface direction cdpOnGray traffic ∧
      OuterPolicyAllowance net interface.device cdpOnGray traffic := by
  rcases checks with missed | ⟨record, member, guarded, header, reachable⟩
  · exact False.elim (hook_mismatch_cannot_match name direction hook traffic.packet context rule missed matched)
  · obtain ⟨tunnel, sameLevel, appropriate⟩ := matched_ipsec_pair_is_permitted_tunnel net
      coherent record (bindings record member) rule guarded traffic supported matched
    have protocol := ipsec_rule_has_ipsec_packet rule traffic.packet guarded.2.2.2 matched
    obtain ⟨notManagement, notHTTP⟩ := ipsec_observation_is_not_management net traffic.packet observations protocol
    have notManagementTraffic : traffic.trafficClass ≠ .management := by rw [supported.1]; exact notManagement
    have notHTTPTraffic : traffic.service ≠ "http" := by rw [supported.1]; exact notHTTP
    refine ⟨⟨guarded_rule_has_eligible_header net interface rule header traffic supported gray matched,
      ?_, ?_, ?_, ?_⟩, Or.inl ⟨Or.inl tunnel, Or.inl ⟨sameLevel, appropriate⟩⟩⟩
    · intro management
      exact False.elim (notManagementTraffic management)
    · intro inbound
      have bounds := PacketPolicy.matching_condition matched guarded.2.1
      have source : traffic.packet.source = record.endpoints.sourceAddress := by
        change record.endpoints.sourceAddress ≤ traffic.packet.source ∧
          traffic.packet.source ≤ record.endpoints.sourceAddress at bounds
        omega
      rw [source]
      exact reachable inbound
    · intro _ _
      exact Or.inl sameLevel
    · intro http
      exact False.elim (notHTTPTraffic http)


lemma routed_iface_has_no_link_path (net : MscNetwork) (inventory : PacketProcessing.Inventory)
    (iface : Nat) (routed : DeriveDataPlaneFromDeviceRecords.RoutedIface inventory iface) :
    ¬ net.LinkPath inventory iface := by
  rintro (⟨mac, member, physical⟩ | ⟨next, member, bridge⟩ | ⟨l2Tunnel, member, virtual⟩)
  · exact routed.1 mac member physical
  · rcases bridge with forward | reverse
    · exact (routed.2.1 next member).1 forward
    · exact (routed.2.1 next member).2 reverse
  · exact routed.2.2.1 l2Tunnel member virtual

lemma routed_eligible_packet_has_native_context (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (interface : Interface)
    (routed : ∀ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface.id →
      DeriveDataPlaneFromDeviceRecords.RoutedIface inventory iface)
    (direction : Direction) (hook : PacketProcessing.Hook) (traffic : Traffic)
    (eligible : net.PacketEligibleAt interface direction hook traffic) :
    ∃ context, context.hook = hook ∧ net.SupportedAt interface direction context traffic ∧
      net.ContextSizeEligible context ∧ net.ContextIngressEligible context traffic := by
  rcases eligible with native | ⟨_, context, supported, _⟩
  · exact native
  · obtain ⟨actual, actualPresent, iface, _, _, _, link, name, _⟩ := supported
    have same : actual = inventory := actualPresent.symm.trans present
    clear actualPresent
    subst actual
    exact False.elim (routed_iface_has_no_link_path net inventory context.iface
      (routed context.iface iface name) link)

structure HookMask where
  interface : String
  direction : Direction
  hook : PacketProcessing.Hook
  packet : PacketPolicy.AclFlowSelector

lemma admitted_outer_gray_packet_is_safe (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (interface : Interface) (pairs : List InnerIpsecPair)
    (bindings : ∀ record ∈ pairs, record.Bound net)
    (coherent : net.AddressInventoryWellFormed) (observations : IPsecObservationChecks net)
    (gray : interface.zone = .gray)
    (routed : ∀ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface.id →
      DeriveDataPlaneFromDeviceRecords.RoutedIface inventory iface)
    (checks : ∀ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface.id →
      ∀ policy ∈ net.policies, policy.interface = interface.id →
        policy.defaultVerdict = .deny ∧ ∀ rule ∈ policy.rules, rule.verdict = .allow →
          OuterGrayRuleChecks net interface (inventory.configuration.ip.interfaceName iface)
            policy.direction pairs rule)
    (direction : Direction) (traffic : Traffic) (accepted : net.PermitsOnInterface interface.id direction traffic)
    (cdpOnGray : Bool) :
    OuterGrayRestrictions net interface direction cdpOnGray traffic ∧
      OuterPolicyAllowance net interface.device cdpOnGray traffic := by
  obtain ⟨hook, supported, context, admitted⟩ := accepted
  obtain ⟨actual, actualPresent, iface, ifaceMember, ifaceName, _, _, _, _, bound⟩ := context
  have same : actual = inventory := actualPresent.symm.trans present
  clear actualPresent
  subst actual
  by_cases link : hook = .link
  · subst hook
    exact False.elim (DeriveDataPlaneFromDeviceRecords.routed_iface_has_no_link_operation net inventory present
      interface.id routed direction traffic admitted)
  · simp only [link, ↓reduceIte] at admitted
    obtain ⟨policy, policyMember, policyName, policyDirection, _, _, allows⟩ := admitted
    have records := checks iface ifaceMember ifaceName policy policyMember policyName
    obtain ⟨rule, ruleMember, matched, allow⟩ :=
      DeriveDataPlaneFromDeviceRecords.policy_acceptance_has_matching_rule policy traffic records.1 allows
    apply checked_outer_gray_rule_is_safe net interface _ direction hook pairs bindings
      coherent observations gray rule _ traffic supported bound matched cdpOnGray
    simpa only [policyDirection] using records.2 rule ruleMember allow

theorem outer_gray_ipsec_policy_from_rule_and_mask_checks (net : MscNetwork) (wellFormed : net.WellFormed)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (cdpOnGray : Bool) (pairs : List InnerIpsecPair) (masks : List HookMask)
    (addressChecked : addressRecordsChecked net = true)
    (processing : net.ProcessingWellFormed) (udp : net.UDPBindingsWellFormed)
    (indices : policyIndicesChecked net = true)
    (bindings : ∀ record ∈ pairs, record.Bound net)
    (observations : IPsecObservationChecks net)
    (routed : ∀ interface ∈ net.interfaces, net.IsLayer interface.device .outer → interface.zone = .gray →
      ∀ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface.id →
        DeriveDataPlaneFromDeviceRecords.RoutedIface inventory iface)
    (rules : ∀ interface ∈ net.interfaces, net.IsLayer interface.device .outer → interface.zone = .gray →
      ∀ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface.id →
        ∀ policy ∈ net.policies, policy.interface = interface.id →
          policy.defaultVerdict = .deny ∧ ∀ rule ∈ policy.rules, rule.verdict = .allow →
            OuterGrayRuleChecks net interface (inventory.configuration.ip.interfaceName iface)
              policy.direction pairs rule)
    (maskPrograms : ∀ entry ∈ masks, ∀ policy ∈ net.policies,
      policy.interface = entry.interface → policy.direction = entry.direction → policy.hook = entry.hook →
      entry.packet.IsPermittedByAclChain policy.rules)
    (normalForms : ∀ interface ∈ net.interfaces, net.IsLayer interface.device .outer → interface.zone = .gray →
      ∀ direction hook traffic, net.PacketEligibleAt interface direction hook traffic →
        OuterGrayRestrictions net interface direction cdpOnGray traffic →
        OuterPolicyAllowance net interface.device cdpOnGray traffic →
        ∃ entry ∈ masks, entry.interface = interface.id ∧ entry.direction = direction ∧
          entry.hook = hook ∧ entry.packet.Matches traffic.packet) :
    outer_gray_interface_policy net.architecture cdpOnGray := by
  have address := address_inventory_from_checked_records net addressChecked
  refine ⟨wellFormed, address, processing, udp, ?_⟩
  intro interface member _ outer gray
  have covered := policy_coverage_from_checked_indices net indices interface member
  refine ⟨covered, ?_, ?_⟩
  · intro direction traffic accepted
    exact admitted_outer_gray_packet_is_safe net inventory present interface pairs bindings
      address observations gray (routed interface member outer gray)
      (rules interface member outer gray) direction traffic accepted cdpOnGray
  · intro direction hook traffic eligible restrictions allowance
    obtain ⟨context, contextHook, supported, _⟩ := routed_eligible_packet_has_native_context
      net inventory present interface (routed interface member outer gray) direction hook traffic eligible
    obtain ⟨actualInventory, actualPresent, actualInterface, applies, _, _, _, _, packetSupported⟩ := supported
    rw [contextHook] at applies
    obtain ⟨policy, policyMember, name, policyDirection, policyHook, unique⟩ := covered direction hook applies
    obtain ⟨entry, entryMember, entryName, entryDirection, entryHook, matchesPacket⟩ :=
      normalForms interface member outer gray direction hook traffic eligible restrictions allowance
    refine ⟨packetSupported, eligible_packet_has_hook_context net interface direction hook traffic eligible, ?_⟩
    have notLink : hook ≠ .link := applies.2.1
    simp only [notLink, ↓reduceIte]
    refine ⟨policy, policyMember, name, policyDirection, policyHook, unique, ?_⟩
    apply PacketPolicy.AclFlowSelector.covered_packets_are_allowed entry.packet policy.rules
      (maskPrograms entry entryMember policy policyMember
        (name.trans entryName.symm) (policyDirection.trans entryDirection.symm)
        (policyHook.trans entryHook.symm)) policy.defaultVerdict traffic.packet matchesPacket

end TDN.Requirements.Msc
