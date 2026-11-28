import TDN.Requirements.NormalizedOuterToGrayRules

namespace TDN.Requirements.Msc
open Compliance DeriveEndpointInputOutputRules

def GrayIPsecObservationChecks (net : MscNetwork) : Prop :=
  (∀ service ∈ net.services, service.protocol ≠ "esp") ∧
    ∀ device ∈ net.devices, device.kind ≠ .workstation

instance (net : MscNetwork) : Decidable (GrayIPsecObservationChecks net) := by
  unfold GrayIPsecObservationChecks
  infer_instance

lemma registered_esp_service_is_absent (net : MscNetwork) (packet : PacketPolicy.Packet)
    (checks : GrayIPsecObservationChecks net) (esp : packet.protocol = "esp") :
    net.RegisteredService packet = none := by
  unfold MscNetwork.RegisteredService
  have absent : net.services.find? (fun service =>
      service.protocol == packet.protocol &&
        ((net.PacketOwner packet packet.destination == some service.device &&
          packet.destinationPort == service.port) ||
        (net.PacketOwner packet packet.source == some service.device &&
          packet.sourcePort == service.port))) = none := by
    apply List.find?_eq_none.mpr
    intro service member
    simp [esp, checks.1 service member]
  rw [absent]
  rfl

lemma gray_ipsec_observation_is_not_management (net : MscNetwork)
    (packet : PacketPolicy.Packet) (checks : GrayIPsecObservationChecks net)
    (protocol : IPsecPacket packet) :
    (net.Observe packet).trafficClass ≠ .management ∧ (net.Observe packet).service ≠ "http" := by
  have workstation : net.devices.any (fun device => device.kind == .workstation &&
      (net.PacketOwner packet packet.source == some device.id ||
        net.PacketOwner packet packet.destination == some device.id)) = false := by
    apply List.any_eq_false.mpr
    intro device member
    simp [checks.2 device member]
  have observedClass : net.ObservedClass packet ≠ .management := by
    rcases protocol with esp | ike | udpESP
    · have absent := registered_esp_service_is_absent net packet checks esp
      have notIKE : ¬ PacketIKE packet := by simp [PacketIKE, esp]
      have notUDPESP : ¬ PacketUDPESP packet := by simp [PacketUDPESP, esp]
      unfold MscNetwork.ObservedClass
      simp only [notIKE, notUDPESP, ↓reduceIte]
      split
      · decide
      · simp [absent, PacketClass, PacketService, PacketPortService, PacketIKE,
          PacketUDPESP, PacketMKA, PacketARP, PacketIsEthernet, esp, workstation]
    · simp [MscNetwork.ObservedClass, ike]
    · by_cases ike : PacketIKE packet
      · simp [MscNetwork.ObservedClass, ike]
      · simp [MscNetwork.ObservedClass, ike, udpESP]
  constructor
  · change (if net.RevocationEndpoint packet then .protectedData else net.ObservedClass packet) ≠ .management
    split
    · decide
    · exact observedClass
  · change net.ObservedService packet ≠ "http"
    rcases protocol with esp | ike | udpESP
    · have absent := registered_esp_service_is_absent net packet checks esp
      simp [MscNetwork.ObservedService, PacketService, PacketPortService, PacketIKE,
        PacketUDPESP, esp, absent]
    · simp [MscNetwork.ObservedService, ike]
    · by_cases ike : PacketIKE packet
      · simp [MscNetwork.ObservedService, ike]
      · simp [MscNetwork.ObservedService, ike, udpESP]

lemma ipsec_same_level_excludes_different_classification (net : MscNetwork)
    (identifiers : ∀ first ∈ net.devices, ∀ second ∈ net.devices,
      first.id = second.id → first = second)
    (l2Tunnel : net.l2TunnelBindings = []) (traffic : Traffic)
    (ipsec : IPsecPacket traffic.packet) (same : net.SameLevelInner traffic) :
    ¬ DifferentClassificationVPNs net traffic := by
  obtain ⟨source, sourceMember, destination, destinationMember, _, _, level, _, pair⟩ := same
  obtain ⟨sourceMetadata, destinationMetadata, _, _⟩ :=
    IPsecPacket.inner_pair_is_ip net traffic source.id destination.id ipsec l2Tunnel pair
  rintro ⟨first, firstMember, second, secondMember, _, _, _, _, different, pair⟩
  obtain ⟨firstMetadata, secondMetadata, _, _⟩ :=
    IPsecPacket.inner_pair_is_ip net traffic first.id second.id ipsec l2Tunnel pair
  have firstID : first.id = source.id := Option.some.inj (firstMetadata.symm.trans sourceMetadata)
  have secondID : second.id = destination.id :=
    Option.some.inj (secondMetadata.symm.trans destinationMetadata)
  have firstEq := identifiers first firstMember source sourceMember firstID
  have secondEq := identifiers second secondMember destination destinationMember secondID
  subst first
  subst second
  exact different (congrArg SecurityLevel.classification level)

lemma gray_firewall_header_is_eligible (net : MscNetwork) (interface : Interface)
    (roles : ∀ device ∈ net.devices, device.id = interface.device →
      device.kind = .grayFirewall ∧ device.layer = none)
    (traffic : Traffic) : net.HeaderEligible interface traffic := by
  intro device member owner
  have actual := roles device member owner
  simp [actual.1, actual.2]

def GrayIPsecRuleChecks (net : MscNetwork) (interface : Interface) (name : String)
    (direction : Direction) (pairs : List InnerIpsecPair) (rule : PacketPolicy.PacketAclRule) : Prop :=
  RuleMissesHook name direction rule ∨
    ∃ record ∈ pairs, record.Guards rule ∧
      (direction = .inbound → net.reachableSource interface.id record.endpoints.sourceAddress)

instance (net : MscNetwork) (interface : Interface) (name : String)
    (direction : Direction) (pairs : List InnerIpsecPair) (rule : PacketPolicy.PacketAclRule)
    [DecidablePred (net.reachableSource interface.id)] :
    Decidable (GrayIPsecRuleChecks net interface name direction pairs rule) := by
  unfold GrayIPsecRuleChecks
  infer_instance

lemma checked_gray_ipsec_rule_is_safe (net : MscNetwork) (interface : Interface)
    (name : String) (direction : Direction) (hook : PacketProcessing.Hook)
    (pairs : List InnerIpsecPair) (bindings : ∀ record ∈ pairs, record.Bound net)
    (identifiers : ∀ first ∈ net.devices, ∀ second ∈ net.devices,
      first.id = second.id → first = second)
    (roles : ∀ device ∈ net.devices, device.id = interface.device →
      device.kind = .grayFirewall ∧ device.layer = none)
    (l2Tunnel : net.l2TunnelBindings = []) (coherent : net.AddressInventoryWellFormed)
    (observations : GrayIPsecObservationChecks net)
    (rule : PacketPolicy.PacketAclRule) (checks : GrayIPsecRuleChecks net interface name direction pairs rule)
    (traffic : Traffic) (supported : net.Supported traffic)
    (context : PacketAtHook name direction hook traffic.packet)
    (matched : rule.toFilter.accepts traffic.packet = true) :
    GrayFirewallRestrictions net interface direction traffic ∧ GrayPolicyAllowance net interface traffic := by
  rcases checks with missed | ⟨record, member, guarded, reachable⟩
  · exact False.elim (hook_mismatch_cannot_match name direction hook traffic.packet context rule missed matched)
  obtain ⟨tunnel, sameLevel, appropriate⟩ := matched_ipsec_pair_is_permitted_tunnel net
    coherent record (bindings record member) rule guarded traffic supported matched
  have ipsec := ipsec_rule_has_ipsec_packet rule traffic.packet guarded.2.2.2 matched
  obtain ⟨notManagement, notHTTP⟩ :=
    gray_ipsec_observation_is_not_management net traffic.packet observations ipsec
  have notManagementTraffic : traffic.trafficClass ≠ .management := by
    rw [supported.1]
    exact notManagement
  have notHTTPTraffic : traffic.service ≠ "http" := by
    rw [supported.1]
    exact notHTTP
  refine ⟨⟨gray_firewall_header_is_eligible net interface roles traffic, ?_, ?_, ?_, ?_,
    ipsec_same_level_excludes_different_classification net identifiers l2Tunnel traffic ipsec sameLevel⟩,
    Or.inl ⟨Or.inl tunnel, sameLevel, appropriate⟩⟩
  · intro management
    exact False.elim (notManagementTraffic management)
  · intro _ _
    exact sameLevel
  · intro inbound
    have interval := PacketPolicy.matching_condition matched guarded.2.1
    have source : traffic.packet.source = record.endpoints.sourceAddress := by
      change record.endpoints.sourceAddress ≤ traffic.packet.source ∧
        traffic.packet.source ≤ record.endpoints.sourceAddress at interval
      omega
    rw [source]
    exact reachable inbound
  · intro http
    exact False.elim (notHTTPTraffic http)

end TDN.Requirements.Msc

namespace TDN.Requirements.Msc
open Compliance DeriveEndpointInputOutputRules

lemma admitted_gray_firewall_ipsec_packet_is_safe (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (interface : Interface) (pairs : List InnerIpsecPair)
    (bindings : ∀ record ∈ pairs, record.Bound net)
    (identifiers : ∀ first ∈ net.devices, ∀ second ∈ net.devices,
      first.id = second.id → first = second)
    (roles : ∀ device ∈ net.devices, device.id = interface.device →
      device.kind = .grayFirewall ∧ device.layer = none)
    (l2Tunnel : net.l2TunnelBindings = []) (coherent : net.AddressInventoryWellFormed)
    (observations : GrayIPsecObservationChecks net)
    (routed : ∀ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface.id →
      DeriveDataPlaneFromDeviceRecords.RoutedIface inventory iface)
    (checks : ∀ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface.id →
      ∀ policy ∈ net.policies, policy.interface = interface.id →
        policy.defaultVerdict = .deny ∧ ∀ rule ∈ policy.rules, rule.verdict = .allow →
          GrayIPsecRuleChecks net interface (inventory.configuration.ip.interfaceName iface)
            policy.direction pairs rule)
    (direction : Direction) (traffic : Traffic) (accepted : net.PermitsOnInterface interface.id direction traffic) :
    GrayFirewallRestrictions net interface direction traffic ∧ GrayPolicyAllowance net interface traffic := by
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
    have localChecks := checks iface ifaceMember ifaceName policy policyMember policyName
    obtain ⟨rule, ruleMember, matched, allow⟩ :=
      DeriveDataPlaneFromDeviceRecords.policy_acceptance_has_matching_rule policy traffic localChecks.1 allows
    apply checked_gray_ipsec_rule_is_safe net interface _ direction hook pairs bindings identifiers
      roles l2Tunnel coherent observations rule _ traffic supported bound matched
    simpa only [policyDirection] using localChecks.2 rule ruleMember allow

theorem gray_firewall_cross_classification_denied_from_local_rules (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (interface : Interface) (pairs : List InnerIpsecPair)
    (bindings : ∀ record ∈ pairs, record.Bound net)
    (identifiers : ∀ first ∈ net.devices, ∀ second ∈ net.devices,
      first.id = second.id → first = second)
    (roles : ∀ device ∈ net.devices, device.id = interface.device →
      device.kind = .grayFirewall ∧ device.layer = none)
    (l2Tunnel : net.l2TunnelBindings = []) (coherent : net.AddressInventoryWellFormed)
    (observations : GrayIPsecObservationChecks net)
    (routed : ∀ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface.id →
      DeriveDataPlaneFromDeviceRecords.RoutedIface inventory iface)
    (checks : ∀ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface.id →
      ∀ policy ∈ net.policies, policy.interface = interface.id →
        policy.defaultVerdict = .deny ∧ ∀ rule ∈ policy.rules, rule.verdict = .allow →
          GrayIPsecRuleChecks net interface (inventory.configuration.ip.interfaceName iface)
            policy.direction pairs rule)
    (direction : Direction) (traffic : Traffic)
    (different : DifferentClassificationVPNs net traffic) :
    ¬ net.PermitsOnInterface interface.id direction traffic := by
  intro accepted
  have safe := admitted_gray_firewall_ipsec_packet_is_safe net inventory present interface pairs bindings
    identifiers roles l2Tunnel coherent observations routed checks direction traffic accepted
  exact safe.1.2.2.2.2.2 different

end TDN.Requirements.Msc
