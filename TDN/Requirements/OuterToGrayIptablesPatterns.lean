import TDN.Requirements.NormalizedOuterToGrayRules
import TDN.Models.IpsecIngressDecapLemmas
import TDN.Models.IkeAndEspPacketFormats

namespace TDN.Requirements.Msc
open Compliance DeriveEndpointInputOutputRules MultiProtocolForwarding

def authenticationChoices (configuration : MultiProtocolForwarding.TunnelForwardingModel) (iface : Nat) :
    List (Option DataPlaneForwarding.IpsecPolicy) :=
  none :: (configuration.ip.ingressPolicies iface).map some

def choiceAuthentication (choice : Option DataPlaneForwarding.IpsecPolicy) : List Nat :=
  choice.toList.map DataPlaneForwarding.IpsecPolicy.id

def PotentialArrival (net : MscNetwork) (inventory : PacketProcessing.Inventory)
    (iface source : Nat) : Prop :=
  DeviceIngressAttachment inventory iface ∨
    (∃ interface ∈ net.interfaces,
      interface.device = inventory.componentName (inventory.configuration.ip.owner iface) ∧
        interface.HasLocalAddress source) ∨ source = 0 ∨ source = 2^128

instance (inventory : PacketProcessing.Inventory) (iface : Nat)
    [DecidableRel inventory.configuration.physicalLink] :
    Decidable (DeviceIngressAttachment inventory iface) := by
  unfold DeviceIngressAttachment
  infer_instance

instance (net : MscNetwork) (inventory : PacketProcessing.Inventory) (iface source : Nat)
    [DecidableRel inventory.configuration.physicalLink] :
    Decidable (PotentialArrival net inventory iface source) := by
  unfold PotentialArrival
  infer_instance

lemma eligible_native_arrival_has_potential_source (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (state : MultiProtocolForwarding.TunnelForwardingState) (source : Nat)
    (arrival : net.DeviceArrivalEligible inventory state)
    (sameSource : ∀ incoming, state.frame.visibleHeader = some incoming → incoming.source = source) :
    PotentialArrival net inventory state.iface source := by
  rcases arrival with attachment | ⟨incoming, visible, localSource⟩
  · exact Or.inl attachment
  · have sourceEq := sameSource incoming visible
    rcases localSource with owned | dhcp | solicitation
    · exact Or.inr (Or.inl (by simpa only [sourceEq] using owned))
    · exact Or.inr (Or.inr (Or.inl (sourceEq.symm.trans dhcp.1)))
    · exact Or.inr (Or.inr (Or.inr (sourceEq.symm.trans solicitation.1)))

def AuthenticationChoiceValid (net : MscNetwork) (inventory : PacketProcessing.Inventory)
    (iface source destination : Nat) (choice : Option DataPlaneForwarding.IpsecPolicy) : Prop :=
  match choice with
  | none => PotentialArrival net inventory iface source ∧
      ¬ net.InboundIPsecRequired inventory iface (addressPoint source destination)
  | some policy => PotentialArrival net inventory iface policy.sender ∧
      policy.matches (addressPoint source destination) = true ∧
      IPsecInputPossible inventory.configuration iface policy

instance (net : MscNetwork) (inventory : PacketProcessing.Inventory) (iface : Nat) :
    Decidable (net.InboundIPsecBoundary inventory iface) := by
  unfold MscNetwork.InboundIPsecBoundary
  infer_instance

instance (net : MscNetwork) (inventory : PacketProcessing.Inventory)
    (iface : Nat) (header : PacketPolicy.Packet) :
    Decidable (net.InboundIPsecRequired inventory iface header) := by
  unfold MscNetwork.InboundIPsecRequired
  infer_instance

instance (net : MscNetwork) (inventory : PacketProcessing.Inventory)
    (iface source destination : Nat) (choice : Option DataPlaneForwarding.IpsecPolicy)
    [DecidableRel inventory.configuration.physicalLink] :
    Decidable (AuthenticationChoiceValid net inventory iface source destination choice) := by
  unfold AuthenticationChoiceValid
  cases choice <;> infer_instance

lemma context_packet_source (context : PacketProcessing.Context)
    (configuration : MultiProtocolForwarding.TunnelForwardingModel) :
    (context.Packet configuration).source = context.header.source := by
  cases hook : context.hook <;> simp [PacketProcessing.Context.Packet, hook, policyHeader]

lemma context_packet_destination (context : PacketProcessing.Context)
    (configuration : MultiProtocolForwarding.TunnelForwardingModel) :
    (context.Packet configuration).destination = context.header.destination := by
  cases hook : context.hook <;> simp [PacketProcessing.Context.Packet, hook, policyHeader]

lemma eligible_forward_has_route_and_authentication (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (processing : HeaderProcessing) (mode : inventory.configuration.headerProcessing = some processing)
    (bounds : HeaderBounds processing)
    (noApproved : ∀ component traffic, ¬ net.policyApproved component traffic)
    (interface : Interface) (direction : Direction) (context : PacketProcessing.Context)
    (traffic : Traffic) (hook : context.hook = .forward)
    (supported : net.SupportedAt interface direction context traffic)
    (eligible : net.ContextIngressEligible context traffic)
    (source destination : Nat) (sourceEq : traffic.packet.source = source)
    (destinationEq : traffic.packet.destination = destination) :
    ∃ route ∈ inventory.configuration.ip.routes,
      route.ingress = context.state.ingressIface ∧ route.egress = context.state.iface ∧
      DataPlaneForwarding.SelectedFibRoute inventory.configuration.ip.routes route (addressPoint source destination) ∧
      ∃ choice ∈ authenticationChoices inventory.configuration route.ingress,
        AuthenticationChoiceValid net inventory route.ingress source destination choice ∧
        context.state.authenticatedInboundPolicies = choiceAuthentication choice := by
  obtain ⟨actual, actualPresent, _, _, atHook, _, _, packetEq, _⟩ := supported
  have same : actual = inventory := actualPresent.symm.trans present
  clear actualPresent
  subst actual
  obtain ⟨validInventory, validPresent, coherent, arrival, required⟩ := eligible
  have same : validInventory = inventory := validPresent.symm.trans present
  clear validPresent
  subst validInventory
  have sourceHeader : context.header.source = source := by
    rw [packetEq, context_packet_source] at sourceEq
    exact sourceEq
  have destinationHeader : context.header.destination = destination := by
    rw [packetEq, context_packet_destination] at destinationEq
    exact destinationEq
  obtain ⟨visible, atHook⟩ := atHook
  rw [hook] at atHook
  obtain ⟨entered, route, ingress, _, routed, _, _, selected, atEntry, atExit⟩ := atHook
  have ingressIfaces := ingress_has_native_ifaces ingress
  obtain ⟨ingressIface, authentication⟩ := ingress_route_detailed_authentication processing mode bounds
    coherent ingress routed visible
  have routeEntry : route.ingress = context.state.ingressIface :=
    atEntry.trans (ingressIfaces.1.trans ingressIface.symm)
  refine ⟨route, selected.1, routeEntry, atExit, ?_, ?_⟩
  · exact (selected_route_depends_on_destination _ route context.header
      (addressPoint source destination) destinationHeader).mp selected
  · rcases authentication with ⟨empty, sourceBefore⟩ |
        ⟨policy, configured, matched, authenticated, sourceBefore, inputPossible⟩
    · refine ⟨none, by simp [authenticationChoices], ?_, by simpa [choiceAuthentication] using empty⟩
      constructor
      · rw [routeEntry, ingressIface]
        exact eligible_native_arrival_has_potential_source net inventory context.entry source (arrival hook)
          (fun incoming visible => (sourceBefore incoming visible).trans sourceHeader)
      · intro boundary
        have entryEq : route.ingress = context.entry.iface := routeEntry.trans ingressIface
        rw [entryEq] at boundary
        have actualRequired : net.InboundIPsecRequired inventory context.entry.iface context.header := by
          rcases boundary with external | ⟨policy, configured, matched⟩
          · exact Or.inl external
          · exact Or.inr ⟨policy, configured, (association_matches_depends_on_addresses policy context.header
              (addressPoint source destination) sourceHeader destinationHeader).trans matched⟩
        rcases required hook actualRequired with ⟨decryptedState, decrypted, routed, _⟩ | ⟨_, approved, _⟩
        · exact decrypted_route_has_authentication decrypted routed empty
        · exact noApproved _ traffic approved
    · refine ⟨some policy, ?_, ?_, by simpa [choiceAuthentication] using authenticated⟩
      · simp only [authenticationChoices, List.mem_cons, List.mem_map]
        right
        exact ⟨policy, by simpa only [routeEntry, ingressIface] using configured, rfl⟩
      · refine ⟨?_, ?_, ?_⟩
        · rw [routeEntry, ingressIface]
          exact eligible_native_arrival_has_potential_source net inventory context.entry policy.sender
            (arrival hook) sourceBefore
        · exact (association_matches_depends_on_addresses policy context.header
            (addressPoint source destination) sourceHeader destinationHeader).symm.trans matched
        · rw [routeEntry, ingressIface]
          rcases required hook (Or.inr ⟨policy, configured, matched⟩) with
              ⟨_, _, _, admitted⟩ | ⟨_, approved, _⟩
          · exact inputPossible admitted
          · exact False.elim (noApproved _ traffic approved)

def OuterLocalSeparation (net : MscNetwork) (pairs : List InnerIpsecPair) : Prop :=
  ∀ interface ∈ net.interfaces, net.IsLayer interface.device .outer →
    ∀ endpoint ∈ net.interfaces, endpoint.device = interface.device →
      ∀ record ∈ pairs, ¬ endpoint.HasLocalAddress record.endpoints.sourceAddress ∧
        endpoint.address ≠ some record.endpoints.destinationAddress

lemma recorded_inner_packet_uses_forward_hook (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (pairs : List InnerIpsecPair) (separation : OuterLocalSeparation net pairs)
    (interface : Interface) (member : interface ∈ net.interfaces)
    (outer : net.IsLayer interface.device .outer) (direction : Direction)
    (context : PacketProcessing.Context) (traffic : Traffic)
    (supported : net.SupportedAt interface direction context traffic)
    (record : InnerIpsecPair) (recordMember : record ∈ pairs)
    (nonzero : record.endpoints.sourceAddress ≠ 0)
    (nonIPv6 : record.endpoints.sourceAddress ≠ 2^128)
    (source : traffic.packet.source = record.endpoints.sourceAddress)
    (destination : traffic.packet.destination = record.endpoints.destinationAddress) :
    context.hook = .forward := by
  obtain ⟨actual, actualPresent, _, applies, _, location, _, packetEq, _⟩ := supported
  have same : actual = inventory := actualPresent.symm.trans present
  clear actualPresent
  subst actual
  have sourceHeader : context.header.source = record.endpoints.sourceAddress := by
    rw [packetEq, context_packet_source] at source
    exact source
  have destinationHeader : context.header.destination = record.endpoints.destinationAddress := by
    rw [packetEq, context_packet_destination] at destination
    exact destination
  obtain ⟨_, _, _, _, _, location⟩ := location
  cases hook : context.hook with
  | forward => rfl
  | input =>
    cases direction with
    | outbound => simp [Interface.HookApplies, HookDirection, hook] at applies
    | inbound =>
      simp only [hook] at location
      obtain ⟨endpoint, endpointMember, owner, address⟩ := location.2
      have denied := (separation interface member outer endpoint endpointMember owner record recordMember).2
      exact False.elim (denied (address.trans (congrArg some destinationHeader)))
  | output =>
    cases direction with
    | inbound => simp [Interface.HookApplies, HookDirection, hook] at applies
    | outbound =>
      simp only [hook] at location
      rcases location.2 with ⟨endpoint, endpointMember, owner, address⟩ | dhcp | solicitation
      · have denied := (separation interface member outer endpoint endpointMember owner record recordMember).1
        exact False.elim (denied (by simpa only [sourceHeader] using address))
      · exact False.elim (nonzero (sourceHeader.symm.trans dhcp.1))
      · exact False.elim (nonIPv6 (sourceHeader.symm.trans solicitation.1))
  | link => simp [Interface.HookApplies, hook] at applies

def InterfaceMtuBound (net : MscNetwork) (interface : Interface) (bound : Nat) : Prop :=
  ∀ other ∈ net.interfaces, other.id = interface.id →
    ∀ mtu ∈ other.mtu.toList, mtu ≤ bound

instance (net : MscNetwork) (interface : Interface) (bound : Nat) :
    Decidable (InterfaceMtuBound net interface bound) := by
  unfold InterfaceMtuBound
  infer_instance

lemma eligible_forward_size_at_interface (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (interface : Interface) (direction : Direction) (context : PacketProcessing.Context)
    (traffic : Traffic) (hook : context.hook = .forward)
    (supported : net.SupportedAt interface direction context traffic)
    (eligible : net.ContextSizeEligible context) (bound : Nat)
    (mtuBound : InterfaceMtuBound net interface bound) :
    ∃ bytes, traffic.packet.l3PacketBytes = some bytes ∧ bytes ≤ bound := by
  obtain ⟨actual, actualPresent, _, _, _, location, _, packetEq, _⟩ := supported
  have same : actual = inventory := actualPresent.symm.trans present
  clear actualPresent
  subst actual
  obtain ⟨sizeInventory, sizePresent, bytes, total, receiveBound, sendBound⟩ := eligible
  have same : sizeInventory = inventory := sizePresent.symm.trans present
  clear sizePresent
  subst sizeInventory
  refine ⟨bytes, by simpa only [packetEq] using total, ?_⟩
  have name := location.2.2.2.2.2
  rw [hook] at name
  cases direction with
  | inbound =>
    obtain ⟨mtu, ⟨other, member, ifaceName, observed⟩, size⟩ := receiveBound (Or.inr hook)
    have otherName : other.id = interface.id := ifaceName.trans name
    exact size.trans (mtuBound other member otherName mtu (by simp [observed]))
  | outbound =>
    obtain ⟨mtu, ⟨other, member, ifaceName, observed⟩, size, _⟩ := sendBound (Or.inr hook)
    have otherName : other.id = interface.id := ifaceName.trans name
    exact size.trans (mtuBound other member otherName mtu (by simp [observed]))

instance (routes : List DataPlaneForwarding.FibRoute) (route : DataPlaneForwarding.FibRoute) (packet : PacketPolicy.Packet) :
    Decidable (DataPlaneForwarding.SelectedFibRoute routes route packet) := by
  unfold DataPlaneForwarding.SelectedFibRoute DataPlaneForwarding.FibRoute.matches
  infer_instance

def OuterGrayForwardChecks (net : MscNetwork) (inventory : PacketProcessing.Inventory)
    (pairs : List InnerIpsecPair) (interface : Interface) (direction : Direction) : Prop :=
  ∀ record ∈ pairs, ∀ route ∈ inventory.configuration.ip.routes,
    (if direction = .inbound then inventory.ifaceName route.ingress = interface.id
      else inventory.ifaceName route.egress = interface.id) →
    route.ingress ∈ inventory.ifaces → route.egress ∈ inventory.ifaces →
    DataPlaneForwarding.SelectedFibRoute inventory.configuration.ip.routes route
      (addressPoint record.endpoints.sourceAddress record.endpoints.destinationAddress) →
    (direction = .inbound → net.reachableSource interface.id record.endpoints.sourceAddress) →
    ∀ choice ∈ authenticationChoices inventory.configuration route.ingress,
      AuthenticationChoiceValid net inventory route.ingress record.endpoints.sourceAddress
        record.endpoints.destinationAddress choice →
      ∀ form ∈ PacketPolicy.IpsecForm.all, ∀ policy ∈ net.policies,
        policy.interface = interface.id → policy.direction = direction → policy.hook = .forward →
        (form.mask record.endpoints.sourceAddress record.endpoints.destinationAddress
          (inventory.configuration.ip.interfaceName route.ingress)
          (inventory.configuration.ip.interfaceName route.egress) (choiceAuthentication choice)
          ((DataPlaneForwarding.lookupSpdPolicies (inventory.configuration.ip.egressPolicies route.egress)
            (addressPoint record.endpoints.sourceAddress record.endpoints.destinationAddress)).map
              DataPlaneForwarding.IpsecPolicy.id) (interface.mtu.getD 0)).IsPermittedByAclChain policy.rules

set_option synthInstance.maxSize 2048 in
instance (net : MscNetwork) (inventory : PacketProcessing.Inventory) (pairs : List InnerIpsecPair)
    (interface : Interface) (direction : Direction)
    [DecidablePred (net.reachableSource interface.id)]
    [DecidableRel inventory.configuration.physicalLink] :
    Decidable (OuterGrayForwardChecks net inventory pairs interface direction) := by
  unfold OuterGrayForwardChecks
  infer_instance

lemma eligible_outer_gray_ipsec_packet_is_allowed (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (processing : HeaderProcessing) (mode : inventory.configuration.headerProcessing = some processing)
    (bounds : HeaderBounds processing) (pairs : List InnerIpsecPair)
    (udp : net.udpBindings = []) (l2Tunnel : net.l2TunnelBindings = [])
    (mechanisms : ∀ tunnel ∈ net.tunnels, tunnel.layer = .inner → tunnel.protocol = .ipsec)
    (coverage : InnerIPsecAddressCoverage net pairs)
    (noApproved : ∀ component traffic, ¬ net.policyApproved component traffic)
    (noManagement : ∀ component traffic, ¬ net.grayManagementService component traffic)
    (separation : OuterLocalSeparation net pairs)
    (ipv4 : ∀ record ∈ pairs, 0 < record.endpoints.sourceAddress ∧
      record.endpoints.sourceAddress < 2^32 ∧ record.endpoints.destinationAddress < 2^32)
    (vpn : ∀ device ∈ net.devices, device.layer = some .outer →
      device.kind = .vpn ∧ net.dropIPv4Options device.id = true)
    (interface : Interface) (member : interface ∈ net.interfaces)
    (outer : net.IsLayer interface.device .outer) (gray : interface.zone = .gray)
    (routed : ∀ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface.id →
      DeriveDataPlaneFromDeviceRecords.RoutedIface inventory iface)
    (mtuBound : InterfaceMtuBound net interface (interface.mtu.getD 0))
    (direction : Direction) (checks : OuterGrayForwardChecks net inventory pairs interface direction)
    (hook : PacketProcessing.Hook) (traffic : Traffic)
    (eligible : net.PacketEligibleAt interface direction hook traffic)
    (restrictions : OuterGrayRestrictions net interface direction false traffic)
    (allowance : OuterPolicyAllowance net interface.device false traffic)
    (policy : InterfacePolicy) (policyMember : policy ∈ net.policies)
    (policyName : policy.interface = interface.id) (policyDirection : policy.direction = direction)
    (policyHook : policy.hook = hook) : policy.PermitsTraffic traffic := by
  obtain ⟨ipsec, record, recordMember, source, destination⟩ := outer_ipsec_allowance_has_record
    net pairs udp l2Tunnel mechanisms coverage noApproved noManagement interface.device traffic allowance
  obtain ⟨context, contextHook, supported, sizeEligible, ingressEligible⟩ :=
    routed_eligible_packet_has_native_context net inventory present interface routed direction hook traffic eligible
  have recordIPv4 := ipv4 record recordMember
  have sourceNonIPv6 : record.endpoints.sourceAddress ≠ 2^128 := by omega
  have forwardHook := recorded_inner_packet_uses_forward_hook net inventory present pairs separation
    interface member outer direction context traffic supported record recordMember
    (Nat.ne_of_gt recordIPv4.1) sourceNonIPv6 source destination
  have hookForward : hook = .forward := contextHook.symm.trans forwardHook
  have supportedForLater := supported
  obtain ⟨actual, actualPresent, _, _, _, location, raw, packetEq, packetSupported⟩ := supported
  have same : actual = inventory := actualPresent.symm.trans present
  clear actualPresent
  subst actual
  have sourceHeader : context.header.source = record.endpoints.sourceAddress := by
    rw [packetEq, context_packet_source] at source
    exact source
  have destinationHeader : context.header.destination = record.endpoints.destinationAddress := by
    rw [packetEq, context_packet_destination] at destination
    exact destination
  obtain ⟨route, routeMember, routeIngress, routeEgress, selected, choice, choiceMember,
    validChoice, authentication⟩ := eligible_forward_has_route_and_authentication net inventory present
      processing mode bounds noApproved interface direction context traffic forwardHook
      supportedForLater ingressEligible record.endpoints.sourceAddress record.endpoints.destinationAddress source destination
  have nativeIngress : route.ingress ∈ inventory.ifaces := routeIngress ▸ location.2.2.1
  have nativeEgress : route.egress ∈ inventory.ifaces := routeEgress ▸ location.2.1
  have nativeName : (if direction = .inbound then inventory.ifaceName route.ingress = interface.id
      else inventory.ifaceName route.egress = interface.id) := by
    have name := location.2.2.2.2.2
    rw [forwardHook] at name
    cases direction <;> simpa [routeIngress, routeEgress] using name
  have reachable : direction = .inbound →
      net.reachableSource interface.id record.endpoints.sourceAddress := by
    intro inbound
    simpa only [source] using restrictions.2.2.1 inbound
  have complete : context.raw.Complete traffic.packet := by
    simpa only [packetEq] using raw.1
  obtain ⟨form, formMember, formMatches⟩ := PacketPolicy.decoded_ipsec_has_form context.raw traffic.packet
    complete (by simpa only [source] using recordIPv4.2.1) ipsec
  have version : traffic.ipVersion = some 4 := by
    rw [packetSupported.1]
    change PacketIPVersion traffic.packet = some 4
    rcases ipsec with esp | ike | udpESP
    · simp [PacketIPVersion, esp, source, destination, recordIPv4.2.1, recordIPv4.2.2]
    · simp [PacketIPVersion, ike.1, source, destination, recordIPv4.2.1, recordIPv4.2.2]
    · simp [PacketIPVersion, udpESP.1, source, destination, recordIPv4.2.1, recordIPv4.2.2]
  obtain ⟨device, deviceMember, owner, layer⟩ := outer
  obtain ⟨kind, options⟩ := vpn device deviceMember layer
  have words : traffic.packet.ipv4Ihl = 5 :=
    (restrictions.1 device deviceMember owner).2.2.1 kind layer version options
  have size := eligible_forward_size_at_interface net inventory present interface direction context traffic
    forwardHook supportedForLater sizeEligible (interface.mtu.getD 0) mtuBound
  have covered := checks record recordMember route routeMember nativeName nativeIngress nativeEgress
    selected reachable choice choiceMember validChoice form formMember policy policyMember policyName
    policyDirection (policyHook.trans hookForward)
  have ingressName : traffic.packet.ingress = inventory.configuration.ip.interfaceName route.ingress := by
    rw [packetEq]
    simp [PacketProcessing.Context.Packet, forwardHook, policyHeader, routeIngress]
  have egressName : traffic.packet.egress = inventory.configuration.ip.interfaceName route.egress := by
    rw [packetEq]
    simp [PacketProcessing.Context.Packet, forwardHook, policyHeader, routeEgress]
  have inbound : choiceAuthentication choice = traffic.packet.matchedInboundPolicyIds := by
    rw [packetEq]
    simpa only [PacketProcessing.Context.Packet, forwardHook, policyHeader, DataPlaneForwarding.DataPlaneModel.aclPacket] using authentication.symm
  have outbound :
      ((DataPlaneForwarding.lookupSpdPolicies (inventory.configuration.ip.egressPolicies route.egress)
        (addressPoint record.endpoints.sourceAddress record.endpoints.destinationAddress)).map
          DataPlaneForwarding.IpsecPolicy.id) = traffic.packet.matchedOutboundPolicyIds := by
    rw [packetEq]
    simp only [PacketProcessing.Context.Packet, forwardHook, policyHeader, DataPlaneForwarding.DataPlaneModel.aclPacket, routeEgress]
    rw [selected_associations_depend_on_addresses _ context.header
      (addressPoint record.endpoints.sourceAddress record.endpoints.destinationAddress) sourceHeader destinationHeader]
  exact PacketPolicy.AclFlowSelector.covered_packets_are_allowed _ policy.rules covered policy.defaultVerdict traffic.packet
    (PacketPolicy.IpsecForm.mask_matches form _ _ _ _ _ _ _ traffic.packet formMatches source destination
      ingressName egressName words inbound outbound size)

end TDN.Requirements.Msc
