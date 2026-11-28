import TDN.Requirements.GrayFirewallIptablesPatterns

namespace TDN.Requirements.Msc
open Compliance DeriveEndpointInputOutputRules

theorem gray_firewall_allowlist_from_native_ipsec_checks (net : MscNetwork) (wellFormed : net.WellFormed)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (processing : MultiProtocolForwarding.HeaderProcessing)
    (mode : inventory.configuration.headerProcessing = some processing)
    (bounds : MultiProtocolForwarding.HeaderBounds processing) (pairs : List InnerIpsecPair)
    (addressChecked : addressRecordsChecked net = true)
    (coherent : net.ProcessingWellFormed) (udpCoherent : net.UDPBindingsWellFormed)
    (indices : policyIndicesChecked net = true)
    (bindings : ∀ record ∈ pairs, record.Bound net)
    (identifiers : ∀ first ∈ net.devices, ∀ second ∈ net.devices, first.id = second.id → first = second)
    (observations : GrayIPsecObservationChecks net) (revocation : GrayRevocationServiceAbsent net)
    (udp : net.udpBindings = []) (l2Tunnel : net.l2TunnelBindings = [])
    (mechanisms : ∀ tunnel ∈ net.tunnels, tunnel.layer = .inner → tunnel.protocol = .ipsec)
    (coverage : InnerIPsecAddressCoverage net pairs)
    (unique : DeviceNamesUniqueByComponent inventory)
    (ipv4 : ∀ record ∈ pairs, 0 < record.endpoints.sourceAddress ∧
      record.endpoints.sourceAddress < 2^32 ∧ record.endpoints.destinationAddress < 2^32)
    (roles : ∀ interface ∈ net.interfaces, net.IsDevice interface.device .grayFirewall →
      ∀ device ∈ net.devices, device.id = interface.device →
        device.kind = .grayFirewall ∧ device.layer = none)
    (noApproved : ∀ interface ∈ net.interfaces, net.IsDevice interface.device .grayFirewall →
      ∀ traffic, ¬ net.policyApproved interface.device traffic)
    (noManagement : ∀ interface ∈ net.interfaces, net.IsDevice interface.device .grayFirewall →
      ∀ traffic, ¬ net.grayManagementService interface.device traffic)
    (noInbound : ∀ interface ∈ net.interfaces, net.IsDevice interface.device .grayFirewall →
      ∀ iface ∈ inventory.ifaces,
        inventory.componentName (inventory.configuration.ip.owner iface) = interface.device →
        inventory.configuration.ip.ingressPolicies iface = [])
    (separation : ∀ interface ∈ net.interfaces, net.IsDevice interface.device .grayFirewall →
      PeerEndpointSeparation net pairs interface)
    (routed : ∀ interface ∈ net.interfaces, net.IsDevice interface.device .grayFirewall →
      ∀ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface.id →
        DeriveDataPlaneFromDeviceRecords.RoutedIface inventory iface)
    (rules : ∀ interface ∈ net.interfaces, net.IsDevice interface.device .grayFirewall →
      ∀ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface.id →
        ∀ policy ∈ net.policies, policy.interface = interface.id →
          policy.defaultVerdict = .deny ∧ ∀ rule ∈ policy.rules, rule.verdict = .allow →
            GrayIPsecRuleChecks net interface (inventory.configuration.ip.interfaceName iface)
              policy.direction pairs rule)
    (mtus : ∀ interface ∈ net.interfaces, net.IsDevice interface.device .grayFirewall →
      InterfaceMtuBound net interface (interface.mtu.getD 0))
    (forward : ∀ interface ∈ net.interfaces, net.IsDevice interface.device .grayFirewall →
      ∀ direction, GrayForwardChecks net inventory pairs interface direction)
    (required : Bool) : gray_firewall_allowlist net.architecture required := by
  unfold gray_firewall_allowlist
  refine ⟨wellFormed, ?_⟩
  have address := address_inventory_from_checked_records net addressChecked
  have safe (interface : Interface) (member : interface ∈ net.interfaces)
      (role : net.IsDevice interface.device .grayFirewall) (direction : Direction) (traffic : Traffic)
      (accepted : net.PermitsOnInterface interface.id direction traffic) :
      GrayFirewallRestrictions net interface direction traffic ∧ GrayPolicyAllowance net interface traffic :=
    admitted_gray_firewall_ipsec_packet_is_safe net inventory present interface pairs bindings identifiers
      (roles interface member role) l2Tunnel address observations (routed interface member role)
      (rules interface member role) direction traffic accepted
  refine ⟨address, ?_, ?_⟩
  · intro _
    refine ⟨coherent, udpCoherent, ?_⟩
    intro interface member _ role
    have covered := policy_coverage_from_checked_indices net indices interface member
    refine ⟨covered, safe interface member role, ?_⟩
    intro direction hook traffic eligible permission _ allowance
    obtain ⟨context, contextHook, supported, _⟩ := routed_eligible_packet_has_native_context
      net inventory present interface (routed interface member role) direction hook traffic eligible
    obtain ⟨_, _, _, applies, _, _, _, _, packetSupported⟩ := supported
    rw [contextHook] at applies
    obtain ⟨policy, policyMember, name, policyDirection, policyHook, only⟩ := covered direction hook applies
    refine ⟨packetSupported, eligible_packet_has_hook_context net interface direction hook traffic eligible, ?_⟩
    have notLink : hook ≠ .link := applies.2.1
    simp only [notLink, ↓reduceIte]
    refine ⟨policy, policyMember, name, policyDirection, policyHook, only, ?_⟩
    exact eligible_gray_ipsec_packet_is_allowed net inventory present processing mode bounds pairs udp l2Tunnel
      mechanisms coverage revocation unique interface (separation interface member role) ipv4
      (noApproved interface member role) (noManagement interface member role) (noInbound interface member role)
      (routed interface member role) (mtus interface member role) direction
      (forward interface member role direction) hook traffic eligible permission allowance policy policyMember
      name policyDirection policyHook
  · intro interface member _ role direction traffic different accepted
    have restrictions := (safe interface member role direction traffic accepted).1
    exact restrictions.2.2.2.2.2 different

end TDN.Requirements.Msc
