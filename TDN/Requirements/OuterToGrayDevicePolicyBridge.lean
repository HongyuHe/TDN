import TDN.Requirements.OuterToGrayIptablesPatterns

namespace TDN.Requirements.Msc
open Compliance DeriveEndpointInputOutputRules MultiProtocolForwarding

theorem outer_gray_ipsec_policy_from_native_checks (net : MscNetwork) (wellFormed : net.WellFormed)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (processing : HeaderProcessing) (mode : inventory.configuration.headerProcessing = some processing)
    (bounds : HeaderBounds processing) (pairs : List InnerIpsecPair)
    (addressChecked : addressRecordsChecked net = true)
    (coherent : net.ProcessingWellFormed) (udpCoherent : net.UDPBindingsWellFormed)
    (indices : policyIndicesChecked net = true)
    (bindings : ∀ record ∈ pairs, record.Bound net)
    (observations : IPsecObservationChecks net)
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
    (routed : ∀ interface ∈ net.interfaces, net.IsLayer interface.device .outer → interface.zone = .gray →
      ∀ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface.id →
        DeriveDataPlaneFromDeviceRecords.RoutedIface inventory iface)
    (rules : ∀ interface ∈ net.interfaces, net.IsLayer interface.device .outer → interface.zone = .gray →
      ∀ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface.id →
        ∀ policy ∈ net.policies, policy.interface = interface.id →
          policy.defaultVerdict = .deny ∧ ∀ rule ∈ policy.rules, rule.verdict = .allow →
            OuterGrayRuleChecks net interface (inventory.configuration.ip.interfaceName iface)
              policy.direction pairs rule)
    (mtus : ∀ interface ∈ net.interfaces, net.IsLayer interface.device .outer → interface.zone = .gray →
      InterfaceMtuBound net interface (interface.mtu.getD 0))
    (forward : ∀ interface ∈ net.interfaces, net.IsLayer interface.device .outer → interface.zone = .gray →
      ∀ direction, OuterGrayForwardChecks net inventory pairs interface direction) :
    outer_gray_interface_policy net.architecture false := by
  have address := address_inventory_from_checked_records net addressChecked
  refine ⟨wellFormed, address, coherent, udpCoherent, ?_⟩
  intro interface member _ outer gray
  have covered := policy_coverage_from_checked_indices net indices interface member
  refine ⟨covered, ?_, ?_⟩
  · intro direction traffic accepted
    exact admitted_outer_gray_packet_is_safe net inventory present interface pairs bindings address observations gray
      (routed interface member outer gray) (rules interface member outer gray) direction traffic accepted false
  · intro direction hook traffic eligible restrictions allowance
    obtain ⟨context, contextHook, supported, _⟩ := routed_eligible_packet_has_native_context
      net inventory present interface (routed interface member outer gray) direction hook traffic eligible
    obtain ⟨_, _, _, applies, _, _, _, _, packetSupported⟩ := supported
    rw [contextHook] at applies
    obtain ⟨policy, policyMember, name, policyDirection, policyHook, unique⟩ := covered direction hook applies
    refine ⟨packetSupported, eligible_packet_has_hook_context net interface direction hook traffic eligible, ?_⟩
    have notLink : hook ≠ .link := applies.2.1
    simp only [notLink, ↓reduceIte]
    refine ⟨policy, policyMember, name, policyDirection, policyHook, unique, ?_⟩
    exact eligible_outer_gray_ipsec_packet_is_allowed net inventory present processing mode bounds pairs udp l2Tunnel
      mechanisms coverage noApproved noManagement separation ipv4 vpn interface member outer gray
      (routed interface member outer gray) (mtus interface member outer gray) direction
      (forward interface member outer gray direction) hook traffic eligible restrictions allowance policy
      policyMember name policyDirection policyHook

end TDN.Requirements.Msc

namespace TDN.Requirements.Msc
open Compliance DeriveEndpointInputOutputRules

instance (net : MscNetwork) (component : String) (layer : EncryptionLayer) :
    Decidable (net.IsLayer component layer) := by
  unfold MscNetwork.IsLayer
  infer_instance

instance (record : InnerIpsecPair) (net : MscNetwork) [DecidableRel net.intendedPeer] :
    Decidable (record.Bound net) := by
  unfold InnerIpsecPair.Bound SameLevelComponents
  infer_instance

instance (net : MscNetwork) (pairs : List InnerIpsecPair) :
    Decidable (OuterLocalSeparation net pairs) := by
  unfold OuterLocalSeparation
  infer_instance

instance (net : MscNetwork) (interface : Interface) (rule : PacketPolicy.PacketAclRule) :
    Decidable (OuterGrayHeaderRule net interface rule) := by
  unfold OuterGrayHeaderRule
  infer_instance

instance (net : MscNetwork) (interface : Interface) (name : String) (direction : Direction)
    (pairs : List InnerIpsecPair) (rule : PacketPolicy.PacketAclRule)
    [DecidablePred (net.reachableSource interface.id)] :
    Decidable (OuterGrayRuleChecks net interface name direction pairs rule) := by
  unfold OuterGrayRuleChecks
  infer_instance

instance (inventory : PacketProcessing.Inventory) (iface : Nat)
    [DecidableRel inventory.configuration.bridge] :
    Decidable (DeriveDataPlaneFromDeviceRecords.RoutedIface inventory iface) := by
  unfold DeriveDataPlaneFromDeviceRecords.RoutedIface
  infer_instance

end TDN.Requirements.Msc
