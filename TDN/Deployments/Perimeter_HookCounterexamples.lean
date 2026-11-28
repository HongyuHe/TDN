import TDN.Deployments.DeviceCheckDefaults
import TDN.Import.CompiledDecide
import TDN.Deployments.OuterToGray_BaselineChecks

set_option synthInstance.maxSize 16384

namespace TDN.Deployments.Perimeter_HookCounterexamples
open Compliance Requirements Requirements.Msc OuterToGray_DeviceModel

set_option maxRecDepth 1000000

load_network_records innerInterface : Interface from "../../data/evidence/continuation/Perimeter_HookCounterexamples.json" ["innerInterface"]
load_network_records innerDevice : Device from "../../data/evidence/continuation/Perimeter_HookCounterexamples.json" ["innerDevice"]
load_network_records innerIface : Nat from "../../data/evidence/continuation/Perimeter_HookCounterexamples.json" ["innerIface"]
load_network_records innerPacket : PacketPolicy.Packet from "../../data/evidence/continuation/Perimeter_HookCounterexamples.json" ["innerPacket"]
load_network_records innerPolicy : InterfacePolicy from "../../data/evidence/continuation/Perimeter_HookCounterexamples.json" ["innerPolicy"]
load_network_records outerInterface : Interface from "../../data/evidence/continuation/Perimeter_HookCounterexamples.json" ["outerInterface"]
load_network_records outerDevice : Device from "../../data/evidence/continuation/Perimeter_HookCounterexamples.json" ["outerDevice"]
load_network_records outerIface : Nat from "../../data/evidence/continuation/Perimeter_HookCounterexamples.json" ["outerIface"]
load_network_records outerPacket : PacketPolicy.Packet from "../../data/evidence/continuation/Perimeter_HookCounterexamples.json" ["outerPacket"]
load_network_records outerPolicy : InterfacePolicy from "../../data/evidence/continuation/Perimeter_HookCounterexamples.json" ["outerPolicy"]

load_network_records wrongPortPacket : PacketPolicy.Packet from "../../data/evidence/continuation/Perimeter_HookCounterexamples.json" ["wrongPortPacket"]

def records := OuterToGray_Baseline.records

lemma inner_plaintext_is_raw_forward_admitted :
    Filter.evaluate (innerPolicy.rules.map PacketPolicy.PacketAclRule.toFilter)
      innerPolicy.defaultVerdict innerPacket = .allow := by
  native_decide

lemma inner_plaintext_is_supported (base : MscNetwork) :
    (records.deployment base).Supported ((records.deployment base).Observe innerPacket) := by
  refine ⟨rfl, ?_⟩
  intro _ established
  exact False.elim ((by native_decide : ("new" : String) ≠ "established") established)

lemma inner_plaintext_has_actual_gray_outbound_context (base : MscNetwork) :
    (records.deployment base).HookContext innerInterface.id .outbound .forward innerPacket := by
  refine ⟨records.inventory, rfl, innerIface, ?_, rfl, innerInterface, ?_, rfl, rfl, ?_⟩
  · native_decide
  · close_check_with emptyDeploymentForChecks; native_decide
  · exact ⟨Or.inr (Or.inr (Or.inl rfl)), rfl⟩

lemma inner_plaintext_is_accepted_at_gray_forward_hook (base : MscNetwork) :
    (records.deployment base).PermitsAtHook innerInterface.id .outbound .forward
      ((records.deployment base).Observe innerPacket) := by
  refine ⟨inner_plaintext_is_supported base,
    inner_plaintext_has_actual_gray_outbound_context base, ?_⟩
  refine ⟨innerPolicy, ?_, rfl, rfl, rfl, ?_, inner_plaintext_is_raw_forward_admitted⟩
  · close_check_with emptyDeploymentForChecks; native_decide
  · close_check_with emptyDeploymentForChecks; native_decide

lemma inner_plaintext_is_not_permitted_boundary_tunnel (base : MscNetwork) :
    ¬ (records.deployment base).PermittedTunnelTraffic
      ((records.deployment base).Observe innerPacket) := by
  have protocol : ¬ IPsecProtocol ((records.deployment base).Observe innerPacket) := by
    change ¬ (innerPacket.protocol = "esp" ∨ PacketIKE innerPacket ∨ PacketUDPESP innerPacket)
    native_decide
  have mka : ¬ PacketMKA innerPacket := by native_decide
  have macsec : ¬ PacketMACsec innerPacket := by native_decide
  rintro (((ip | udp) | linkMKA | linkMACsec) | ⟨source, destination, binding, member, _⟩)
  · exact protocol ip
  · rcases udp with ⟨binding, member, _⟩ | ⟨binding, member, _⟩ | ⟨binding, member, _⟩
    all_goals cases member
  · exact mka linkMKA
  · exact macsec linkMACsec
  · cases member

lemma outer_pre_encryption_is_raw_forward_admitted :
    Filter.evaluate (outerPolicy.rules.map PacketPolicy.PacketAclRule.toFilter)
      outerPolicy.defaultVerdict outerPacket = .allow := by
  native_decide

lemma outer_pre_encryption_is_supported (base : MscNetwork) :
    (records.deployment base).Supported ((records.deployment base).Observe outerPacket) := by
  refine ⟨rfl, ?_⟩
  intro _ established
  exact False.elim ((by native_decide : ("new" : String) ≠ "established") established)

lemma outer_pre_encryption_has_actual_black_outbound_context (base : MscNetwork) :
    (records.deployment base).HookContext outerInterface.id .outbound .forward outerPacket := by
  refine ⟨records.inventory, rfl, outerIface, ?_, rfl, outerInterface, ?_, rfl, rfl, ?_⟩
  · native_decide
  · close_check_with emptyDeploymentForChecks; native_decide
  · exact ⟨Or.inr (Or.inr (Or.inl rfl)), rfl⟩

lemma outer_pre_encryption_is_accepted_at_black_forward_hook (base : MscNetwork) :
    (records.deployment base).PermitsAtHook outerInterface.id .outbound .forward
      ((records.deployment base).Observe outerPacket) := by
  refine ⟨outer_pre_encryption_is_supported base,
    outer_pre_encryption_has_actual_black_outbound_context base, ?_⟩
  refine ⟨outerPolicy, ?_, rfl, rfl, rfl, ?_, outer_pre_encryption_is_raw_forward_admitted⟩
  · close_check_with emptyDeploymentForChecks; native_decide
  · close_check_with emptyDeploymentForChecks; native_decide

lemma outer_pre_encryption_destination_is_inner (base : MscNetwork) :
    ((records.deployment base).Observe outerPacket).destinationDevice = some "V31B_I_B1" := by
  rfl

lemma outer_pre_encryption_destination_is_not_intended_outer_peer (base : MscNetwork) :
    ¬ (records.deployment base).IntendedPacketPeerAt outerInterface.id outerDevice.id
      ((records.deployment base).Observe outerPacket) := by
  rintro (peer | mka)
  · rcases peer with ⟨destination, assigned, intended⟩ | ⟨binding, member, _⟩
    · have same : destination = "V31B_I_B1" :=
        Option.some.inj (assigned.symm.trans (outer_pre_encryption_destination_is_inner base))
      subst destination
      exact (show ¬ (records.deployment base).intendedPeer outerDevice.id "V31B_I_B1" from
        by close_check_with emptyDeploymentForChecks; native_decide) intended
    · cases member
  · obtain ⟨endpoint, member, _⟩ := mka
    cases member

def prior_msc_boundary_interface_filtering (net : MscNetwork) (outerFirewallRequired : Bool)
    (firewallInternal : String → Bool) (localOuter : String → String) : Prop :=
  net.AddressInventoryWellFormed ∧ net.ProcessingWellFormed ∧ net.UDPBindingsWellFormed ∧
  ∀ interface ∈ net.interfaces, ∀ device ∈ net.devices, interface.device = device.id →
    ((device.layer = some .outer ∧ interface.zone = .black) ∨
      (device.layer = some .inner ∧ interface.zone = .gray) ∨
      (device.layer = some .inner ∧ interface.zone = .red) ∨
      (device.kind = .outerFirewall ∧ outerFirewallRequired = true)) →
    net.PolicyCoverage interface ∧ ∀ direction traffic, net.PermitsOnInterface interface.id direction traffic →
      (device.layer = some .outer → interface.zone = .black →
        ((device.kind = .vpn → net.IPsecTraffic traffic ∨
          ApprovedControl net device.id traffic) ∧
        (device.kind = .macsec → PacketMACsec traffic.packet ∨
          ApprovedControl net device.id traffic) ∧
        (direction = .outbound → net.IntendedPacketPeerAt interface.id device.id traffic))) ∧
      (device.layer = some .inner → interface.zone = .gray →
        net.PermittedTunnelTraffic traffic ∨ AOApprovedControl net device.id traffic) ∧
      (device.layer = some .inner → interface.zone = .red →
        net.redService device.id traffic.packet.source traffic.packet.sourcePort ∨
        net.redService device.id traffic.packet.destination traffic.packet.destinationPort) ∧
      (device.kind = .outerFirewall → outerFirewallRequired = true →
        (net.PermittedTunnelTraffic traffic ∨ ApprovedControl net device.id traffic) ∧
        (direction = .inbound → ¬ ApprovedControl net device.id traffic →
          if firewallInternal interface.id then
            LocalOuterAddress net device.id (localOuter device.id) traffic.packet.source
          else LocalOuterAddress net device.id (localOuter device.id) traffic.packet.destination))


theorem prior_boundary_spec_rejects_the_valid_pre_encryption_hook
    (base : MscNetwork) (required : Bool) (internal : String → Bool)
    (localOuter : String → String) :
    ¬ prior_msc_boundary_interface_filtering (records.deployment base) required internal localOuter := by
  intro complete
  have statement := complete.2.2.2 innerInterface
    (by close_check_with emptyDeploymentForChecks; native_decide) innerDevice
    (by close_check_with emptyDeploymentForChecks; native_decide) rfl
    (Or.inr (Or.inl ⟨rfl, rfl⟩))
  have allowed := (statement.2 .outbound ((records.deployment base).Observe innerPacket)
    ⟨.forward, inner_plaintext_is_accepted_at_gray_forward_hook base⟩).2.1 rfl rfl
  rcases allowed with tunnel | approved
  · exact inner_plaintext_is_not_permitted_boundary_tunnel base tunnel
  · exact approved.1.2

lemma wrong_service_port_is_raw_forward_admitted :
    Filter.evaluate (innerPolicy.rules.map PacketPolicy.PacketAclRule.toFilter)
      innerPolicy.defaultVerdict wrongPortPacket = .allow := by
  native_decide

lemma wrong_service_port_has_actual_selected_reqid :
    wrongPortPacket.matchedOutboundPolicyIds =
      (DataPlaneForwarding.lookupSpdPolicies (records.configuration.ip.egressPolicies innerIface)
        wrongPortPacket).map DataPlaneForwarding.IpsecPolicy.id := by
  native_decide

lemma wrong_service_port_is_supported (base : MscNetwork) :
    (records.deployment base).Supported ((records.deployment base).Observe wrongPortPacket) := by
  refine ⟨rfl, ?_⟩
  intro _ established
  exact False.elim ((by native_decide : ("new" : String) ≠ "established") established)

lemma wrong_service_port_has_actual_gray_outbound_context (base : MscNetwork) :
    (records.deployment base).HookContext innerInterface.id .outbound .forward wrongPortPacket := by
  refine ⟨records.inventory, rfl, innerIface, ?_, rfl, innerInterface, ?_, rfl, rfl, ?_⟩
  · native_decide
  · close_check_with emptyDeploymentForChecks; native_decide
  · exact ⟨Or.inr (Or.inr (Or.inl rfl)), rfl⟩

lemma wrong_service_port_is_accepted_at_gray_forward_hook (base : MscNetwork) :
    (records.deployment base).PermitsAtHook innerInterface.id .outbound .forward
      ((records.deployment base).Observe wrongPortPacket) := by
  refine ⟨wrong_service_port_is_supported base,
    wrong_service_port_has_actual_gray_outbound_context base, ?_⟩
  refine ⟨innerPolicy, ?_, rfl, rfl, rfl, ?_, wrong_service_port_is_raw_forward_admitted⟩
  · close_check_with emptyDeploymentForChecks; native_decide
  · close_check_with emptyDeploymentForChecks; native_decide

end TDN.Deployments.Perimeter_HookCounterexamples
