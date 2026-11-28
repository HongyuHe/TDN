import TDN.Deployments.OuterTunnelNoBypass_Baseline
import TDN.Deployments.OuterTunnelNoBypass_Shared

namespace TDN.Deployments.OuterTunnelNoBypass_Baseline
open Compliance Requirements Requirements.Msc OuterToGray_DeviceModel MtuSizing_Records StandardDataPlaneBridge MultiProtocolForwarding LayeredFrame

set_option maxRecDepth 200000

def noOuterPolicyHeader : PacketPolicy.Packet :=
  { source := 0, destination := 0, protocol := "esp", ipv4Ihl := 5, ingress := "", egress := "",
    sourcePort := 0, destinationPort := 0, matchedInboundPolicyIds := [],
    matchedOutboundPolicyIds := [], connectionState := "new" }

def unauthenticatedBlackInput : MultiProtocolForwarding.TunnelForwardingState :=
  { iface := 106, ingressIface := 104, datapathStage := .routed,
    frame := { originDomain := 1, payload := 1, body := .datagram noOuterPolicyHeader },
    authenticatedInboundPolicies := [], conntrackState := "new" }

def noOuterPolicyOutput : MultiProtocolForwarding.TunnelForwardingState :=
  { unauthenticatedBlackInput with iface := 104, ingressIface := 106 }

lemma no_outer_policy_match :
    DataPlaneForwarding.lookupSpdPolicies (capturedConfiguration.ip.egressPolicies 104) noOuterPolicyHeader = [] := by native_decide

theorem snapshot_rg030_baseline_unauthenticated_black_input_blocked (primitive : ESPWire.GCMPrimitive IpsecKeyMaterial) :
    ¬ ∃ after, (interpretedForwarding primitive).deviceDataPlane.AcceptedStep
      unauthenticatedBlackInput .forwardFilter after := by
  rintro ⟨after, accepted⟩
  cases_datapath accepted.1
  case forwardFilterDecision _ stage visible permission =>
    have permitted := permission
    have same := Option.some.inj visible
    change noOuterPolicyHeader = _ at same
    subst same
    exact unauthenticated_external_ingress_across_cannot_forward (configuration primitive)
      unauthenticatedBlackInput noOuterPolicyHeader "black"
      (outer_forward_chain primitive _ (by change OuterOwner (capturedConfiguration.ip.owner 106); native_decide)) rfl rfl permitted

theorem snapshot_rg030_baseline_missing_outer_policy_blocked (primitive : ESPWire.GCMPrimitive IpsecKeyMaterial) :
    ¬ ∃ after, (interpretedForwarding primitive).deviceDataPlane.AcceptedStep
      noOuterPolicyOutput .forwardFilter after := by
  rintro ⟨after, accepted⟩
  cases_datapath accepted.1
  case forwardFilterDecision _ stage visible permission =>
    have permitted := permission
    have same := Option.some.inj visible
    change noOuterPolicyHeader = _ at same
    subst same
    exact (accepted_external_output_across_requires_policy (configuration primitive)
      noOuterPolicyOutput noOuterPolicyHeader "black"
      (outer_forward_chain primitive _ (by change OuterOwner (capturedConfiguration.ip.owner 104); native_decide)) rfl permitted) no_outer_policy_match

lemma component_without_outbound_policy :
    ∃ component ∈ components, component.outboundMACPolicy = false := by native_decide

lemma component_without_inbound_policy :
    ∃ component ∈ components, component.inboundMACPolicy = false := by native_decide

theorem snapshot_rg030_baseline_outbound_objective_rejects_missing_policy (primitive : ESPWire.GCMPrimitive IpsecKeyMaterial) :
    ¬ outer_tunnel_no_bypass (interpretedDeployment primitive).architecture (interpretedForwarding primitive) components true false := by
  intro accepted
  obtain ⟨component, member, disabled⟩ := component_without_outbound_policy
  obtain ⟨_, _, _, parameters, _⟩ := accepted
  have enabled := (parameters component member (Or.inl rfl)).2.1 rfl
  rw [disabled] at enabled
  cases enabled

theorem snapshot_rg030_baseline_inbound_objective_rejects_missing_policy (primitive : ESPWire.GCMPrimitive IpsecKeyMaterial) :
    ¬ outer_tunnel_no_bypass (interpretedDeployment primitive).architecture (interpretedForwarding primitive) components false true := by
  intro accepted
  obtain ⟨component, member, disabled⟩ := component_without_inbound_policy
  obtain ⟨_, _, _, parameters, _⟩ := accepted
  have enabled := (parameters component member (Or.inl rfl)).2.2 rfl
  rw [disabled] at enabled
  cases enabled

theorem snapshot_rg030_baseline_unprotected_gray_receive_unreachable (primitive : ESPWire.GCMPrimitive IpsecKeyMaterial) :
    ¬ ∃ start actions finish, (interpretedForwarding primitive).initial start ∧
      (interpretedForwarding primitive).lts.MTr start actions finish ∧
      .receive ⟨1,1⟩ (records.ifaceName 106) [] .protectedData ∈
        (interpretedForwarding primitive).history.Events ++ actions.flatMap (interpretedForwarding primitive).events := by
  rintro ⟨start, actions, finish, initial, run, received⟩
  have data : ¬ (interpretedForwarding primitive).GenuineControl ⟨1,1⟩ := by
    rintro ⟨component, protocol, impossible⟩
    cases impossible
  obtain ⟨_, _, _, _, grayReceives⟩ := snapshot_rg030_baseline_outer_tunnel_no_bypass primitive
  obtain ⟨tunnel, stored, inner, singleton⟩ :=
    grayReceives start actions finish initial run
      ⟨1,1⟩ (records.ifaceName 106) [] .protectedData received data records.interfaces[106]
      (by change records.interfaces[106] ∈ records.interfaces; native_decide) (Or.inl rfl)
      (by native_decide) (by native_decide) (by change OuterDevice records.interfaces[106].device; native_decide)
  cases singleton

end TDN.Deployments.OuterTunnelNoBypass_Baseline

namespace TDN.Deployments.OuterTunnelNoBypass_Shared
open Compliance Requirements Requirements.Msc OuterToGray_DeviceModel MtuSizing_Records StandardDataPlaneBridge MultiProtocolForwarding LayeredFrame

set_option maxRecDepth 200000

def noOuterPolicyHeader : PacketPolicy.Packet :=
  { source := 0, destination := 0, protocol := "esp", ipv4Ihl := 5, ingress := "", egress := "",
    sourcePort := 0, destinationPort := 0, matchedInboundPolicyIds := [],
    matchedOutboundPolicyIds := [], connectionState := "new" }

def unauthenticatedBlackInput : MultiProtocolForwarding.TunnelForwardingState :=
  { iface := 156, ingressIface := 154, datapathStage := .routed,
    frame := { originDomain := 1, payload := 1, body := .datagram noOuterPolicyHeader },
    authenticatedInboundPolicies := [], conntrackState := "new" }

def noOuterPolicyOutput : MultiProtocolForwarding.TunnelForwardingState :=
  { unauthenticatedBlackInput with iface := 154, ingressIface := 156 }

lemma no_outer_policy_match :
    DataPlaneForwarding.lookupSpdPolicies (capturedConfiguration.ip.egressPolicies 154) noOuterPolicyHeader = [] := by native_decide

theorem snapshot_rg030_shared_unauthenticated_black_input_blocked (primitive : ESPWire.GCMPrimitive IpsecKeyMaterial) :
    ¬ ∃ after, (interpretedForwarding primitive).deviceDataPlane.AcceptedStep
      unauthenticatedBlackInput .forwardFilter after := by
  rintro ⟨after, accepted⟩
  cases_datapath accepted.1
  case forwardFilterDecision _ stage visible permission =>
    have permitted := permission
    have same := Option.some.inj visible
    change noOuterPolicyHeader = _ at same
    subst same
    exact unauthenticated_external_ingress_across_cannot_forward (configuration primitive)
      unauthenticatedBlackInput noOuterPolicyHeader "black"
      (outer_forward_chain primitive _ (by change OuterOwner (capturedConfiguration.ip.owner 156); native_decide)) rfl rfl permitted

theorem snapshot_rg030_shared_missing_outer_policy_blocked (primitive : ESPWire.GCMPrimitive IpsecKeyMaterial) :
    ¬ ∃ after, (interpretedForwarding primitive).deviceDataPlane.AcceptedStep
      noOuterPolicyOutput .forwardFilter after := by
  rintro ⟨after, accepted⟩
  cases_datapath accepted.1
  case forwardFilterDecision _ stage visible permission =>
    have permitted := permission
    have same := Option.some.inj visible
    change noOuterPolicyHeader = _ at same
    subst same
    exact (accepted_external_output_across_requires_policy (configuration primitive)
      noOuterPolicyOutput noOuterPolicyHeader "black"
      (outer_forward_chain primitive _ (by change OuterOwner (capturedConfiguration.ip.owner 154); native_decide)) rfl permitted) no_outer_policy_match

lemma component_without_outbound_policy :
    ∃ component ∈ components, component.outboundMACPolicy = false := by native_decide

lemma component_without_inbound_policy :
    ∃ component ∈ components, component.inboundMACPolicy = false := by native_decide

theorem snapshot_rg030_shared_outbound_objective_rejects_missing_policy (primitive : ESPWire.GCMPrimitive IpsecKeyMaterial) :
    ¬ outer_tunnel_no_bypass (interpretedDeployment primitive).architecture (interpretedForwarding primitive) components true false := by
  intro accepted
  obtain ⟨component, member, disabled⟩ := component_without_outbound_policy
  obtain ⟨_, _, _, parameters, _⟩ := accepted
  have enabled := (parameters component member (Or.inl rfl)).2.1 rfl
  rw [disabled] at enabled
  cases enabled

theorem snapshot_rg030_shared_inbound_objective_rejects_missing_policy (primitive : ESPWire.GCMPrimitive IpsecKeyMaterial) :
    ¬ outer_tunnel_no_bypass (interpretedDeployment primitive).architecture (interpretedForwarding primitive) components false true := by
  intro accepted
  obtain ⟨component, member, disabled⟩ := component_without_inbound_policy
  obtain ⟨_, _, _, parameters, _⟩ := accepted
  have enabled := (parameters component member (Or.inl rfl)).2.2 rfl
  rw [disabled] at enabled
  cases enabled

theorem snapshot_rg030_shared_unprotected_gray_receive_unreachable (primitive : ESPWire.GCMPrimitive IpsecKeyMaterial) :
    ¬ ∃ start actions finish, (interpretedForwarding primitive).initial start ∧
      (interpretedForwarding primitive).lts.MTr start actions finish ∧
      .receive ⟨1,1⟩ (records.ifaceName 156) [] .protectedData ∈
        (interpretedForwarding primitive).history.Events ++ actions.flatMap (interpretedForwarding primitive).events := by
  rintro ⟨start, actions, finish, initial, run, received⟩
  have data : ¬ (interpretedForwarding primitive).GenuineControl ⟨1,1⟩ := by
    rintro ⟨component, protocol, impossible⟩
    cases impossible
  obtain ⟨_, _, _, _, grayReceives⟩ := snapshot_rg030_shared_outer_tunnel_no_bypass primitive
  obtain ⟨tunnel, stored, inner, singleton⟩ :=
    grayReceives start actions finish initial run
      ⟨1,1⟩ (records.ifaceName 156) [] .protectedData received data records.interfaces[156]
      (by change records.interfaces[156] ∈ records.interfaces; native_decide) (Or.inl rfl)
      (by native_decide) (by native_decide) (by change OuterDevice records.interfaces[156].device; native_decide)
  cases singleton

lemma invalid_observed_binding_disables_component (record : TunnelModeBinding) (invalid : ¬ record.Check) :
    record.component.isEspTunnelMode = false := by
  simp [TunnelModeBinding.component, invalid]

def mismatchedOuterModeBinding : TunnelModeBinding :=
  { outerModeBindings[0] with mode := "transport" }

def mismatchedOuterEndpointBinding : TunnelModeBinding :=
  { outerModeBindings[0] with
    association := { outerModeBindings[0].association with sender := outerModeBindings[0].association.sender + 1 } }

def componentsWithObservedBinding (record : TunnelModeBinding) : List EncryptionComponentConfiguration :=
  components.map (fun component => if component.id = record.component.id then record.component else component)

lemma mismatched_outer_mode_binding_is_rejected : ¬ mismatchedOuterModeBinding.Check := by native_decide

lemma mismatched_outer_endpoint_binding_is_rejected : ¬ mismatchedOuterEndpointBinding.Check := by native_decide

theorem snapshot_rg030_shared_mode_mismatch_blocks_application (primitive : ESPWire.GCMPrimitive IpsecKeyMaterial) :
    ¬ outer_tunnel_no_bypass (interpretedDeployment primitive).architecture (interpretedForwarding primitive)
      (componentsWithObservedBinding mismatchedOuterModeBinding) false false := by
  intro accepted
  have member : mismatchedOuterModeBinding.component ∈ componentsWithObservedBinding mismatchedOuterModeBinding := by
    change mismatchedOuterModeBinding.component ∈ mismatchedOuterModeBinding.component :: _
    exact List.mem_cons_self
  obtain ⟨_, _, _, parameters, _⟩ := accepted
  have enabled := (parameters mismatchedOuterModeBinding.component member (Or.inl rfl)).1 rfl
  have disabled := invalid_observed_binding_disables_component _ mismatched_outer_mode_binding_is_rejected
  rw [disabled] at enabled
  cases enabled

theorem snapshot_rg030_shared_endpoint_mismatch_blocks_application (primitive : ESPWire.GCMPrimitive IpsecKeyMaterial) :
    ¬ outer_tunnel_no_bypass (interpretedDeployment primitive).architecture (interpretedForwarding primitive)
      (componentsWithObservedBinding mismatchedOuterEndpointBinding) false false := by
  intro accepted
  have member : mismatchedOuterEndpointBinding.component ∈ componentsWithObservedBinding mismatchedOuterEndpointBinding := by
    change mismatchedOuterEndpointBinding.component ∈ mismatchedOuterEndpointBinding.component :: _
    exact List.mem_cons_self
  obtain ⟨_, _, _, parameters, _⟩ := accepted
  have enabled := (parameters mismatchedOuterEndpointBinding.component member (Or.inl rfl)).1 rfl
  have disabled := invalid_observed_binding_disables_component _ mismatched_outer_endpoint_binding_is_rejected
  rw [disabled] at enabled
  cases enabled

lemma gray_receive_test_tunnels_are_inner :
    records.tunnels[0].layer = .inner ∧ records.tunnels[2].layer = .inner ∧
    records.tunnels[0].id ≠ records.tunnels[2].id := by native_decide

theorem snapshot_rg030_shared_multiple_inner_layers_receive_unreachable (primitive : ESPWire.GCMPrimitive IpsecKeyMaterial) :
    ¬ ∃ start actions finish, (interpretedForwarding primitive).initial start ∧
      (interpretedForwarding primitive).lts.MTr start actions finish ∧
      .receive ⟨1,1⟩ (records.ifaceName 156) [records.tunnels[0].id, records.tunnels[2].id] .protectedData ∈
        (interpretedForwarding primitive).history.Events ++ actions.flatMap (interpretedForwarding primitive).events := by
  rintro ⟨start, actions, finish, initial, run, received⟩
  have data : ¬ (interpretedForwarding primitive).GenuineControl ⟨1,1⟩ := by
    rintro ⟨component, protocol, impossible⟩
    cases impossible
  obtain ⟨_, _, _, _, grayReceives⟩ := snapshot_rg030_shared_outer_tunnel_no_bypass primitive
  obtain ⟨tunnel, stored, inner, singleton⟩ :=
    grayReceives start actions finish initial run
      ⟨1,1⟩ (records.ifaceName 156) [records.tunnels[0].id, records.tunnels[2].id] .protectedData received data records.interfaces[156]
      (by change records.interfaces[156] ∈ records.interfaces; native_decide) (Or.inl rfl)
      (by native_decide) (by native_decide) (by change OuterDevice records.interfaces[156].device; native_decide)
  have lengths := congrArg List.length singleton
  simp at lengths

end TDN.Deployments.OuterTunnelNoBypass_Shared
