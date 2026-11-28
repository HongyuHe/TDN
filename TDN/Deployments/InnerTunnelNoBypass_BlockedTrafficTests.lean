import TDN.Deployments.InnerTunnelNoBypass_IpsecSampleTrace
import TDN.Deployments.InnerTunnelNoBypass_Macsec

namespace TDN.Deployments.InnerTunnelNoBypass_Ipsec
open Compliance Requirements Requirements.Msc OuterToGray_DeviceModel MtuSizing_Records StandardDataPlaneBridge MultiProtocolForwarding LayeredFrame

set_option maxRecDepth 200000

def unauthenticatedGrayInput : MultiProtocolForwarding.TunnelForwardingState :=
  { deliveryPath.start with
    isInitialEntry := false, iface := 73, ingressIface := 69,
    datapathStage := .routed, authenticatedInboundPolicies := [] }

lemma unauthenticated_gray_input_denied :
    ¬ PacketPolicy.AclAllows (capturedConfiguration.ip.forwardRules 73)
      (capturedConfiguration.ip.forwardDefaultPolicy 73)
      (policyHeader { records.configuration with l3PacketBytes := fun body _ => IpsecFrameEncoding.networkLength body }
        unauthenticatedGrayInput deliveryPath.header) := by
  unfold PacketPolicy.AclAllows
  native_decide
theorem snapshot_rg029_ipsec_plaintext_gray_input_blocked (primitive : ESPWire.GCMPrimitive IpsecKeyMaterial) :
    ¬ ∃ after, (interpretedForwarding primitive).deviceDataPlane.AcceptedStep
      unauthenticatedGrayInput .forwardFilter after := by
  rintro ⟨after, accepted⟩
  cases_datapath accepted.1
  case forwardFilterDecision _ stage visible permission =>
    have permitted := permission
    have headerSame := Option.some.inj visible
    change deliveryPath.header = _ at headerSame
    subst headerSame
    exact unauthenticated_gray_input_denied permitted

def uninstalledAssociation : DataPlaneForwarding.InstalledSa :=
  { deliveryPath.association with spi := 0 }

def uninstalledGrayInput : MultiProtocolForwarding.TunnelForwardingState :=
  { deliveryPath.start with
    isInitialEntry := false, iface := 69, ingressIface := 69,
    frame := records.configuration.ipsecFrame 57 deliveryPath.start.frame
      (deliveryPath.policy.saTuple uninstalledAssociation), authenticatedInboundPolicies := [] }

lemma ingress_association_spi_nonzero :
    ∀ association ∈ capturedConfiguration.ip.ingressSAs 69, association.spi ≠ 0 := by native_decide

theorem snapshot_rg029_ipsec_uninstalled_spi_blocked (primitive : ESPWire.GCMPrimitive IpsecKeyMaterial) :
    ¬ ∃ after, (interpretedForwarding primitive).deviceDataPlane.AcceptedStep
      uninstalledGrayInput .decryptIPsec after := by
  rintro ⟨after, accepted⟩
  cases_datapath accepted.1
  case decryptIPsecDecision policy association body header stage encrypted visible permission tracking =>
    obtain ⟨configured, installed, bound, selected⟩ := permission
    have shape : uninstalledGrayInput.frame.body =
        .ipsec (deliveryPath.policy.saTuple uninstalledAssociation) deliveryPath.start.frame.body := rfl
    have same := (EncapStack.ipsec.inj (encrypted.symm.trans shape)).1
    have zero := congrArg DataPlaneForwarding.EspSaTuple.spi same
    change association.spi = 0 at zero
    exact ingress_association_spi_nonzero association installed zero

lemma invalid_observed_binding_disables_component (record : TunnelModeBinding) (invalid : ¬ record.Check) :
    record.component.isEspTunnelMode = false ∧ record.component.hasAssociatedIPTunnel = false := by
  simp [TunnelModeBinding.component, invalid]

def mismatchedModeBinding : TunnelModeBinding :=
  { tunnelModeBindings[0] with
    mode := "transport" }

def mismatchedEndpointBinding : TunnelModeBinding :=
  { tunnelModeBindings[0] with
    association := { tunnelModeBindings[0].association with sender := tunnelModeBindings[0].association.sender + 1 } }

def componentsWithObservedBinding (record : TunnelModeBinding) : List EncryptionComponentConfiguration :=
  components.map (fun component => if component.id = record.component.id then record.component else component)

lemma mismatched_mode_binding_is_rejected : ¬ mismatchedModeBinding.Check := by native_decide

lemma mismatched_endpoint_binding_is_rejected : ¬ mismatchedEndpointBinding.Check := by native_decide

theorem snapshot_rg029_observed_mode_mismatch_blocks_application (primitive : ESPWire.GCMPrimitive IpsecKeyMaterial) :
    ¬ inner_tunnel_no_bypass (interpretedDeployment primitive).architecture (interpretedForwarding primitive)
      (componentsWithObservedBinding mismatchedModeBinding) false false := by
  intro accepted
  have member : mismatchedModeBinding.component ∈ componentsWithObservedBinding mismatchedModeBinding := by
    change mismatchedModeBinding.component ∈ mismatchedModeBinding.component :: _
    exact List.mem_cons_self
  obtain ⟨_, _, _, parameters⟩ := accepted
  have enabled := (parameters mismatchedModeBinding.component member (Or.inl rfl)).1 rfl
  have disabled := (invalid_observed_binding_disables_component _ mismatched_mode_binding_is_rejected).1
  rw [disabled] at enabled
  cases enabled.1

theorem snapshot_rg029_observed_endpoint_mismatch_blocks_application (primitive : ESPWire.GCMPrimitive IpsecKeyMaterial) :
    ¬ inner_tunnel_no_bypass (interpretedDeployment primitive).architecture (interpretedForwarding primitive)
      (componentsWithObservedBinding mismatchedEndpointBinding) false false := by
  intro accepted
  have member : mismatchedEndpointBinding.component ∈ componentsWithObservedBinding mismatchedEndpointBinding := by
    change mismatchedEndpointBinding.component ∈ mismatchedEndpointBinding.component :: _
    exact List.mem_cons_self
  obtain ⟨_, _, _, parameters⟩ := accepted
  have enabled := (parameters mismatchedEndpointBinding.component member (Or.inl rfl)).1 rfl
  have disabled := (invalid_observed_binding_disables_component _ mismatched_endpoint_binding_is_rejected).1
  rw [disabled] at enabled
  cases enabled.1

end TDN.Deployments.InnerTunnelNoBypass_Ipsec

namespace TDN.Deployments.InnerTunnelNoBypass_Macsec
open Compliance Requirements Requirements.Msc

lemma outbound_mac_objective_has_unconfigured_component :
    ∃ component ∈ components, component.outboundMACPolicy = false := by
  native_decide
lemma inbound_mac_objective_has_unconfigured_component :
    ∃ component ∈ components, component.inboundMACPolicy = false := by
  native_decide
theorem snapshot_rg029_outbound_mac_objective_rejects_missing_policy :
    ¬ inner_tunnel_no_bypass deployment.architecture forwarding components true false := by
  intro accepted
  obtain ⟨component, member, disabled⟩ := outbound_mac_objective_has_unconfigured_component
  obtain ⟨_, _, _, parameters⟩ := accepted
  have enabled := (parameters component member (Or.inl rfl)).2.1 rfl
  rw [disabled] at enabled
  cases enabled

theorem snapshot_rg029_inbound_mac_objective_rejects_missing_policy :
    ¬ inner_tunnel_no_bypass deployment.architecture forwarding components false true := by
  intro accepted
  obtain ⟨component, member, disabled⟩ := inbound_mac_objective_has_unconfigured_component
  obtain ⟨_, _, _, parameters⟩ := accepted
  have enabled := (parameters component member (Or.inl rfl)).2.2 rfl
  rw [disabled] at enabled
  cases enabled

end TDN.Deployments.InnerTunnelNoBypass_Macsec
