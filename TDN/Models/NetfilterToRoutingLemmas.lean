import TDN.Models.RawPacketDecodeAndHooks
import TDN.Models.MultiProtocolHeaderInvariants

namespace TDN.MultiProtocolForwarding

lemma ingress_has_native_ifaces {configuration : TunnelForwardingModel} {before after : TunnelForwardingState}
    (ingress : PacketProcessing.Ingress configuration before after) :
    after.iface = before.iface ∧ after.ingressIface = before.iface ∧ after.datapathStage = .ingress := by
  rcases ingress with received | decrypted
  · cases_datapath received
    exact ⟨rfl, rfl, rfl⟩
  · cases_datapath decrypted
    exact ⟨rfl, rfl, rfl⟩

lemma route_from_ingress_preserves_local_state {configuration : TunnelForwardingModel} {before after : TunnelForwardingState}
    (datapathStage : before.datapathStage = .ingress) (step : DeviceDatapath.Step configuration before .route after) :
    after.frame.body = before.frame.body ∧ after.ingressIface = before.ingressIface ∧
      after.authenticatedInboundPolicies = before.authenticatedInboundPolicies ∧ after.datapathStage = .routed := by
  cases_datapath step
  case routeDecision =>
    refine ⟨?_, rfl, rfl, rfl⟩
    simp only [TunnelForwardingModel.forwardedFrame]
    split
    · rfl
    · exact LayeredFrame.TunnelFrame.forwarded_body _
  case routeLocalOutputDecision _ route impossible _ _ => simp [impossible] at datapathStage
  case routeOuterPacketDecision _ route impossible _ _ => simp [impossible] at datapathStage

lemma association_matches_depends_on_addresses (association : DataPlaneForwarding.IpsecPolicy)
    (first second : PacketPolicy.Packet)
    (source : first.source = second.source) (destination : first.destination = second.destination) :
    association.matches first = association.matches second := by
  simp only [DataPlaneForwarding.IpsecPolicy.matches, source, destination]

lemma selected_associations_depend_on_addresses (associations : List DataPlaneForwarding.IpsecPolicy)
    (first second : PacketPolicy.Packet)
    (source : first.source = second.source) (destination : first.destination = second.destination) :
    DataPlaneForwarding.lookupSpdPolicies associations first = DataPlaneForwarding.lookupSpdPolicies associations second := by
  unfold DataPlaneForwarding.lookupSpdPolicies
  simp only [association_matches_depends_on_addresses _ first second source destination]

lemma selected_route_depends_on_destination (routes : List DataPlaneForwarding.FibRoute)
    (route : DataPlaneForwarding.FibRoute) (first second : PacketPolicy.Packet)
    (destination : first.destination = second.destination) :
    DataPlaneForwarding.SelectedFibRoute routes route first ↔ DataPlaneForwarding.SelectedFibRoute routes route second := by
  simp only [DataPlaneForwarding.SelectedFibRoute, DataPlaneForwarding.FibRoute.matches, destination]

def addressPoint (source destination : Nat) : PacketPolicy.Packet :=
  { source := source, destination := destination, protocol := "esp", ingress := "", egress := "",
    sourcePort := 0, destinationPort := 0, ipv4Ihl := 5,
    matchedInboundPolicyIds := [], matchedOutboundPolicyIds := [], connectionState := "" }

lemma decrypted_route_has_authentication {configuration : TunnelForwardingModel} {entry entered final : TunnelForwardingState}
    (decrypted : DeviceDatapath.Step configuration entry .decryptIPsec entered)
    (routed : DeviceDatapath.Step configuration entered .route final) : final.authenticatedInboundPolicies ≠ [] := by
  cases_datapath decrypted
  have preserved := route_from_ingress_preserves_local_state rfl routed
  rw [preserved.2.2.1]
  simp

lemma ingress_route_authentication {configuration : TunnelForwardingModel} (processing : HeaderProcessing)
    (mode : configuration.headerProcessing = some processing) (bounds : HeaderBounds processing)
    {entry entered final : TunnelForwardingState} {header : PacketPolicy.Packet}
    (coherent : entry.frame.HeadersWellFormed)
    (ingress : PacketProcessing.Ingress configuration entry entered)
    (routed : DeviceDatapath.Step configuration entered .route final)
    (visible : final.frame.visibleHeader = some header) :
    final.ingressIface = entry.iface ∧
      (final.authenticatedInboundPolicies = [] ∨ ∃ policy ∈ configuration.ip.ingressPolicies entry.iface,
        policy.matches header = true ∧ final.authenticatedInboundPolicies = [policy.id]) := by
  have ingressIfaces := ingress_has_native_ifaces ingress
  have preserved := route_from_ingress_preserves_local_state ingressIfaces.2.2 routed
  refine ⟨preserved.2.1.trans ingressIfaces.2.1, ?_⟩
  rcases ingress with received | decrypted
  · cases_datapath received
    exact Or.inl preserved.2.2.1
  · have original := decrypted
    cases_datapath decrypted
    case decryptIPsecDecision policy association body nominal datapathStage encrypted bodyVisible permission tracking =>
      obtain ⟨configured, installed, bound, selected⟩ := permission
      have enteredCoherent := step_preserves_headers processing mode bounds
        original coherent
      have finalCoherent := step_preserves_headers processing mode bounds routed enteredCoherent
      obtain ⟨actualNominal, finalBodyVisible, identity⟩ :=
        LayeredFrame.TunnelFrame.well_formed_visible finalCoherent header visible
      have finalBody : final.frame.body = body := by
        simpa only [TunnelForwardingModel.restoredFrame, mode, LayeredFrame.TunnelFrame.popHeader] using preserved.1
      have sameNominal : actualNominal = nominal := by
        rw [finalBody, bodyVisible] at finalBodyVisible
        exact Option.some.inj finalBodyVisible.symm
      subst actualNominal
      have source : header.source = nominal.source := by
        simpa only using congrArg (fun packet : PacketPolicy.Packet => packet.source) identity.1
      have destination : header.destination = nominal.destination := by
        simpa only using congrArg (fun packet : PacketPolicy.Packet => packet.destination) identity.1
      exact Or.inr ⟨policy, configured,
        (association_matches_depends_on_addresses policy header nominal source destination).trans selected,
        preserved.2.2.1⟩

end TDN.MultiProtocolForwarding
