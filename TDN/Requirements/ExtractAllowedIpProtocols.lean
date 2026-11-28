import TDN.Requirements.PerimeterInterfaceSlice
import TDN.Requirements.OuterToGrayInterfaceAllowlist

namespace TDN.Requirements.Msc
open Compliance MultiProtocolForwarding

lemma ipsec_packet_at_native_policy_header (configuration : TunnelForwardingModel) (state : MultiProtocolForwarding.TunnelForwardingState)
    (header : PacketPolicy.Packet) :
    IPsecPacket (policyHeader configuration state header) ↔ IPsecPacket header := by
  rfl

lemma ipsec_packet_at_boundary_header (configuration : TunnelForwardingModel) (iface : Nat)
    (outbound : Bool) (header : PacketPolicy.Packet) :
    IPsecPacket (BoundaryPacket configuration iface outbound header) ↔ IPsecPacket header := by
  rfl

lemma ipsec_packet_at_context_header (configuration : TunnelForwardingModel) (context : PacketProcessing.Context) :
    IPsecPacket (context.Packet configuration) ↔ IPsecPacket context.header := by
  cases hook : context.hook <;> simp only [PacketProcessing.Context.Packet, hook] <;> rfl

lemma ipsec_packet_under_header_identity (actual nominal : PacketPolicy.Packet)
    (identity : LayeredFrame.HeaderIdentity actual nominal) :
    IPsecPacket actual ↔ IPsecPacket nominal := by
  have same := congrArg IPsecPacket identity.1
  exact Iff.of_eq same

lemma boundary_filter_preserves_frame_and_iface (configuration : TunnelForwardingModel)
    (context : PacketProcessing.Context) (filtered : MultiProtocolForwarding.TunnelForwardingState)
    (step : BoundaryFilterStep configuration context filtered) :
    filtered.frame = context.state.frame ∧ filtered.iface = context.state.iface ∧
      filtered.datapathStage = .filtered := by
  rcases step with ⟨_, forward⟩ | ⟨_, output⟩
  · cases_datapath forward
    exact ⟨rfl, rfl, rfl⟩
  · cases_datapath output
    exact ⟨rfl, rfl, rfl⟩

lemma boundary_filter_preserves_outbound_annotation (configuration : TunnelForwardingModel)
    (context : PacketProcessing.Context) (filtered : MultiProtocolForwarding.TunnelForwardingState)
    (step : BoundaryFilterStep configuration context filtered) (requestId : Nat)
    (required : requestId ∈ (context.Packet configuration).matchedOutboundPolicyIds) :
    requestId ∈ (policyHeader configuration filtered context.header).matchedOutboundPolicyIds := by
  have same := (boundary_filter_preserves_frame_and_iface configuration context filtered step).2.1
  rcases step with ⟨hook, _⟩ | ⟨hook, _⟩
  · simpa only [PacketProcessing.Context.Packet, hook, policyHeader, DataPlaneForwarding.DataPlaneModel.aclPacket, same] using required
  · simpa only [PacketProcessing.Context.Packet, hook, policyHeader, DataPlaneForwarding.DataPlaneModel.aclPacket, same] using required

lemma configured_ipsec_suffix_has_ipsec_boundary_header (configuration : TunnelForwardingModel)
    {filtered encrypted ready : MultiProtocolForwarding.TunnelForwardingState}
    (protect : DeviceDatapath.Step configuration filtered .encryptIPsec encrypted)
    (route : DeviceDatapath.Step configuration encrypted .route ready)
    (header : PacketPolicy.Packet) (visible : configuration.visibleHeader ready.frame = some header) :
    IPsecPacket header := by
  obtain ⟨policy, _, association, _, _, actual, actualVisible, _, _, protocol⟩ :=
    ipsec_suffix_boundary_packet_uses_installed_policy configuration protect route
  have same : actual = header := Option.some.inj (actualVisible.symm.trans visible)
  subst actual
  exact Or.inl protocol

theorem outbound_boundary_ipsec_from_raw_protocol_or_required_transform
    (configuration : TunnelForwardingModel) (context : PacketProcessing.Context)
    (iface : Nat) (packet : PacketPolicy.Packet)
    (visible : configuration.visibleHeader context.state.frame = some context.header)
    (view : DeviceBoundaryView configuration context .outbound iface packet)
    (permitted : IPsecPacket (context.Packet configuration) ∨
      ∃ requestId, requestId ∈ (context.Packet configuration).matchedOutboundPolicyIds) :
    IPsecPacket packet := by
  cases view with
  | outbound filtered ready afterWire filter run wire header boundaryVisible =>
    have preserved := boundary_filter_preserves_frame_and_iface configuration context filtered filter
    have filteredVisible : configuration.visibleHeader filtered.frame = some context.header := by
      simpa only [preserved.1] using visible
    apply (ipsec_packet_at_boundary_header configuration ready.iface true header).mpr
    rcases permitted with protocol | ⟨requestId, required⟩
    · have suffix := first_ready_run_from_filtered_is_native_suffix configuration preserved.2.2 run
      cases suffix with
      | forwardWithoutEncap step datapathStage =>
        have frameSame : ready.frame = filtered.frame := by
          cases_datapath step <;> simp_all
        have actualVisible : configuration.visibleHeader ready.frame = some context.header :=
          (congrArg configuration.visibleHeader frameSame).trans filteredVisible
        have same : header = context.header :=
          Option.some.inj (boundaryVisible.symm.trans actualVisible)
        rw [same]
        exact (ipsec_packet_at_context_header configuration context).mp protocol
      | IPsec protect route =>
        exact configured_ipsec_suffix_has_ipsec_boundary_header configuration protect route header boundaryVisible
    · have annotation := boundary_filter_preserves_outbound_annotation configuration context filtered filter requestId required
      obtain ⟨encrypted, protect, route⟩ :=
        outbound_policy_annotation_forces_actual_ipsec configuration preserved.2.2
          filteredVisible requestId annotation run
      exact configured_ipsec_suffix_has_ipsec_boundary_header configuration protect route header boundaryVisible


lemma receive_preserves_frame_and_clears_authentication (configuration : TunnelForwardingModel)
    {before after : MultiProtocolForwarding.TunnelForwardingState}
    (received : DeviceDatapath.Step configuration before .receive after) :
    after.frame = before.frame ∧ after.authenticatedInboundPolicies = [] := by
  cases_datapath received
  exact ⟨rfl, rfl⟩

lemma coherent_same_body_has_same_ipsec_protocol
    (first second : LayeredFrame.TunnelFrame) (firstHeader secondHeader : PacketPolicy.Packet)
    (firstCoherent : first.HeadersWellFormed) (secondCoherent : second.HeadersWellFormed)
    (body : first.body = second.body)
    (firstVisible : first.visibleHeader = some firstHeader)
    (secondVisible : second.visibleHeader = some secondHeader) :
    IPsecPacket firstHeader ↔ IPsecPacket secondHeader := by
  obtain ⟨nominal, firstBody, firstIdentity⟩ :=
    LayeredFrame.TunnelFrame.well_formed_visible firstCoherent firstHeader firstVisible
  obtain ⟨other, secondBody, secondIdentity⟩ :=
    LayeredFrame.TunnelFrame.well_formed_visible secondCoherent secondHeader secondVisible
  have same : nominal = other := Option.some.inj
    (firstBody.symm.trans ((congrArg LayeredFrame.EncapStack.visibleHeader body).trans secondBody))
  subst other
  exact (ipsec_packet_under_header_identity _ _ firstIdentity).trans
    (ipsec_packet_under_header_identity _ _ secondIdentity).symm

lemma inbound_annotation_is_native_authentication (configuration : TunnelForwardingModel)
    (context : PacketProcessing.Context)
    (direction : HookDirection context.hook .inbound) :
    (context.Packet configuration).matchedInboundPolicyIds = context.state.authenticatedInboundPolicies := by
  cases hook : context.hook <;> simp_all [HookDirection, PacketProcessing.Context.Packet, policyHeader]

theorem inbound_boundary_ipsec_from_raw_protocol_or_authentication
    (configuration : TunnelForwardingModel) (processing : HeaderProcessing)
    (mode : configuration.headerProcessing = some processing) (bounds : HeaderBounds processing)
    (context : PacketProcessing.Context) (iface : Nat) (packet : PacketPolicy.Packet)
    (atHook : context.AtHook configuration)
    (direction : HookDirection context.hook .inbound)
    (coherent : context.entry.frame.HeadersWellFormed)
    (view : DeviceBoundaryView configuration context .inbound iface packet)
    (permitted : IPsecPacket (context.Packet configuration) ∨
      (context.Packet configuration).matchedInboundPolicyIds ≠ []) :
    IPsecPacket packet := by
  cases view with
  | inbound header visible =>
    apply (ipsec_packet_at_boundary_header configuration context.entry.iface false header).mpr
    have entryVisible : context.entry.frame.visibleHeader = some header := by
      simpa [TunnelForwardingModel.visibleHeader, mode] using visible
    have rawProtocol := ipsec_packet_at_context_header configuration context
    have rawAuthentication := inbound_annotation_is_native_authentication configuration context direction
    have entryEncrypted : ∀ entered,
        DeviceDatapath.Step configuration context.entry .decryptIPsec entered →
        IPsecPacket header := by
      intro entered decrypted
      obtain ⟨policy, _, association, _, _, actual, actualVisible, _, _, protocol⟩ :=
        ipsec_input_has_configured_outer_header configuration processing mode coherent decrypted
      have same : actual = header := Option.some.inj (actualVisible.symm.trans visible)
      subst actual
      exact Or.inl protocol
    cases hook : context.hook with
    | input =>
      simp only [PacketProcessing.Context.AtHook, hook] at atHook
      obtain ⟨stateVisible, ingress, addressed⟩ := atHook
      rcases ingress with received | decrypted
      · have preserved := receive_preserves_frame_and_clears_authentication configuration received
        have same : context.header = header := Option.some.inj
          (stateVisible.symm.trans ((congrArg LayeredFrame.TunnelFrame.visibleHeader preserved.1).trans entryVisible))
        rcases permitted with raw | authenticated
        · exact same ▸ rawProtocol.mp raw
        · exact False.elim (authenticated (rawAuthentication.trans preserved.2))
      · exact entryEncrypted _ decrypted
    | forward =>
      simp only [PacketProcessing.Context.AtHook, hook] at atHook
      obtain ⟨stateVisible, entered, route, ingress, forwardable, routed, datapathStage,
        routedPhase, selected, entry, exit⟩ := atHook
      rcases ingress with received | decrypted
      · have receivedState := receive_preserves_frame_and_clears_authentication configuration received
        have routedState := route_from_ingress_preserves_local_state datapathStage routed
        have enteredCoherent := step_preserves_headers processing mode bounds received coherent
        have finalCoherent := step_preserves_headers processing mode bounds routed enteredCoherent
        rcases permitted with raw | authenticated
        · exact (coherent_same_body_has_same_ipsec_protocol context.state.frame context.entry.frame
            context.header header finalCoherent coherent
            (routedState.1.trans (congrArg LayeredFrame.TunnelFrame.body receivedState.1))
            stateVisible entryVisible).mp (rawProtocol.mp raw)
        · exact False.elim (authenticated (rawAuthentication.trans
            (routedState.2.2.1.trans receivedState.2)))
      · exact entryEncrypted _ decrypted
    | output => simp [HookDirection, hook] at direction
    | link => simp [PacketProcessing.Context.AtHook, hook] at atHook

end TDN.Requirements.Msc
