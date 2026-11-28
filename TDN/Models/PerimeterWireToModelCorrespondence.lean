import TDN.Models.NetfilterToRoutingLemmas

namespace TDN.MultiProtocolForwarding
open LayeredFrame

def BoundaryPacket (configuration : TunnelForwardingModel) (iface : Nat) (outbound : Bool)
    (header : PacketPolicy.Packet) : PacketPolicy.Packet :=
  { header with
    ingress := if outbound then "" else configuration.ip.interfaceName iface
    egress := if outbound then configuration.ip.interfaceName iface else ""
    matchedInboundPolicyIds := [], matchedOutboundPolicyIds := [] }

lemma boundary_packet_keeps_endpoints (configuration : TunnelForwardingModel) (iface : Nat)
    (outbound : Bool) (header : PacketPolicy.Packet) :
    (BoundaryPacket configuration iface outbound header).source = header.source ∧
      (BoundaryPacket configuration iface outbound header).destination = header.destination ∧
      (BoundaryPacket configuration iface outbound header).protocol = header.protocol := by
  exact ⟨rfl, rfl, rfl⟩

lemma ipsec_output_has_configured_outer_header (configuration : TunnelForwardingModel)
    {before after : TunnelForwardingState} (encrypted : DeviceDatapath.Step configuration before .encryptIPsec after) :
    ∃ policy ∈ configuration.ip.egressPolicies before.iface,
      ∃ association ∈ configuration.ip.egressSAs before.iface,
        DataPlaneForwarding.saMatchesPolicy association policy ∧
        ∃ header, configuration.visibleHeader after.frame = some header ∧
          header.source = policy.sender ∧ header.destination = policy.receiver ∧
          header.protocol = "esp" := by
  cases_datapath encrypted
  case encryptIPsecDecision _ policy association datapathStage visible permission =>
    obtain ⟨selected, installed, bound⟩ := permission
    refine ⟨policy, List.mem_filter.mp selected |>.1, association, installed, bound, ?_⟩
    cases mode : configuration.headerProcessing with
    | none =>
      refine ⟨mkOuterHeader policy.sender policy.receiver "esp" 0 0, ?_, rfl, rfl, rfl⟩
      simp [TunnelForwardingModel.visibleHeader, TunnelForwardingModel.ipsecFrame, mode, EncapStack.visibleHeader, DataPlaneForwarding.IpsecPolicy.saTuple, bound.2.1, bound.2.2.1]
    | some processing =>
      refine ⟨{ mkOuterHeader policy.sender policy.receiver "esp" 0 0 with
        hopLimit := processing.ipsecHopLimit before.iface }, ?_, rfl, rfl, rfl⟩
      simp [TunnelForwardingModel.visibleHeader, TunnelForwardingModel.ipsecFrame, mode, TunnelFrame.visibleHeader,
        TunnelFrame.pushHeader, EncapStack.visibleHeader, DataPlaneForwarding.IpsecPolicy.saTuple, bound.2.1, bound.2.2.1]

lemma ipsec_input_has_configured_outer_header (configuration : TunnelForwardingModel)
    (processing : HeaderProcessing) (mode : configuration.headerProcessing = some processing)
    {before after : TunnelForwardingState} (coherent : before.frame.HeadersWellFormed)
    (decrypted : DeviceDatapath.Step configuration before .decryptIPsec after) :
    ∃ policy ∈ configuration.ip.ingressPolicies before.iface,
      ∃ association ∈ configuration.ip.ingressSAs before.iface,
        DataPlaneForwarding.saMatchesPolicy association policy ∧
        ∃ header, configuration.visibleHeader before.frame = some header ∧
          header.source = policy.sender ∧ header.destination = policy.receiver ∧
          header.protocol = "esp" := by
  cases_datapath decrypted
  case decryptIPsecDecision policy association body inner datapathStage encrypted visible permission tracking =>
    obtain ⟨configured, installed, bound, selected⟩ := permission
    have bodyVisible : before.frame.body.visibleHeader =
        some (mkOuterHeader policy.sender policy.receiver "esp" 0 0) := by
      simp [encrypted, EncapStack.visibleHeader, DataPlaneForwarding.IpsecPolicy.saTuple, bound.2.1, bound.2.2.1]
    have frameVisible : before.frame.visibleHeader =
        some (before.frame.outerHeader.getD (mkOuterHeader policy.sender policy.receiver "esp" 0 0)) := by
      simp [TunnelFrame.visibleHeader, bodyVisible]
    obtain ⟨nominal, nominalVisible, identity⟩ :=
      TunnelFrame.well_formed_visible coherent _ frameVisible
    have nominalEq : nominal = mkOuterHeader policy.sender policy.receiver "esp" 0 0 :=
      Option.some.inj (nominalVisible.symm.trans bodyVisible)
    subst nominal
    refine ⟨policy, configured, association, installed, bound,
      before.frame.outerHeader.getD (mkOuterHeader policy.sender policy.receiver "esp" 0 0),
      ?_, ?_, ?_, ?_⟩
    · simpa [TunnelForwardingModel.visibleHeader, mode] using frameVisible
    · simpa [mkOuterHeader] using congrArg PacketPolicy.Packet.source identity.1
    · simpa [mkOuterHeader] using congrArg PacketPolicy.Packet.destination identity.1
    · simpa [mkOuterHeader] using congrArg PacketPolicy.Packet.protocol identity.1

lemma outer_route_keeps_boundary_header (configuration : TunnelForwardingModel)
    {before after : TunnelForwardingState} (datapathStage : before.datapathStage = .encapsulated)
    (routed : DeviceDatapath.Step configuration before .route after) :
    configuration.visibleHeader after.frame = configuration.visibleHeader before.frame ∧
      after.datapathStage = .egressReady := by
  cases_datapath routed
  case routeDecision _ route impossible _ _ => simp [impossible] at datapathStage
  case routeLocalOutputDecision _ route impossible _ _ => simp [impossible] at datapathStage
  case routeOuterPacketDecision => exact ⟨rfl, rfl⟩

lemma wire_keeps_boundary_header (configuration : TunnelForwardingModel)
    {before after : TunnelForwardingState} (wire : DeviceDatapath.Step configuration before .linkTransmit after) :
    configuration.visibleHeader after.frame = configuration.visibleHeader before.frame ∧
      after.frame.body = before.frame.body := by
  cases_datapath wire
  exact ⟨rfl, rfl⟩

inductive OutboundSuffix (configuration : TunnelForwardingModel) : TunnelForwardingState → TunnelForwardingState → Prop
  | forwardWithoutEncap {filtered ready : TunnelForwardingState}
      (step : DeviceDatapath.Step configuration filtered .forwardWithoutEncap ready)
      (datapathStage : filtered.datapathStage = .filtered) : OutboundSuffix configuration filtered ready
  | IPsec {filtered encrypted ready : TunnelForwardingState}
      (protect : DeviceDatapath.Step configuration filtered .encryptIPsec encrypted)
      (route : DeviceDatapath.Step configuration encrypted .route ready) :
      OutboundSuffix configuration filtered ready

lemma outbound_suffix_has_ready_state (configuration : TunnelForwardingModel)
    {filtered ready : TunnelForwardingState} (suffix : OutboundSuffix configuration filtered ready) :
    ready.datapathStage = .egressReady := by
  cases suffix with
  | forwardWithoutEncap step datapathStage =>
    cases_datapath step <;> simp_all
  | IPsec protect route =>
    cases_datapath protect
    exact (outer_route_keeps_boundary_header configuration rfl route).2

lemma ipsec_suffix_boundary_packet_uses_installed_policy (configuration : TunnelForwardingModel)
    {filtered encrypted ready : TunnelForwardingState}
    (protect : DeviceDatapath.Step configuration filtered .encryptIPsec encrypted)
    (route : DeviceDatapath.Step configuration encrypted .route ready) :
    ∃ policy ∈ configuration.ip.egressPolicies filtered.iface,
      ∃ association ∈ configuration.ip.egressSAs filtered.iface,
        DataPlaneForwarding.saMatchesPolicy association policy ∧
        ∃ header, configuration.visibleHeader ready.frame = some header ∧
          (BoundaryPacket configuration ready.iface true header).source = policy.sender ∧
          (BoundaryPacket configuration ready.iface true header).destination = policy.receiver ∧
          (BoundaryPacket configuration ready.iface true header).protocol = "esp" := by
  obtain ⟨policy, member, association, installed, bound, header, visible, source, destination, protocol⟩ :=
    ipsec_output_has_configured_outer_header configuration protect
  have datapathStage : encrypted.datapathStage = .encapsulated := by cases_datapath protect; rfl
  have same := (outer_route_keeps_boundary_header configuration datapathStage route).1
  exact ⟨policy, member, association, installed, bound, header, same.trans visible,
    source, destination, protocol⟩

inductive FirstReadyRun (configuration : TunnelForwardingModel) : TunnelForwardingState → TunnelForwardingState → Prop
  | ready {state : TunnelForwardingState} (datapathStage : state.datapathStage = .egressReady) :
      FirstReadyRun configuration state state
  | next {before middle ready : TunnelForwardingState} {action : TunnelForwardingAction}
      (notReady : before.datapathStage ≠ .egressReady)
      (step : DeviceDatapath.Step configuration before action middle)
      (tail : FirstReadyRun configuration middle ready) :
      FirstReadyRun configuration before ready

lemma first_ready_run_is_native_forwarding (configuration : TunnelForwardingModel)
    {before ready : TunnelForwardingState} (run : FirstReadyRun configuration before ready) :
    ∃ actions, (DeviceDatapath.lts configuration).MTr before actions ready := by
  induction run with
  | ready => exact ⟨[], .refl⟩
  | next notReady step tail ih =>
    obtain ⟨actions, execution⟩ := ih
    exact ⟨_ :: actions, .stepL step execution⟩

lemma first_ready_run_finishes_ready (configuration : TunnelForwardingModel)
    {before ready : TunnelForwardingState} (run : FirstReadyRun configuration before ready) :
    ready.datapathStage = .egressReady := by
  induction run with
  | ready datapathStage => exact datapathStage
  | next _ _ _ ih => exact ih

lemma first_ready_run_from_ready_is_identity (configuration : TunnelForwardingModel)
    {before ready : TunnelForwardingState} (datapathStage : before.datapathStage = .egressReady)
    (run : FirstReadyRun configuration before ready) : before = ready := by
  cases run with
  | ready => rfl
  | next notReady => exact False.elim (notReady datapathStage)

lemma dropped_state_has_no_first_ready_run (configuration : TunnelForwardingModel)
    {before ready : TunnelForwardingState} (datapathStage : before.datapathStage = .dropped) :
    ¬ FirstReadyRun configuration before ready := by
  intro run
  induction run with
  | ready readyPhase => simp [datapathStage] at readyPhase
  | next notReady step tail ih =>
    apply ih
    cases_datapath step <;> simp_all

lemma first_ready_run_from_encapsulated_is_one_route (configuration : TunnelForwardingModel)
    {before ready : TunnelForwardingState} (datapathStage : before.datapathStage = .encapsulated)
    (run : FirstReadyRun configuration before ready) :
    DeviceDatapath.Step configuration before .route ready := by
  cases run with
  | ready readyPhase => simp [datapathStage] at readyPhase
  | @next before middle ready action notReady step tail =>
    cases_datapath step <;> try simp_all
    case routeOuterPacketDecision _ route actualPhase visible permission =>
      obtain ⟨chosen, entry⟩ := permission
      have same := first_ready_run_from_ready_is_identity configuration rfl tail
      subst ready
      exact .routing (IpRouting.mem_outer route actualPhase visible ⟨chosen, entry⟩)
    case drop =>
      exact False.elim (dropped_state_has_no_first_ready_run configuration rfl tail)

theorem first_ready_run_from_filtered_is_native_suffix (configuration : TunnelForwardingModel)
    {filtered ready : TunnelForwardingState} (datapathStage : filtered.datapathStage = .filtered)
    (run : FirstReadyRun configuration filtered ready) :
    OutboundSuffix configuration filtered ready := by
  cases run with
  | ready readyPhase => simp [datapathStage] at readyPhase
  | @next before middle ready action notReady step tail =>
    cases_datapath step <;> try simp_all
    case encryptIPsecDecision _ policy association actualPhase visible permission =>
      obtain ⟨selected, installed, bound⟩ := permission
      exact .IPsec (.ipsec (IpsecXfrm.mem_encrypt policy association actualPhase visible ⟨selected, installed, bound⟩))
        (first_ready_run_from_encapsulated_is_one_route configuration rfl tail)
    case forwardWithoutEncapDecision _ actualPhase visible permission =>
      have noPolicy := permission
      have same := first_ready_run_from_ready_is_identity configuration rfl tail
      subst ready
      exact .forwardWithoutEncap (.ipsec (IpsecXfrm.mem_bypass actualPhase visible noPolicy)) actualPhase
    case drop =>
      exact False.elim (dropped_state_has_no_first_ready_run configuration rfl tail)

theorem outbound_policy_annotation_forces_actual_ipsec (configuration : TunnelForwardingModel)
    {filtered ready : TunnelForwardingState} {header : PacketPolicy.Packet}
    (datapathStage : filtered.datapathStage = .filtered)
    (visible : configuration.visibleHeader filtered.frame = some header)
    (requestId : Nat)
    (required : requestId ∈ (policyHeader configuration filtered header).matchedOutboundPolicyIds)
    (run : FirstReadyRun configuration filtered ready) :
    ∃ encrypted, DeviceDatapath.Step configuration filtered .encryptIPsec encrypted ∧
      DeviceDatapath.Step configuration encrypted .route ready := by
  have suffix := first_ready_run_from_filtered_is_native_suffix configuration datapathStage run
  cases suffix with
  | forwardWithoutEncap step actualPhase =>
    cases_datapath step <;> simp_all [policyHeader, DataPlaneForwarding.DataPlaneModel.aclPacket]
  | IPsec protect route => exact ⟨_, protect, route⟩

theorem inbound_policy_annotation_requires_actual_decryption (configuration : TunnelForwardingModel)
    {entry entered routed : TunnelForwardingState}
    (ingress : PacketProcessing.Ingress configuration entry entered)
    (route : DeviceDatapath.Step configuration entered .route routed)
    (authenticated : routed.authenticatedInboundPolicies ≠ []) :
    DeviceDatapath.Step configuration entry .decryptIPsec entered := by
  rcases ingress with receive | decrypt
  · cases_datapath receive
    have preserved := route_from_ingress_preserves_local_state rfl route
    exact False.elim (authenticated preserved.2.2.1)
  · exact decrypt

end TDN.MultiProtocolForwarding
