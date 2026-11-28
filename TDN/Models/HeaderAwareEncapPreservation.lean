import TDN.Models.MultiProtocolHeaderInvariants
import TDN.Models.MultiProtocolEncapPreservation

namespace TDN.LayeredFrame

lemma HeaderIdentity.source {actual nominal : PacketPolicy.Packet}
    (identity : HeaderIdentity actual nominal) : actual.source = nominal.source := by
  have same := congrArg PacketPolicy.Packet.source identity.1
  exact same

lemma HeaderIdentity.destination {actual nominal : PacketPolicy.Packet}
    (identity : HeaderIdentity actual nominal) : actual.destination = nominal.destination := by
  have same := congrArg PacketPolicy.Packet.destination identity.1
  exact same

lemma TunnelFrame.forwarded_visible {frame : TunnelFrame} {header : PacketPolicy.Packet}
    (visible : frame.visibleHeader = some header) :
    frame.forwarded.visibleHeader = some { header with hopLimit := header.hopLimit - 1 } := by
  cases nominal : frame.body.visibleHeader with
  | none => simp [TunnelFrame.visibleHeader, nominal] at visible
  | some packet =>
    have same : frame.outerHeader.getD packet = header := by
      simpa [TunnelFrame.visibleHeader, nominal] using visible
    simp [TunnelFrame.forwarded, TunnelFrame.visibleHeader, nominal, same]

lemma TunnelFrame.pop_visible (frame : TunnelFrame) (body : EncapStack) (header : PacketPolicy.Packet)
    (visible : body.visibleHeader = some header) :
    (frame.popHeader body).visibleHeader =
      some ((frame.innerHeaders.head?.getD none).getD header) := by
  simp [TunnelFrame.visibleHeader, TunnelFrame.popHeader, visible]

end TDN.LayeredFrame

namespace TDN.MultiProtocolForwarding
open LayeredFrame

abbrev withoutHeaderProcessing (c : TunnelForwardingModel) : TunnelForwardingModel := { c with headerProcessing := none }

abbrev HeaderedLocalConditions (c : TunnelForwardingModel) (expectedEncapStack : Nat → List Nat) :=
  LocalConditions (withoutHeaderProcessing c) expectedEncapStack

lemma l2_tunnel_bodies_without_headers (c : TunnelForwardingModel) (expectedEncapStack : Nat → List Nat) (body : EncapStack) :
    L2TunnelBodies (withoutHeaderProcessing c) expectedEncapStack body ↔ L2TunnelBodies c expectedEncapStack body := by
  induction body <;> simp_all [L2TunnelBodies, withoutHeaderProcessing]

def HeaderedLocalHeader (c : TunnelForwardingModel) (entry : Nat) (header : PacketPolicy.Packet) : Prop :=
  c.ip.canOriginateTraffic entry ∨
  ∃ iface ∈ c.l2Tunnels, iface.routingIface = entry ∧ HeaderIdentity header (l2TunnelHeader iface)

def HeaderedAcceptedHook (c : TunnelForwardingModel) (s : TunnelForwardingState) (header : PacketPolicy.Packet) : Prop :=
  PacketPolicy.AclAllows (c.ip.forwardRules s.iface) (c.ip.forwardDefaultPolicy s.iface)
    (policyHeader c s header) ∨
  (s.authenticatedInboundPolicies = [] ∧ HeaderedLocalHeader c s.ingressIface header ∧
    PacketPolicy.AclAllows (c.ip.outputRules s.iface) (c.ip.outputDefaultPolicy s.iface)
      (policyHeader c s header))

def HeaderedStackInvariant (c : TunnelForwardingModel) (expectedEncapStack : Nat → List Nat) (s : TunnelForwardingState) : Prop :=
  s.frame.HeadersWellFormed ∧ L2TunnelBodies c expectedEncapStack s.frame.body ∧
  match s.datapathStage with
  | .received | .egressReady => s.frame.body.protectionLayers = expectedEncapStack s.iface
  | .ingress => ∃ header, s.frame.visibleHeader = some header ∧
      Processing c expectedEncapStack s ∧ s.ingressIface = s.iface
  | .localOutput => ∃ header, s.frame.visibleHeader = some header ∧
      Processing c expectedEncapStack s ∧ HeaderedLocalHeader c s.ingressIface header ∧
      s.authenticatedInboundPolicies = [] ∧ s.ingressIface = s.iface
  | .routed | .outputRouted => ∃ header, s.frame.visibleHeader = some header ∧
      Processing c expectedEncapStack s ∧ Routed c s header ∧
      (s.datapathStage = .outputRouted → HeaderedLocalHeader c s.ingressIface header ∧ s.authenticatedInboundPolicies = [])
  | .filtered => ∃ header, s.frame.visibleHeader = some header ∧
      Processing c expectedEncapStack s ∧ Routed c s header ∧ HeaderedAcceptedHook c s header
  | .encapsulated => s.frame.body.protectionLayers = expectedEncapStack s.iface ∧
      ∃ policy ∈ c.ip.egressPolicies s.iface, ∃ association previous,
        DataPlaneForwarding.saMatchesPolicy association policy ∧ s.frame.body = .ipsec (policy.saTuple association) previous
  | .localInput => ∃ header, s.frame.visibleHeader = some header ∧ Processing c expectedEncapStack s
  | .delivered => s.frame.body.protectionLayers = []
  | .dropped => True

lemma selected_associations_same_header {actual nominal : PacketPolicy.Packet}
    (identity : HeaderIdentity actual nominal) (associations : List DataPlaneForwarding.IpsecPolicy) :
    DataPlaneForwarding.lookupSpdPolicies associations actual =
      DataPlaneForwarding.lookupSpdPolicies associations nominal := by
  simp only [DataPlaneForwarding.lookupSpdPolicies, DataPlaneForwarding.IpsecPolicy.matches,
    identity.source, identity.destination]

lemma headered_hook_stack_effect {c : TunnelForwardingModel} {expectedEncapStack : Nat → List Nat}
    (conditions : HeaderedLocalConditions c expectedEncapStack) (s : TunnelForwardingState) (header : PacketPolicy.Packet)
    (processing : Processing c expectedEncapStack s) (routed : Routed c s header)
    (accepted : HeaderedAcceptedHook c s header) :
    (DataPlaneForwarding.lookupSpdPolicies (c.ip.egressPolicies s.iface) header = [] →
      DataPlaneForwarding.encapStackAfterIngress expectedEncapStack s.ingressIface s.authenticatedInboundPolicies = expectedEncapStack s.iface) ∧
    (∀ policy ∈ DataPlaneForwarding.lookupSpdPolicies (c.ip.egressPolicies s.iface) header,
      policy.tag :: DataPlaneForwarding.encapStackAfterIngress expectedEncapStack s.ingressIface s.authenticatedInboundPolicies = expectedEncapStack s.iface) := by
  rcases accepted with forward | ⟨empty, origin, output⟩
  · exact hook_stack_effect_from_metadata conditions s header processing.2.1 processing.2.2 routed (Or.inl forward)
  · rcases origin with host | ⟨l2Tunnel, member, entry, identity⟩
    · exact hook_stack_effect_from_metadata conditions s header processing.2.1 processing.2.2 routed
        (Or.inr ⟨empty, Or.inl host, output⟩)
    · obtain ⟨route, selected, routeEntry, routeExit⟩ := routed
      have nominalRoute : DataPlaneForwarding.SelectedFibRoute c.ip.routes route (l2TunnelHeader l2Tunnel) :=
        (selected_route_metadata _ _ _ _ identity.destination).mp selected
      have effect := conditions.l2TunnelPolicy l2Tunnel member route nominalRoute
        (routeEntry.trans entry.symm)
      have selectors := selected_associations_same_header identity (c.ip.egressPolicies s.iface)
      simpa [DataPlaneForwarding.encapStackAfterIngress, empty, entry, routeExit, selectors, withoutHeaderProcessing] using effect

lemma _root_.TDN.DeviceDatapath.receive_preserves_headered_stack {c : TunnelForwardingModel} {expectedEncapStack : Nat → List Nat}
    (conditions : HeaderedLocalConditions c expectedEncapStack) (processing : HeaderProcessing)
    (mode : c.headerProcessing = some processing) (bounds : HeaderBounds processing)
    {before after : TunnelForwardingState} {action : TunnelForwardingAction} (execution : (action, after) ∈ DeviceDatapath.receive c before)
    (invariant : HeaderedStackInvariant c expectedEncapStack before) :
    HeaderedStackInvariant c expectedEncapStack after := by
  have coherent := invariant.1
  refine ⟨step_preserves_headers processing mode bounds (DeviceDatapath.Step.receive execution) coherent, ?_⟩
  obtain ⟨wellformed, valid⟩ := invariant.2
  cases_component execution using DeviceDatapath.cases_receive
  case receive header datapathStage visible tracking =>
    simp only [TunnelForwardingModel.visibleHeader, mode] at visible
    simp only [datapathStage] at valid
    exact ⟨wellformed, header, visible,
      ⟨by simpa [DataPlaneForwarding.encapStackAfterIngress] using valid, Or.inl rfl, rfl⟩, rfl⟩

lemma _root_.TDN.IpRouting.steps_preserves_headered_stack {c : TunnelForwardingModel} {expectedEncapStack : Nat → List Nat}
    (conditions : HeaderedLocalConditions c expectedEncapStack) (processing : HeaderProcessing)
    (mode : c.headerProcessing = some processing) (bounds : HeaderBounds processing)
    {before after : TunnelForwardingState} {action : TunnelForwardingAction} (execution : (action, after) ∈ IpRouting.steps c before)
    (invariant : HeaderedStackInvariant c expectedEncapStack before) :
    HeaderedStackInvariant c expectedEncapStack after := by
  have coherent := invariant.1
  refine ⟨step_preserves_headers processing mode bounds (DeviceDatapath.Step.routing execution) coherent, ?_⟩
  obtain ⟨wellformed, valid⟩ := invariant.2
  cases_component execution using IpRouting.cases_steps
  case routeDecision header route datapathStage visible permission =>
    obtain ⟨chosen, entry⟩ := permission
    simp only [TunnelForwardingModel.forwarded_frame_body]
    simp only [TunnelForwardingModel.visibleHeader, mode] at visible
    simp only [datapathStage] at valid
    obtain ⟨h, hv, current, entered⟩ := valid
    have same : h = header := Option.some.inj (hv.symm.trans visible)
    subst h
    refine ⟨wellformed, { header with hopLimit := header.hopLimit - 1 }, ?_,
      ⟨?_, current.2.1, ?_⟩, ⟨route, ?_, entry.trans entered.symm, rfl⟩, ?_⟩
    · simpa [TunnelForwardingModel.forwardedFrame, mode] using TunnelFrame.forwarded_visible visible
    · simpa [TunnelForwardingModel.forwardedFrame, mode] using current.1
    · exact (conditions.ip.routeOwner route chosen.1).trans
        (by simpa [entry] using current.2.2)
    · exact (selected_route_metadata _ _ _ _ rfl).mp chosen
    · intro impossible
      cases impossible
  case routeLocalOutputDecision header route datapathStage visible permission =>
    obtain ⟨chosen, entry⟩ := permission
    simp only [TunnelForwardingModel.visibleHeader, mode] at visible
    simp only [datapathStage] at valid
    obtain ⟨h, hv, current, origin, empty, entered⟩ := valid
    have same : h = header := Option.some.inj (hv.symm.trans visible)
    subst h
    refine ⟨wellformed, header, visible, ⟨current.1, current.2.1, ?_⟩,
      ⟨route, chosen, entry.trans entered.symm, rfl⟩, fun _ => ⟨origin, empty⟩⟩
    exact (conditions.ip.routeOwner route chosen.1).trans
      (by simpa [entry] using current.2.2)
  case routeOuterPacketDecision header route datapathStage visible permission =>
    obtain ⟨chosen, entry⟩ := permission
    simp only [TunnelForwardingModel.visibleHeader, mode] at visible
    simp only [datapathStage] at valid
    obtain ⟨stack, policy, member, association, body, bound, encrypted⟩ := valid
    obtain ⟨nominal, nominalVisible, identity⟩ := before.frame.well_formed_visible coherent header visible
    have generated : nominal = mkOuterHeader (policy.saTuple association).sender
        (policy.saTuple association).receiver "esp" 0 0 := by
      apply Option.some.inj
      simpa [encrypted, EncapStack.visibleHeader] using nominalVisible.symm
    have destination : header.destination = policy.receiver := by
      rw [identity.destination, generated]
      exact bound.2.2.1
    have head : (expectedEncapStack before.iface).head? = some policy.tag := by
      rw [← stack, encrypted]
      rfl
    exact ⟨wellformed, stack.trans
      (conditions.ip.routeOuterPacket before.iface policy member head header destination route chosen entry)⟩

lemma _root_.TDN.NetfilterAcl.steps_preserves_headered_stack {c : TunnelForwardingModel} {expectedEncapStack : Nat → List Nat}
    (conditions : HeaderedLocalConditions c expectedEncapStack) (processing : HeaderProcessing)
    (mode : c.headerProcessing = some processing) (bounds : HeaderBounds processing)
    {before after : TunnelForwardingState} {action : TunnelForwardingAction} (execution : (action, after) ∈ NetfilterAcl.steps c before)
    (invariant : HeaderedStackInvariant c expectedEncapStack before) :
    HeaderedStackInvariant c expectedEncapStack after := by
  have coherent := invariant.1
  refine ⟨step_preserves_headers processing mode bounds (DeviceDatapath.Step.filter execution) coherent, ?_⟩
  obtain ⟨wellformed, valid⟩ := invariant.2
  cases_component execution using NetfilterAcl.cases_steps
  case forwardFilterDecision header datapathStage visible permission =>
    have accepted := permission
    simp only [TunnelForwardingModel.visibleHeader, mode] at visible
    simp only [datapathStage] at valid
    obtain ⟨h, hv, current, routed, _⟩ := valid
    have same : h = header := Option.some.inj (hv.symm.trans visible)
    subst h
    exact ⟨wellformed, header, visible, current, routed, Or.inl accepted⟩
  case outputFilterDecision header datapathStage visible permission =>
    have accepted := permission
    simp only [TunnelForwardingModel.visibleHeader, mode] at visible
    simp only [datapathStage] at valid
    obtain ⟨h, hv, current, routed, origin⟩ := valid
    have same : h = header := Option.some.inj (hv.symm.trans visible)
    subst h
    obtain ⟨origin, empty⟩ := origin trivial
    exact ⟨wellformed, header, visible, current, routed, Or.inr ⟨empty, origin, accepted⟩⟩
  case inputFilterDecision header datapathStage visible permission =>
    obtain ⟨addressed, accepted⟩ := permission
    simp only [datapathStage] at valid
    obtain ⟨h, hv, current, _⟩ := valid
    exact ⟨wellformed, h, hv, current⟩

lemma _root_.TDN.IpsecXfrm.steps_preserves_headered_stack {c : TunnelForwardingModel} {expectedEncapStack : Nat → List Nat}
    (conditions : HeaderedLocalConditions c expectedEncapStack) (processing : HeaderProcessing)
    (mode : c.headerProcessing = some processing) (bounds : HeaderBounds processing)
    {before after : TunnelForwardingState} {action : TunnelForwardingAction} (execution : (action, after) ∈ IpsecXfrm.steps c before)
    (invariant : HeaderedStackInvariant c expectedEncapStack before) :
    HeaderedStackInvariant c expectedEncapStack after := by
  have coherent := invariant.1
  refine ⟨step_preserves_headers processing mode bounds (DeviceDatapath.Step.ipsec execution) coherent, ?_⟩
  obtain ⟨wellformed, valid⟩ := invariant.2
  cases_component execution using IpsecXfrm.cases_steps
  case encryptIPsecDecision header policy association datapathStage visible permission =>
    obtain ⟨selected, installed, bound⟩ := permission
    simp only [TunnelForwardingModel.ipsec_frame_body, L2TunnelBodies]
    simp only [TunnelForwardingModel.visibleHeader, mode] at visible
    simp only [datapathStage] at valid
    obtain ⟨h, hv, current, routed, accepted⟩ := valid
    have same : h = header := Option.some.inj (hv.symm.trans visible)
    subst h
    have effect := (headered_hook_stack_effect conditions before header current routed accepted).2 policy selected
    refine ⟨wellformed, ?_, policy, (DataPlaneForwarding.matched_policy_is_configured selected).1,
      association, before.frame.body, bound, ?_⟩
    · simpa [EncapStack.protectionLayers, DataPlaneForwarding.IpsecPolicy.saTuple] using (congrArg (List.cons policy.tag) current.1).trans effect
    · rfl
  case forwardWithoutEncapDecision header datapathStage visible permission =>
    have noPolicy := permission
    simp only [TunnelForwardingModel.visibleHeader, mode] at visible
    simp only [datapathStage] at valid
    obtain ⟨h, hv, current, routed, accepted⟩ := valid
    have same : h = header := Option.some.inj (hv.symm.trans visible)
    subst h
    exact ⟨wellformed, current.1.trans
      ((headered_hook_stack_effect conditions before header current routed accepted).1 noPolicy)⟩
  case decryptIPsecDecision policy association body header datapathStage encrypted visible permission tracking =>
    obtain ⟨configured, installed, bound, selected⟩ := permission
    simp only [TunnelForwardingModel.restored_frame_body]
    simp only [datapathStage] at valid
    have recursive : L2TunnelBodies c expectedEncapStack body := by
      simpa [encrypted, L2TunnelBodies] using wellformed
    have stack : policy.tag :: body.protectionLayers = expectedEncapStack before.iface := by
      simpa [encrypted, EncapStack.protectionLayers, DataPlaneForwarding.IpsecPolicy.saTuple] using valid
    refine ⟨recursive, (before.frame.innerHeaders.head?.getD none).getD header, ?_,
      ⟨?_, Or.inr ⟨policy, configured, rfl, body.protectionLayers, stack.symm⟩, rfl⟩, trivial⟩
    · simpa [TunnelForwardingModel.restoredFrame, mode] using before.frame.pop_visible body header visible
    · simpa [DataPlaneForwarding.encapStackAfterIngress] using congrArg List.tail stack

lemma _root_.TDN.MacsecSecY.steps_preserves_headered_stack {c : TunnelForwardingModel} {expectedEncapStack : Nat → List Nat}
    (conditions : HeaderedLocalConditions c expectedEncapStack) (processing : HeaderProcessing)
    (mode : c.headerProcessing = some processing) (bounds : HeaderBounds processing)
    {before after : TunnelForwardingState} {action : TunnelForwardingAction} (execution : (action, after) ∈ MacsecSecY.steps c before)
    (invariant : HeaderedStackInvariant c expectedEncapStack before) :
    HeaderedStackInvariant c expectedEncapStack after := by
  have coherent := invariant.1
  refine ⟨step_preserves_headers processing mode bounds (DeviceDatapath.Step.macsec execution) coherent, ?_⟩
  obtain ⟨wellformed, valid⟩ := invariant.2
  cases_component execution using MacsecSecY.cases_steps
  case encryptMACsec iface association configured datapathStage logical emits =>
    simp only [datapathStage, TunnelForwardingModel.macsec_frame_body, EncapStack.protectionLayers]
    simp only [datapathStage] at valid
    refine ⟨?_, ?_⟩
    · simpa [L2TunnelBodies] using (show L2TunnelBodies c expectedEncapStack before.frame.body ∧
        ∃ iface ∈ c.macsecPorts, iface.transmitAssociation = some association from
          ⟨wellformed, iface, configured, emits.1⟩)
    · exact (congrArg (List.cons association.tag) valid).trans
        (by simpa [logical] using conditions.macTransmit iface configured association emits.1)
  case unprotectedMACsec iface configured datapathStage logical enabled unprotected =>
    obtain ⟨protect, encrypt, zero, _⟩ := conditions.macSecure iface configured
    simp [protect] at unprotected
  case protectMACsec iface association configured datapathStage logical enabled protection installed limited =>
    obtain ⟨_, encrypt, zero, _⟩ := conditions.macSecure iface configured
    rcases limited with impossible | impossible
    · simp [encrypt] at impossible
    · exact False.elim (impossible zero)
  case validateMACsec iface association transmitted encryptFrames confidentialityOffset body configured datapathStage physical framed installed spi =>
    simp [framed, L2TunnelBodies] at wellformed
  case decryptMACsec iface association transmitted body configured datapathStage physical encrypted installed spi =>
    simp only [datapathStage] at valid
    have records : L2TunnelBodies c expectedEncapStack body ∧
        ∃ sender ∈ c.macsecPorts, sender.transmitAssociation = some transmitted := by
      simpa [encrypted, L2TunnelBodies] using wellformed
    obtain ⟨recursive, sender, member, produced⟩ := records
    have sameTag := conditions.macRoleAgreement sender member transmitted produced iface configured
      association installed spi
    have stack : association.tag :: body.protectionLayers = association.tag :: expectedEncapStack iface.controlledPort := by
      calc
        association.tag :: body.protectionLayers = expectedEncapStack before.iface := by
          simpa [encrypted, EncapStack.protectionLayers, sameTag] using valid
        _ = association.tag :: expectedEncapStack iface.controlledPort := by
          rw [physical, conditions.macReceive iface configured association installed]
    refine ⟨?_, ?_⟩
    · simpa using recursive
    · simpa [datapathStage] using congrArg List.tail stack
  case uncheckedMACsec iface configured datapathStage physical unchecked =>
    have checked := (conditions.macSecure iface configured).2.2.2
    simp [checked] at unchecked

lemma _root_.TDN.L2Tunnel.steps_preserves_headered_stack {c : TunnelForwardingModel} {expectedEncapStack : Nat → List Nat}
    (conditions : HeaderedLocalConditions c expectedEncapStack) (processing : HeaderProcessing)
    (mode : c.headerProcessing = some processing) (bounds : HeaderBounds processing)
    {before after : TunnelForwardingState} {action : TunnelForwardingAction} (execution : (action, after) ∈ L2Tunnel.steps c before)
    (invariant : HeaderedStackInvariant c expectedEncapStack before) :
    HeaderedStackInvariant c expectedEncapStack after := by
  have coherent := invariant.1
  refine ⟨step_preserves_headers processing mode bounds (DeviceDatapath.Step.tunnel execution) coherent, ?_⟩
  obtain ⟨wellformed, valid⟩ := invariant.2
  cases_component execution using L2Tunnel.cases_steps
  case encapsulate iface configured datapathStage virtualIface =>
    simp only [datapathStage] at valid
    have same := conditions.l2TunnelOutput iface configured
    have atVirtual : before.frame.body.protectionLayers = expectedEncapStack iface.virtualIface := by
      simpa [virtualIface] using valid
    let header := { l2TunnelHeader iface with hopLimit := processing.l2TunnelHopLimit iface.routingIface }
    refine ⟨?_, header, ?_, ⟨?_, Or.inl rfl, rfl⟩,
      Or.inr ⟨iface, configured, rfl, ?_⟩, rfl, rfl⟩
    · simpa [L2TunnelBodies] using (show L2TunnelBodies c expectedEncapStack before.frame.body ∧
        ∃ sender ∈ c.l2Tunnels, iface.transmit = sender.transmit ∧
          before.frame.body.protectionLayers = expectedEncapStack sender.virtualIface from
          ⟨wellformed, iface, configured, rfl, atVirtual⟩)
    · simp [TunnelForwardingModel.l2TunnelFrame, mode, TunnelFrame.pushHeader, TunnelFrame.visibleHeader,
        EncapStack.visibleHeader, header, l2TunnelHeader]
    · simpa [DataPlaneForwarding.encapStackAfterIngress, EncapStack.protectionLayers] using atVirtual.trans same
    · exact ⟨rfl, (bounds iface.routingIface).2⟩
  case decapsulate iface body configured datapathStage owner unwrapped =>
    simp only [TunnelForwardingModel.restored_frame_body]
    obtain ⟨recursive, layers⟩ := unwrap_l2_tunnel_preserves_record conditions iface configured
      before.frame.body body
      ((l2_tunnel_bodies_without_headers c expectedEncapStack before.frame.body).mpr wellformed) unwrapped
    exact ⟨(l2_tunnel_bodies_without_headers c expectedEncapStack body).mp recursive, layers⟩

lemma _root_.TDN.L2Bridge.steps_preserves_headered_stack {c : TunnelForwardingModel} {expectedEncapStack : Nat → List Nat}
    (conditions : HeaderedLocalConditions c expectedEncapStack) (processing : HeaderProcessing)
    (mode : c.headerProcessing = some processing) (bounds : HeaderBounds processing)
    {before after : TunnelForwardingState} {action : TunnelForwardingAction} (execution : (action, after) ∈ L2Bridge.steps c before)
    (invariant : HeaderedStackInvariant c expectedEncapStack before) :
    HeaderedStackInvariant c expectedEncapStack after := by
  have coherent := invariant.1
  refine ⟨step_preserves_headers processing mode bounds (DeviceDatapath.Step.bridge execution) coherent, ?_⟩
  obtain ⟨wellformed, valid⟩ := invariant.2
  cases_component execution using L2Bridge.cases_steps
  case bridge next datapathStage member =>
    simp only [datapathStage] at valid
    exact ⟨wellformed, valid.trans (conditions.bridge before.iface next member)⟩
  case bridgeOutput next datapathStage member =>
    simp only [datapathStage] at valid
    exact ⟨wellformed, valid.trans (conditions.bridge before.iface next member)⟩

lemma _root_.TDN.L2Bridge.transmit_preserves_headered_stack {c : TunnelForwardingModel} {expectedEncapStack : Nat → List Nat}
    (conditions : HeaderedLocalConditions c expectedEncapStack) (processing : HeaderProcessing)
    (mode : c.headerProcessing = some processing) (bounds : HeaderBounds processing)
    {before after : TunnelForwardingState} {action : TunnelForwardingAction} (execution : (action, after) ∈ L2Bridge.transmit c before)
    (invariant : HeaderedStackInvariant c expectedEncapStack before) :
    HeaderedStackInvariant c expectedEncapStack after := by
  have coherent := invariant.1
  refine ⟨step_preserves_headers processing mode bounds (DeviceDatapath.Step.link execution) coherent, ?_⟩
  obtain ⟨wellformed, valid⟩ := invariant.2
  cases_component execution using L2Bridge.cases_transmit
  case linkTransmit next datapathStage linked =>
    simp only [datapathStage] at valid
    exact ⟨wellformed, valid.trans (conditions.linkTransmit before.iface next linked)⟩

lemma _root_.TDN.DeviceDatapath.deliver_preserves_headered_stack {c : TunnelForwardingModel} {expectedEncapStack : Nat → List Nat}
    (conditions : HeaderedLocalConditions c expectedEncapStack) (processing : HeaderProcessing)
    (mode : c.headerProcessing = some processing) (bounds : HeaderBounds processing)
    {before after : TunnelForwardingState} {action : TunnelForwardingAction} (execution : (action, after) ∈ DeviceDatapath.deliver c before)
    (invariant : HeaderedStackInvariant c expectedEncapStack before) :
    HeaderedStackInvariant c expectedEncapStack after := by
  have coherent := invariant.1
  refine ⟨step_preserves_headers processing mode bounds (DeviceDatapath.Step.deliver execution) coherent, ?_⟩
  obtain ⟨wellformed, valid⟩ := invariant.2
  cases_component execution using DeviceDatapath.cases_deliver
  case deliver header domain datapathStage plain recipient =>
    exact ⟨wellformed, by simp [plain, EncapStack.protectionLayers]⟩
  case deliverEthernet header domain datapathStage plain recipient =>
    exact ⟨wellformed, by simp [plain, EncapStack.protectionLayers]⟩

lemma headered_step_preserves_stack {c : TunnelForwardingModel} {expectedEncapStack : Nat → List Nat}
    (conditions : HeaderedLocalConditions c expectedEncapStack) (processing : HeaderProcessing)
    (mode : c.headerProcessing = some processing) (bounds : HeaderBounds processing)
    {before after : TunnelForwardingState} {action : TunnelForwardingAction} (step : DeviceDatapath.Step c before action after)
    (invariant : HeaderedStackInvariant c expectedEncapStack before) :
    HeaderedStackInvariant c expectedEncapStack after := by
  cases step with
  | receive member => exact DeviceDatapath.receive_preserves_headered_stack conditions processing mode bounds member invariant
  | routing member => exact IpRouting.steps_preserves_headered_stack conditions processing mode bounds member invariant
  | filter member => exact NetfilterAcl.steps_preserves_headered_stack conditions processing mode bounds member invariant
  | ipsec member => exact IpsecXfrm.steps_preserves_headered_stack conditions processing mode bounds member invariant
  | macsec member => exact MacsecSecY.steps_preserves_headered_stack conditions processing mode bounds member invariant
  | tunnel member => exact L2Tunnel.steps_preserves_headered_stack conditions processing mode bounds member invariant
  | bridge member => exact L2Bridge.steps_preserves_headered_stack conditions processing mode bounds member invariant
  | link member => exact L2Bridge.transmit_preserves_headered_stack conditions processing mode bounds member invariant
  | deliver member => exact DeviceDatapath.deliver_preserves_headered_stack conditions processing mode bounds member invariant
  | drop =>
    have coherent := invariant.1
    refine ⟨step_preserves_headers processing mode bounds DeviceDatapath.Step.drop coherent, ?_⟩
    obtain ⟨wellformed, valid⟩ := invariant.2
    exact ⟨wellformed, trivial⟩

theorem headered_traces_preserve_stack (c : TunnelForwardingModel) (expectedEncapStack : Nat → List Nat)
    (conditions : HeaderedLocalConditions c expectedEncapStack) (processing : HeaderProcessing)
    (mode : c.headerProcessing = some processing) (bounds : HeaderBounds processing)
    {start finish : TunnelForwardingState} {actions : List TunnelForwardingAction}
    (run : (DeviceDatapath.lts c).MTr start actions finish) (initial : HeaderedStackInvariant c expectedEncapStack start) :
    HeaderedStackInvariant c expectedEncapStack finish := by
  have preserved : (DeviceDatapath.lts c).TrInv (HeaderedStackInvariant c expectedEncapStack) := by
    intro before action after step valid
    exact headered_step_preserves_stack conditions processing mode bounds (step) valid
  exact Cslib.LTS.mtrInv_of_trInv preserved start actions finish run initial

end TDN.MultiProtocolForwarding
