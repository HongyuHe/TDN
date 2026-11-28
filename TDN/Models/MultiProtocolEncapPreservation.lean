import TDN.Models.MultiProtocolForwarding
import TDN.Models.Datapath.IpInterfaceConditions

namespace TDN.MultiProtocolForwarding
open LayeredFrame

def Processing (c : TunnelForwardingModel) (expectedEncapStack : Nat → List Nat) (s : TunnelForwardingState) : Prop :=
  s.frame.body.protectionLayers = DataPlaneForwarding.encapStackAfterIngress expectedEncapStack s.ingressIface s.authenticatedInboundPolicies ∧
  DataPlaneForwarding.LocalAuthentication c.ip expectedEncapStack s.ingressIface s.authenticatedInboundPolicies ∧
  c.ip.owner s.iface = c.ip.owner s.ingressIface

def Routed (c : TunnelForwardingModel) (s : TunnelForwardingState) (header : PacketPolicy.Packet) : Prop :=
  ∃ route, DataPlaneForwarding.SelectedFibRoute c.ip.routes route header ∧
    route.ingress = s.ingressIface ∧ route.egress = s.iface

def l2TunnelHeader (iface : L2TunnelIface) : PacketPolicy.Packet :=
  mkOuterHeader iface.transmit.source iface.transmit.destination iface.transmit.networkProtocol
    iface.transmit.sourcePort iface.transmit.destinationPort

def LocalHeader (c : TunnelForwardingModel) (entry : Nat) (header : PacketPolicy.Packet) : Prop :=
  c.ip.canOriginateTraffic entry ∨
  ∃ iface ∈ c.l2Tunnels, iface.routingIface = entry ∧ header = l2TunnelHeader iface

def AcceptedHook (c : TunnelForwardingModel) (s : TunnelForwardingState) (header : PacketPolicy.Packet) : Prop :=
  PacketPolicy.AclAllows (c.ip.forwardRules s.iface) (c.ip.forwardDefaultPolicy s.iface)
    (policyHeader c s header) ∨
  (s.authenticatedInboundPolicies = [] ∧ LocalHeader c s.ingressIface header ∧
    PacketPolicy.AclAllows (c.ip.outputRules s.iface) (c.ip.outputDefaultPolicy s.iface)
      (policyHeader c s header))

def L2TunnelBodies (c : TunnelForwardingModel) (expectedEncapStack : Nat → List Nat) : EncapStack → Prop
  | .datagram _ | .ethernet _ => True
  | .macsecWithOptions _ _ _ _ => False
  | .ipsec _ body => L2TunnelBodies c expectedEncapStack body
  | .macsecEncrypted association body => L2TunnelBodies c expectedEncapStack body ∧
      ∃ iface ∈ c.macsecPorts, iface.transmitAssociation = some association
  | .l2Tunnel endpoint body => L2TunnelBodies c expectedEncapStack body ∧
      ∃ iface ∈ c.l2Tunnels, endpoint = iface.transmit ∧
        body.protectionLayers = expectedEncapStack iface.virtualIface

def L2TunnelPeers (sender receiver : L2TunnelIface) : Prop :=
  sender.transmit.destination = receiver.transmit.source ∧
  sender.transmit.source = receiver.transmit.destination ∧
  sender.transmit.sourcePort = receiver.transmit.destinationPort ∧
  sender.transmit.destinationPort = receiver.transmit.sourcePort ∧
  sender.transmit.peerSession = receiver.localSession ∧
  sender.transmit.protocol = receiver.transmit.protocol ∧
  sender.transmit.networkProtocol = receiver.transmit.networkProtocol

structure LocalConditions (c : TunnelForwardingModel) (expectedEncapStack : Nat → List Nat) : Prop where
  legacyHeaders : c.headerProcessing = none
  ip : DataPlaneForwarding.IpEncapConditions c.ip expectedEncapStack
  linkTransmit : ∀ a b, c.physicalLink a b → expectedEncapStack a = expectedEncapStack b
  bridge : ∀ a b, c.bridge a b → expectedEncapStack a = expectedEncapStack b
  macTransmit : ∀ iface ∈ c.macsecPorts, ∀ association,
    iface.transmitAssociation = some association →
    association.tag :: expectedEncapStack iface.controlledPort = expectedEncapStack iface.commonPort
  macReceive : ∀ iface ∈ c.macsecPorts, ∀ association ∈ iface.receiveAssociations,
    association.tag :: expectedEncapStack iface.controlledPort = expectedEncapStack iface.commonPort
  macRoleAgreement : ∀ sender ∈ c.macsecPorts, ∀ transmitted,
    sender.transmitAssociation = some transmitted → ∀ receiver ∈ c.macsecPorts,
    ∀ association ∈ receiver.receiveAssociations, SameMACWireIdentity transmitted association →
    transmitted.tag = association.tag
  macSecure : ∀ iface ∈ c.macsecPorts,
    iface.settings.protectFrames = true ∧ iface.settings.encryptFrames = true ∧
    iface.settings.confidentialityOffset = 0 ∧ iface.isStrictValidation = true
  l2TunnelOutput : ∀ iface ∈ c.l2Tunnels,
    expectedEncapStack iface.virtualIface = expectedEncapStack iface.routingIface
  l2TunnelPolicy : ∀ l2Tunnel ∈ c.l2Tunnels, ∀ route,
    DataPlaneForwarding.SelectedFibRoute c.ip.routes route (l2TunnelHeader l2Tunnel) →
    route.ingress = l2Tunnel.routingIface →
    (DataPlaneForwarding.lookupSpdPolicies (c.ip.egressPolicies route.egress) (l2TunnelHeader l2Tunnel) = [] →
      expectedEncapStack l2Tunnel.routingIface = expectedEncapStack route.egress) ∧
    (∀ policy ∈ DataPlaneForwarding.lookupSpdPolicies (c.ip.egressPolicies route.egress) (l2TunnelHeader l2Tunnel),
      policy.tag :: expectedEncapStack l2Tunnel.routingIface = expectedEncapStack route.egress)
  l2TunnelPeers : ∀ sender ∈ c.l2Tunnels, ∀ receiver ∈ c.l2Tunnels,
    L2TunnelPeers sender receiver → expectedEncapStack sender.virtualIface = expectedEncapStack receiver.virtualIface

def ipsecOnly (tables : DataPlaneForwarding.DataPlaneModel) : TunnelForwardingModel where
  ip := tables
  macsecPorts := []
  l2Tunnels := []

lemma ipsec_only_local_conditions {tables : DataPlaneForwarding.DataPlaneModel} {stack : Nat → List Nat}
    (checked : DataPlaneForwarding.PerHopEncapConditions tables stack) :
    LocalConditions (ipsecOnly tables) stack := by
  refine ⟨rfl, checked.toIpEncapConditions, checked.link, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro ingress egress bridged
    exact checked.bridge ingress egress [] bridged (Or.inl rfl)
  all_goals simp [ipsecOnly]

def EncapStackConsistent (c : TunnelForwardingModel) (expectedEncapStack : Nat → List Nat) (s : TunnelForwardingState) : Prop :=
  L2TunnelBodies c expectedEncapStack s.frame.body ∧
  match s.datapathStage with
  | .received | .egressReady => s.frame.body.protectionLayers = expectedEncapStack s.iface
  | .ingress => ∃ header, s.frame.body.visibleHeader = some header ∧
      Processing c expectedEncapStack s ∧ s.ingressIface = s.iface
  | .localOutput => ∃ header, s.frame.body.visibleHeader = some header ∧
      Processing c expectedEncapStack s ∧ LocalHeader c s.ingressIface header ∧ s.authenticatedInboundPolicies = [] ∧ s.ingressIface = s.iface
  | .routed | .outputRouted => ∃ header, s.frame.body.visibleHeader = some header ∧
      Processing c expectedEncapStack s ∧ Routed c s header ∧
      (s.datapathStage = .outputRouted → LocalHeader c s.ingressIface header ∧ s.authenticatedInboundPolicies = [])
  | .filtered => ∃ header, s.frame.body.visibleHeader = some header ∧
      Processing c expectedEncapStack s ∧ Routed c s header ∧ AcceptedHook c s header
  | .encapsulated => s.frame.body.protectionLayers = expectedEncapStack s.iface ∧
      ∃ policy ∈ c.ip.egressPolicies s.iface, ∃ association previous,
        DataPlaneForwarding.saMatchesPolicy association policy ∧ s.frame.body = .ipsec (policy.saTuple association) previous
  | .localInput => ∃ header, s.frame.body.visibleHeader = some header ∧ Processing c expectedEncapStack s
  | .delivered => s.frame.body.protectionLayers = [] ∧
      ∀ header, s.frame.body = .datagram header → Processing c expectedEncapStack s
  | .dropped => True

def ipFrame (c : TunnelForwardingModel) (s : TunnelForwardingState) (header : PacketPolicy.Packet) : DataPlaneForwarding.IngressPacket :=
  { packet := { header with ingress := c.ip.interfaceName s.ingressIface, connectionState := s.conntrackState, l3PacketBytes := c.l3PacketBytes s.frame.body s.frame.payload },
    ingressIface := s.ingressIface }

lemma selected_route_metadata (routes : List DataPlaneForwarding.FibRoute) (route : DataPlaneForwarding.FibRoute)
    (first second : PacketPolicy.Packet) (same : first.destination = second.destination) :
    DataPlaneForwarding.SelectedFibRoute routes route first ↔ DataPlaneForwarding.SelectedFibRoute routes route second := by
  simp only [DataPlaneForwarding.SelectedFibRoute, DataPlaneForwarding.FibRoute.matches, same]

lemma hook_stack_effect_from_metadata {c : TunnelForwardingModel} {expectedEncapStack : Nat → List Nat}
    (conditions : LocalConditions c expectedEncapStack) (s : TunnelForwardingState) (header : PacketPolicy.Packet)
    (authentication : DataPlaneForwarding.LocalAuthentication c.ip expectedEncapStack s.ingressIface s.authenticatedInboundPolicies)
    (owner : c.ip.owner s.iface = c.ip.owner s.ingressIface) (routed : Routed c s header)
    (accepted : AcceptedHook c s header) :
    (DataPlaneForwarding.lookupSpdPolicies (c.ip.egressPolicies s.iface) header = [] →
      DataPlaneForwarding.encapStackAfterIngress expectedEncapStack s.ingressIface s.authenticatedInboundPolicies = expectedEncapStack s.iface) ∧
    (∀ policy ∈ DataPlaneForwarding.lookupSpdPolicies (c.ip.egressPolicies s.iface) header,
      policy.tag :: DataPlaneForwarding.encapStackAfterIngress expectedEncapStack s.ingressIface s.authenticatedInboundPolicies = expectedEncapStack s.iface) := by
  have routedView : DataPlaneForwarding.RoutedFrame c.ip s.iface (ipFrame c s header) := by
    obtain ⟨route, chosen, entry, exit⟩ := routed
    exact ⟨route, (selected_route_metadata _ _ _ _ rfl).mp chosen, entry, exit⟩
  have enteredView : (ipFrame c s header).ingressIface = s.ingressIface := rfl
  have selectors : DataPlaneForwarding.lookupSpdPolicies (c.ip.egressPolicies s.iface) (ipFrame c s header).packet =
      DataPlaneForwarding.lookupSpdPolicies (c.ip.egressPolicies s.iface) header := rfl
  have viewed : DataPlaneForwarding.policyPacket c.ip s.iface (ipFrame c s header) s.authenticatedInboundPolicies =
      policyHeader c s header := rfl
  rcases accepted with forward | ⟨empty, origin, output⟩
  · have effect := conditions.ip.forward s.iface (ipFrame c s header) s.authenticatedInboundPolicies routedView rfl
      authentication owner (viewed.symm ▸ forward)
    simpa only [selectors, enteredView] using effect
  · have outputView : DataPlaneForwarding.policyPacket c.ip s.iface (ipFrame c s header) [] =
        policyHeader c s header := by simpa only [empty] using viewed
    rcases origin with host | ⟨l2Tunnel, member, entry, same⟩
    · have effect := conditions.ip.output s.iface (ipFrame c s header) routedView host rfl
        owner (outputView.symm ▸ output)
      simpa only [selectors, empty, enteredView] using effect
    · obtain ⟨route, selected, routeEntry, routeExit⟩ := routed
      subst header
      have effect := conditions.l2TunnelPolicy l2Tunnel member route selected (routeEntry.trans entry.symm)
      simpa [DataPlaneForwarding.encapStackAfterIngress, empty, entry, routeExit] using effect

lemma hook_stack_effect {c : TunnelForwardingModel} {expectedEncapStack : Nat → List Nat}
    (conditions : LocalConditions c expectedEncapStack) (s : TunnelForwardingState) (header : PacketPolicy.Packet)
    (processing : Processing c expectedEncapStack s) (routed : Routed c s header)
    (accepted : AcceptedHook c s header) :
    (DataPlaneForwarding.lookupSpdPolicies (c.ip.egressPolicies s.iface) header = [] →
      DataPlaneForwarding.encapStackAfterIngress expectedEncapStack s.ingressIface s.authenticatedInboundPolicies = expectedEncapStack s.iface) ∧
    (∀ policy ∈ DataPlaneForwarding.lookupSpdPolicies (c.ip.egressPolicies s.iface) header,
      policy.tag :: DataPlaneForwarding.encapStackAfterIngress expectedEncapStack s.ingressIface s.authenticatedInboundPolicies = expectedEncapStack s.iface) :=
  hook_stack_effect_from_metadata conditions s header processing.2.1 processing.2.2 routed accepted

lemma unwrap_l2_tunnel_preserves_record {c : TunnelForwardingModel} {expectedEncapStack : Nat → List Nat}
    (conditions : LocalConditions c expectedEncapStack) (receiver : L2TunnelIface)
    (configured : receiver ∈ c.l2Tunnels) (before after : EncapStack)
    (valid : L2TunnelBodies c expectedEncapStack before)
    (unwrapped : unwrapL2Tunnel receiver.transmit.source receiver.transmit.destination
      receiver.transmit.destinationPort receiver.transmit.sourcePort receiver.localSession before receiver.transmit.protocol receiver.transmit.networkProtocol = some after) :
    L2TunnelBodies c expectedEncapStack after ∧ after.protectionLayers = expectedEncapStack receiver.virtualIface := by
  cases before <;> simp only [unwrapL2Tunnel] at unwrapped
  all_goals try cases unwrapped
  case l2Tunnel endpoint body =>
    split at unwrapped
    next matched =>
      cases unwrapped
      obtain ⟨recursive, sender, member, same, layers⟩ := valid
      subst endpoint
      exact ⟨recursive, layers.trans (conditions.l2TunnelPeers sender member receiver configured matched)⟩
    next missed => cases unwrapped

lemma _root_.TDN.DeviceDatapath.receive_preserves_stack {c : TunnelForwardingModel} {expectedEncapStack : Nat → List Nat}
    (conditions : LocalConditions c expectedEncapStack) {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (execution : (action, after) ∈ DeviceDatapath.receive c before) (invariant : EncapStackConsistent c expectedEncapStack before) :
    EncapStackConsistent c expectedEncapStack after := by
  have mode := conditions.legacyHeaders
  obtain ⟨wellformed, valid⟩ := invariant
  cases_component execution using DeviceDatapath.cases_receive
  case receive header datapathStage visible tracking =>
    simp only [TunnelForwardingModel.visibleHeader, mode] at visible

    simp only [datapathStage] at valid
    refine ⟨wellformed, header, visible, ?_, rfl⟩
    exact ⟨by simpa [DataPlaneForwarding.encapStackAfterIngress] using valid, Or.inl rfl, rfl⟩

lemma _root_.TDN.IpRouting.steps_preserves_stack {c : TunnelForwardingModel} {expectedEncapStack : Nat → List Nat}
    (conditions : LocalConditions c expectedEncapStack) {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (execution : (action, after) ∈ IpRouting.steps c before) (invariant : EncapStackConsistent c expectedEncapStack before) :
    EncapStackConsistent c expectedEncapStack after := by
  have mode := conditions.legacyHeaders
  obtain ⟨wellformed, valid⟩ := invariant
  cases_component execution using IpRouting.cases_steps
  case routeDecision header route datapathStage visible permission =>
    obtain ⟨chosen, entry⟩ := permission
    simp only [TunnelForwardingModel.visibleHeader, mode] at visible
    simp only [TunnelForwardingModel.forwardedFrame, mode]

    simp only [datapathStage] at valid
    obtain ⟨h, hv, processing, entered⟩ := valid
    have same : h = header := Option.some.inj (hv.symm.trans visible)
    subst h
    refine ⟨wellformed, header, visible, ⟨processing.1, processing.2.1, ?_⟩,
      ⟨route, chosen, entry.trans entered.symm, rfl⟩, ?_⟩
    · exact (conditions.ip.routeOwner route chosen.1).trans
        (by simpa [entry] using processing.2.2)
    · intro impossible; cases impossible
  case routeLocalOutputDecision header route datapathStage visible permission =>
    obtain ⟨chosen, entry⟩ := permission
    simp only [TunnelForwardingModel.visibleHeader, mode] at visible

    simp only [datapathStage] at valid
    obtain ⟨h, hv, processing, origin, empty, entered⟩ := valid
    have same : h = header := Option.some.inj (hv.symm.trans visible)
    subst h
    refine ⟨wellformed, header, visible, ⟨processing.1, processing.2.1, ?_⟩,
      ⟨route, chosen, entry.trans entered.symm, rfl⟩, fun _ => ⟨origin, empty⟩⟩
    exact (conditions.ip.routeOwner route chosen.1).trans
      (by simpa [entry] using processing.2.2)
  case routeOuterPacketDecision header route datapathStage visible permission =>
    obtain ⟨chosen, entry⟩ := permission
    simp only [TunnelForwardingModel.visibleHeader, mode] at visible

    simp only [datapathStage] at valid
    obtain ⟨stack, policy, member, association, body, bound, encrypted⟩ := valid
    have destination : header.destination = policy.receiver := by
      simp only [encrypted, EncapStack.visibleHeader, Option.some.injEq] at visible
      rw [← visible]
      exact bound.2.2.1
    have head : (expectedEncapStack before.iface).head? = some policy.tag := by
      rw [← stack, encrypted]
      rfl
    exact ⟨wellformed, stack.trans
      (conditions.ip.routeOuterPacket before.iface policy member head header destination route chosen entry)⟩

lemma _root_.TDN.NetfilterAcl.steps_preserves_stack {c : TunnelForwardingModel} {expectedEncapStack : Nat → List Nat}
    (conditions : LocalConditions c expectedEncapStack) {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (execution : (action, after) ∈ NetfilterAcl.steps c before) (invariant : EncapStackConsistent c expectedEncapStack before) :
    EncapStackConsistent c expectedEncapStack after := by
  have mode := conditions.legacyHeaders
  obtain ⟨wellformed, valid⟩ := invariant
  cases_component execution using NetfilterAcl.cases_steps
  case forwardFilterDecision header datapathStage visible permission =>
    have accepted := permission
    simp only [TunnelForwardingModel.visibleHeader, mode] at visible

    simp only [datapathStage] at valid
    obtain ⟨h, hv, processing, routed, _⟩ := valid
    have same : h = header := Option.some.inj (hv.symm.trans visible)
    subst h
    exact ⟨wellformed, header, visible, processing, routed, Or.inl accepted⟩
  case outputFilterDecision header datapathStage visible permission =>
    have accepted := permission
    simp only [TunnelForwardingModel.visibleHeader, mode] at visible

    simp only [datapathStage] at valid
    obtain ⟨h, hv, processing, routed, origin⟩ := valid
    have same : h = header := Option.some.inj (hv.symm.trans visible)
    subst h
    obtain ⟨origin, empty⟩ := origin trivial
    exact ⟨wellformed, header, visible, processing, routed, Or.inr ⟨empty, origin, accepted⟩⟩
  case inputFilterDecision header datapathStage visible permission =>
    obtain ⟨addressed, accepted⟩ := permission
    simp only [TunnelForwardingModel.visibleHeader, mode] at visible

    simp only [datapathStage] at valid
    obtain ⟨h, hv, processing, _⟩ := valid
    exact ⟨wellformed, h, hv, processing⟩

lemma _root_.TDN.IpsecXfrm.steps_preserves_stack {c : TunnelForwardingModel} {expectedEncapStack : Nat → List Nat}
    (conditions : LocalConditions c expectedEncapStack) {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (execution : (action, after) ∈ IpsecXfrm.steps c before) (invariant : EncapStackConsistent c expectedEncapStack before) :
    EncapStackConsistent c expectedEncapStack after := by
  have mode := conditions.legacyHeaders
  obtain ⟨wellformed, valid⟩ := invariant
  cases_component execution using IpsecXfrm.cases_steps
  case encryptIPsecDecision header policy association datapathStage visible permission =>
    obtain ⟨selected, installed, bound⟩ := permission
    simp only [TunnelForwardingModel.visibleHeader, mode] at visible
    simp only [TunnelForwardingModel.ipsecFrame, mode]

    simp only [datapathStage] at valid
    obtain ⟨h, hv, processing, routed, accepted⟩ := valid
    have same : h = header := Option.some.inj (hv.symm.trans visible)
    subst h
    have effect := (hook_stack_effect conditions before header processing routed accepted).2 policy selected
    refine ⟨wellformed, ?_, policy, (DataPlaneForwarding.matched_policy_is_configured selected).1,
      association, before.frame.body, bound, rfl⟩
    exact (congrArg (List.cons policy.tag) processing.1).trans effect
  case forwardWithoutEncapDecision header datapathStage visible permission =>
    have noPolicy := permission
    simp only [TunnelForwardingModel.visibleHeader, mode] at visible

    simp only [datapathStage] at valid
    obtain ⟨h, hv, processing, routed, accepted⟩ := valid
    have same : h = header := Option.some.inj (hv.symm.trans visible)
    subst h
    exact ⟨wellformed, processing.1.trans
      ((hook_stack_effect conditions before header processing routed accepted).1 noPolicy)⟩
  case decryptIPsecDecision policy association body header datapathStage encrypted visible permission tracking =>
    obtain ⟨configured, installed, bound, selected⟩ := permission
    simp only [TunnelForwardingModel.restoredFrame, mode]

    simp only [datapathStage] at valid
    have recursive : L2TunnelBodies c expectedEncapStack body := by simpa [encrypted, L2TunnelBodies] using wellformed
    have stack : policy.tag :: body.protectionLayers = expectedEncapStack before.iface := by
      simpa [encrypted, EncapStack.protectionLayers, DataPlaneForwarding.IpsecPolicy.saTuple] using valid
    refine ⟨recursive, header, visible, ⟨?_, ?_, rfl⟩, rfl⟩
    · simpa [DataPlaneForwarding.encapStackAfterIngress] using congrArg List.tail stack
    · exact Or.inr ⟨policy, configured, rfl, body.protectionLayers, stack.symm⟩

lemma _root_.TDN.MacsecSecY.steps_preserves_stack {c : TunnelForwardingModel} {expectedEncapStack : Nat → List Nat}
    (conditions : LocalConditions c expectedEncapStack) {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (execution : (action, after) ∈ MacsecSecY.steps c before) (invariant : EncapStackConsistent c expectedEncapStack before) :
    EncapStackConsistent c expectedEncapStack after := by
  have mode := conditions.legacyHeaders
  obtain ⟨wellformed, valid⟩ := invariant
  cases_component execution using MacsecSecY.cases_steps
  case encryptMACsec iface association configured datapathStage logical emits =>
    simp only [TunnelForwardingModel.encryptedMacsecFrame, mode]

    simp only [datapathStage] at valid
    refine ⟨⟨wellformed, iface, configured, emits.1⟩, ?_⟩
    simp only [datapathStage]
    exact (congrArg (List.cons association.tag) valid).trans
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
    simp only [TunnelForwardingModel.restoredFrame, mode]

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
    refine ⟨recursive, ?_⟩
    simpa [datapathStage] using congrArg List.tail stack
  case uncheckedMACsec iface configured datapathStage physical unchecked =>
    have checked := (conditions.macSecure iface configured).2.2.2
    simp [checked] at unchecked

lemma _root_.TDN.L2Tunnel.steps_preserves_stack {c : TunnelForwardingModel} {expectedEncapStack : Nat → List Nat}
    (conditions : LocalConditions c expectedEncapStack) {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (execution : (action, after) ∈ L2Tunnel.steps c before) (invariant : EncapStackConsistent c expectedEncapStack before) :
    EncapStackConsistent c expectedEncapStack after := by
  have mode := conditions.legacyHeaders
  obtain ⟨wellformed, valid⟩ := invariant
  cases_component execution using L2Tunnel.cases_steps
  case encapsulate iface configured datapathStage virtualIface =>
    simp only [TunnelForwardingModel.l2TunnelFrame, mode]

    simp only [datapathStage] at valid
    have same := conditions.l2TunnelOutput iface configured
    have atVirtual : before.frame.body.protectionLayers = expectedEncapStack iface.virtualIface := by simpa [virtualIface] using valid
    refine ⟨⟨wellformed, iface, configured, rfl, atVirtual⟩,
      mkOuterHeader iface.transmit.source iface.transmit.destination iface.transmit.networkProtocol
        iface.transmit.sourcePort iface.transmit.destinationPort, rfl,
      ⟨?_, Or.inl rfl, rfl⟩, Or.inr ⟨iface, configured, rfl, rfl⟩, rfl, rfl⟩
    simpa [DataPlaneForwarding.encapStackAfterIngress, EncapStack.protectionLayers] using atVirtual.trans same
  case decapsulate iface body configured datapathStage owner unwrapped =>
    simp only [TunnelForwardingModel.restoredFrame, mode]

    obtain ⟨recursive, layers⟩ := unwrap_l2_tunnel_preserves_record conditions iface configured
      before.frame.body body wellformed unwrapped
    exact ⟨recursive, layers⟩

lemma _root_.TDN.L2Bridge.steps_preserves_stack {c : TunnelForwardingModel} {expectedEncapStack : Nat → List Nat}
    (conditions : LocalConditions c expectedEncapStack) {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (execution : (action, after) ∈ L2Bridge.steps c before) (invariant : EncapStackConsistent c expectedEncapStack before) :
    EncapStackConsistent c expectedEncapStack after := by
  have mode := conditions.legacyHeaders
  obtain ⟨wellformed, valid⟩ := invariant
  cases_component execution using L2Bridge.cases_steps
  case bridge next datapathStage member =>
    simp only [datapathStage] at valid
    exact ⟨wellformed, valid.trans (conditions.bridge before.iface next member)⟩
  case bridgeOutput next datapathStage member =>
    simp only [datapathStage] at valid
    exact ⟨wellformed, valid.trans (conditions.bridge before.iface next member)⟩

lemma _root_.TDN.L2Bridge.transmit_preserves_stack {c : TunnelForwardingModel} {expectedEncapStack : Nat → List Nat}
    (conditions : LocalConditions c expectedEncapStack) {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (execution : (action, after) ∈ L2Bridge.transmit c before) (invariant : EncapStackConsistent c expectedEncapStack before) :
    EncapStackConsistent c expectedEncapStack after := by
  have mode := conditions.legacyHeaders
  obtain ⟨wellformed, valid⟩ := invariant
  cases_component execution using L2Bridge.cases_transmit
  case linkTransmit next datapathStage linked =>
    simp only [datapathStage] at valid
    exact ⟨wellformed, valid.trans (conditions.linkTransmit before.iface next linked)⟩

lemma _root_.TDN.DeviceDatapath.deliver_preserves_stack {c : TunnelForwardingModel} {expectedEncapStack : Nat → List Nat}
    (conditions : LocalConditions c expectedEncapStack) {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (execution : (action, after) ∈ DeviceDatapath.deliver c before) (invariant : EncapStackConsistent c expectedEncapStack before) :
    EncapStackConsistent c expectedEncapStack after := by
  have mode := conditions.legacyHeaders
  obtain ⟨wellformed, valid⟩ := invariant
  cases_component execution using DeviceDatapath.cases_deliver
  case deliver header domain datapathStage plain recipient =>
    simp only [datapathStage] at valid
    obtain ⟨_, _, processing⟩ := valid
    exact ⟨wellformed, by simp [plain, EncapStack.protectionLayers], fun _ _ => processing⟩
  case deliverEthernet header domain datapathStage plain recipient =>
    exact ⟨wellformed, by simp [plain, EncapStack.protectionLayers]⟩

lemma step_preserves_stack {c : TunnelForwardingModel} {expectedEncapStack : Nat → List Nat}
    (conditions : LocalConditions c expectedEncapStack) {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (step : DeviceDatapath.Step c before action after) (invariant : EncapStackConsistent c expectedEncapStack before) :
    EncapStackConsistent c expectedEncapStack after := by
  cases step with
  | receive member => exact DeviceDatapath.receive_preserves_stack conditions member invariant
  | routing member => exact IpRouting.steps_preserves_stack conditions member invariant
  | filter member => exact NetfilterAcl.steps_preserves_stack conditions member invariant
  | ipsec member => exact IpsecXfrm.steps_preserves_stack conditions member invariant
  | macsec member => exact MacsecSecY.steps_preserves_stack conditions member invariant
  | tunnel member => exact L2Tunnel.steps_preserves_stack conditions member invariant
  | bridge member => exact L2Bridge.steps_preserves_stack conditions member invariant
  | link member => exact L2Bridge.transmit_preserves_stack conditions member invariant
  | deliver member => exact DeviceDatapath.deliver_preserves_stack conditions member invariant
  | drop =>
    have mode := conditions.legacyHeaders
    obtain ⟨wellformed, valid⟩ := invariant
    exact ⟨wellformed, trivial⟩

theorem all_traces_preserve_stack (c : TunnelForwardingModel) (expectedEncapStack : Nat → List Nat)
    (conditions : LocalConditions c expectedEncapStack) {start finish : TunnelForwardingState} {actions : List TunnelForwardingAction}
    (run : (DeviceDatapath.lts c).MTr start actions finish) (initial : EncapStackConsistent c expectedEncapStack start) :
    EncapStackConsistent c expectedEncapStack finish := by
  have preserved : (DeviceDatapath.lts c).TrInv (EncapStackConsistent c expectedEncapStack) :=
    fun _ _ _ step valid => step_preserves_stack conditions (step) valid
  exact Cslib.LTS.mtrInv_of_trInv preserved start actions finish run initial

end TDN.MultiProtocolForwarding
