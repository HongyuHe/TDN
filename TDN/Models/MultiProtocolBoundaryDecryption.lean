import TDN.Models.MultiProtocolEncryptionEvents
import TDN.Models.SubgraphScopedTraces

namespace TDN.MultiProtocolForwarding
open LayeredFrame

def l2TunnelReceiveHeader (iface : L2TunnelIface) : PacketPolicy.Packet :=
  mkOuterHeader iface.transmit.destination iface.transmit.source iface.transmit.networkProtocol
    iface.transmit.destinationPort iface.transmit.sourcePort

def l2TunnelInputPacket (c : TunnelForwardingModel) (entry : Nat) (tracking : String)
    (l3PacketBytes : Option Nat) (iface : L2TunnelIface) : PacketPolicy.Packet :=
  { l2TunnelReceiveHeader iface with
    ingress := c.ip.interfaceName entry, egress := c.ip.interfaceName entry,
    matchedInboundPolicyIds := [],
    matchedOutboundPolicyIds := (DataPlaneForwarding.lookupSpdPolicies (c.ip.egressPolicies entry)
      (l2TunnelReceiveHeader iface)).map DataPlaneForwarding.IpsecPolicy.id,
    connectionState := tracking, l3PacketBytes := l3PacketBytes }

def L2TunnelInputCheck (c : TunnelForwardingModel) (expectedEncapStack : Nat → List Nat) (tag : Nat) : Prop :=
  ∀ iface ∈ c.l2Tunnels, ∀ entry tracking l3PacketBytes,
    c.ip.owner entry = c.ip.owner iface.routingIface →
    tag ∈ expectedEncapStack entry →
    PacketPolicy.AclAllows (c.ip.inputRules entry) (c.ip.inputDefaultPolicy entry)
      (l2TunnelInputPacket c entry tracking l3PacketBytes iface) →
    tag ∈ expectedEncapStack iface.virtualIface

lemma successful_unwrap_has_receiving_header (iface : L2TunnelIface) (before after : EncapStack)
    (unwrapped : unwrapL2Tunnel iface.transmit.source iface.transmit.destination
      iface.transmit.destinationPort iface.transmit.sourcePort iface.localSession before iface.transmit.protocol iface.transmit.networkProtocol = some after) :
    before.visibleHeader = some (l2TunnelReceiveHeader iface) := by
  cases before <;> simp only [unwrapL2Tunnel] at unwrapped
  all_goals try cases unwrapped
  case l2Tunnel endpoint body =>
    split at unwrapped
    next matched =>
      obtain ⟨destination, source, sourcePort, destinationPort, session, protocol, networkProtocol⟩ := matched
      simp only [EncapStack.visibleHeader, l2TunnelReceiveHeader, destination, source, sourcePort, destinationPort, networkProtocol]
    next missed => cases unwrapped

def UndecryptedRegion (c : TunnelForwardingModel) (expectedEncapStack : Nat → List Nat) (tag : Nat) (s : TunnelForwardingState) : Prop :=
  s.authenticatedInboundPolicies = [] ∧
  match s.datapathStage with
  | .received | .egressReady => tag ∈ expectedEncapStack s.iface
  | .ingress => ∃ header, s.frame.body.visibleHeader = some header ∧
      c.ip.owner s.iface = c.ip.owner s.ingressIface ∧ s.ingressIface = s.iface ∧
      tag ∈ expectedEncapStack s.ingressIface
  | .localOutput => ∃ header, s.frame.body.visibleHeader = some header ∧
      c.ip.owner s.iface = c.ip.owner s.ingressIface ∧ s.ingressIface = s.iface ∧
      LocalHeader c s.ingressIface header ∧ tag ∈ expectedEncapStack s.ingressIface
  | .routed | .outputRouted => ∃ header, s.frame.body.visibleHeader = some header ∧
      c.ip.owner s.iface = c.ip.owner s.ingressIface ∧ Routed c s header ∧
      (s.datapathStage = .outputRouted → LocalHeader c s.ingressIface header) ∧
      tag ∈ expectedEncapStack s.ingressIface
  | .filtered => ∃ header, s.frame.body.visibleHeader = some header ∧
      c.ip.owner s.iface = c.ip.owner s.ingressIface ∧ Routed c s header ∧
      AcceptedHook c s header ∧ tag ∈ expectedEncapStack s.ingressIface
  | .encapsulated => tag ∈ expectedEncapStack s.iface ∧
      ∃ policy ∈ c.ip.egressPolicies s.iface, ∃ association previous,
        DataPlaneForwarding.saMatchesPolicy association policy ∧
        s.frame.body = .ipsec (policy.saTuple association) previous ∧
        (expectedEncapStack s.iface).head? = some policy.tag
  | .localInput => ∃ header, s.frame.body.visibleHeader = some header ∧
      s.ingressIface = s.iface ∧ tag ∈ expectedEncapStack s.ingressIface ∧
      PacketPolicy.AclAllows (c.ip.inputRules s.iface) (c.ip.inputDefaultPolicy s.iface)
        (policyHeader c s header)
  | .delivered | .dropped => True

lemma nondecryption_preserves_region {c : TunnelForwardingModel} {expectedEncapStack : Nat → List Nat} {tag : Nat}
    (conditions : LocalConditions c expectedEncapStack) (l2TunnelCheck : L2TunnelInputCheck c expectedEncapStack tag)
    {before after : TunnelForwardingState} {action : TunnelForwardingAction} (step : DeviceDatapath.Step c before action after)
    (notDecrypt : ¬ IsDecryption action) (wellformed : L2TunnelBodies c expectedEncapStack before.frame.body)
    (invariant : UndecryptedRegion c expectedEncapStack tag before) :
    UndecryptedRegion c expectedEncapStack tag after := by
  have mode := conditions.legacyHeaders
  cases_datapath step
  case receive header datapathStage visible tracking =>
    simp only [TunnelForwardingModel.visibleHeader, mode] at visible

    simp only [UndecryptedRegion, datapathStage] at invariant ⊢
    exact ⟨trivial, header, visible, trivial, trivial, invariant.2⟩
  case routeDecision header route datapathStage visible permission =>
    obtain ⟨chosen, entry⟩ := permission
    simp only [TunnelForwardingModel.visibleHeader, mode] at visible
    simp only [TunnelForwardingModel.forwardedFrame, mode]

    simp only [UndecryptedRegion, datapathStage] at invariant ⊢
    obtain ⟨empty, h, hv, owner, entered, member⟩ := invariant
    have same : h = header := Option.some.inj (hv.symm.trans visible)
    subst h
    refine ⟨empty, header, visible, ?_, ⟨route, chosen, entry.trans entered.symm, rfl⟩,
      (fun impossible => by cases impossible), member⟩
    exact (conditions.ip.routeOwner route chosen.1).trans (entry ▸ owner)
  case routeLocalOutputDecision header route datapathStage visible permission =>
    obtain ⟨chosen, entry⟩ := permission
    simp only [TunnelForwardingModel.visibleHeader, mode] at visible

    simp only [UndecryptedRegion, datapathStage] at invariant ⊢
    obtain ⟨empty, h, hv, owner, entered, origin, member⟩ := invariant
    have same : h = header := Option.some.inj (hv.symm.trans visible)
    subst h
    refine ⟨empty, header, visible, ?_, ⟨route, chosen, entry.trans entered.symm, rfl⟩,
      (fun _ => origin), member⟩
    exact (conditions.ip.routeOwner route chosen.1).trans (entry ▸ owner)
  case forwardFilterDecision header datapathStage visible permission =>
    have accepted := permission
    simp only [TunnelForwardingModel.visibleHeader, mode] at visible

    simp only [UndecryptedRegion, datapathStage] at invariant ⊢
    obtain ⟨empty, h, hv, owner, routed, origin, member⟩ := invariant
    have same : h = header := Option.some.inj (hv.symm.trans visible)
    subst h
    exact ⟨empty, header, visible, owner, routed, Or.inl accepted, member⟩
  case outputFilterDecision header datapathStage visible permission =>
    have accepted := permission
    simp only [TunnelForwardingModel.visibleHeader, mode] at visible

    simp only [UndecryptedRegion, datapathStage] at invariant ⊢
    obtain ⟨empty, h, hv, owner, routed, origin, member⟩ := invariant
    have same : h = header := Option.some.inj (hv.symm.trans visible)
    subst h
    exact ⟨empty, header, visible, owner, routed, Or.inr ⟨empty, origin trivial, accepted⟩, member⟩
  case encryptIPsecDecision header policy association datapathStage visible permission =>
    obtain ⟨selected, installed, bound⟩ := permission
    simp only [TunnelForwardingModel.visibleHeader, mode] at visible
    simp only [TunnelForwardingModel.ipsecFrame, mode]

    simp only [UndecryptedRegion, datapathStage] at invariant ⊢
    obtain ⟨empty, h, hv, owner, routed, accepted, member⟩ := invariant
    have same : h = header := Option.some.inj (hv.symm.trans visible)
    subst h
    have effect := (hook_stack_effect_from_metadata conditions before header (Or.inl empty)
      owner routed accepted).2 policy selected
    have equal : policy.tag :: expectedEncapStack before.ingressIface = expectedEncapStack before.iface := by
      simpa [DataPlaneForwarding.encapStackAfterIngress, empty] using effect
    refine ⟨empty, ?_, policy, (DataPlaneForwarding.matched_policy_is_configured selected).1,
      association, before.frame.body, bound, rfl, ?_⟩
    · rw [← equal]; exact List.mem_cons_of_mem _ member
    · rw [← equal]; rfl
  case routeOuterPacketDecision header route datapathStage visible permission =>
    obtain ⟨chosen, entry⟩ := permission
    simp only [TunnelForwardingModel.visibleHeader, mode] at visible

    simp only [UndecryptedRegion, datapathStage] at invariant ⊢
    obtain ⟨empty, member, policy, configured, association, body, bound, encrypted, head⟩ := invariant
    have destination : header.destination = policy.receiver := by
      simp only [encrypted, EncapStack.visibleHeader, Option.some.injEq] at visible
      rw [← visible]
      exact bound.2.2.1
    exact ⟨empty, (conditions.ip.routeOuterPacket before.iface policy configured head header destination route chosen entry) ▸ member⟩
  case forwardWithoutEncapDecision header datapathStage visible permission =>
    have noPolicy := permission
    simp only [TunnelForwardingModel.visibleHeader, mode] at visible

    simp only [UndecryptedRegion, datapathStage] at invariant ⊢
    obtain ⟨empty, h, hv, owner, routed, accepted, member⟩ := invariant
    have same : h = header := Option.some.inj (hv.symm.trans visible)
    subst h
    have effect := (hook_stack_effect_from_metadata conditions before header (Or.inl empty)
      owner routed accepted).1 noPolicy
    have equal : expectedEncapStack before.ingressIface = expectedEncapStack before.iface := by
      simpa [DataPlaneForwarding.encapStackAfterIngress, empty] using effect
    exact ⟨empty, equal ▸ member⟩
  case decryptIPsecDecision => exact False.elim (notDecrypt (Or.inl rfl))
  case inputFilterDecision header datapathStage visible permission =>
    obtain ⟨addressed, accepted⟩ := permission
    simp only [TunnelForwardingModel.visibleHeader, mode] at visible

    simp only [UndecryptedRegion, datapathStage] at invariant ⊢
    obtain ⟨empty, h, hv, owner, entered, member⟩ := invariant
    have same : h = header := Option.some.inj (hv.symm.trans visible)
    subst h
    exact ⟨empty, header, visible, entered, member, accepted⟩
  case deliver => exact ⟨invariant.1, trivial⟩
  case deliverEthernet => exact ⟨invariant.1, trivial⟩
  case linkTransmit next datapathStage linked =>
    simp only [UndecryptedRegion, datapathStage] at invariant ⊢
    exact ⟨trivial, (conditions.linkTransmit before.iface next linked) ▸ invariant.2⟩
  case bridge next datapathStage member =>
    simp only [UndecryptedRegion, datapathStage] at invariant ⊢
    exact ⟨invariant.1, (conditions.bridge before.iface next member) ▸ invariant.2⟩
  case bridgeOutput next datapathStage member =>
    simp only [UndecryptedRegion, datapathStage] at invariant ⊢
    exact ⟨invariant.1, (conditions.bridge before.iface next member) ▸ invariant.2⟩
  case encryptMACsec iface association configured datapathStage logical emits =>
    simp only [TunnelForwardingModel.encryptedMacsecFrame, mode]

    simp only [UndecryptedRegion, datapathStage] at invariant ⊢
    have member : tag ∈ expectedEncapStack iface.controlledPort := logical ▸ invariant.2
    rw [← conditions.macTransmit iface configured association emits.1]
    exact ⟨invariant.1, List.mem_cons_of_mem _ member⟩
  case unprotectedMACsec iface configured datapathStage logical enabled unprotected =>
    obtain ⟨protect, encrypt, zero, _⟩ := conditions.macSecure iface configured
    simp [protect] at unprotected
  case protectMACsec iface association configured datapathStage logical enabled protection installed limited =>
    obtain ⟨_, encrypt, zero, _⟩ := conditions.macSecure iface configured
    rcases limited with impossible | impossible
    · simp [encrypt] at impossible
    · exact False.elim (impossible zero)
  case validateMACsec iface association transmitted encryptFrames offset body configured datapathStage physical framed installed spi =>
    simp [framed, L2TunnelBodies] at wellformed
  case decryptMACsec => exact False.elim (notDecrypt (Or.inr rfl))
  case uncheckedMACsec iface configured datapathStage physical unchecked =>
    have strict := (conditions.macSecure iface configured).2.2.2
    simp [strict] at unchecked
  case encapsulate iface configured datapathStage virtualIface =>
    simp only [TunnelForwardingModel.l2TunnelFrame, mode]

    simp only [UndecryptedRegion, datapathStage] at invariant ⊢
    refine ⟨trivial, l2TunnelHeader iface, rfl, trivial, trivial, ?_, ?_⟩
    · exact Or.inr ⟨iface, configured, rfl, rfl⟩
    · exact (conditions.l2TunnelOutput iface configured) ▸ (virtualIface ▸ invariant.2)
  case decapsulate iface body configured datapathStage owner unwrapped =>
    simp only [TunnelForwardingModel.restoredFrame, mode]

    simp only [UndecryptedRegion, datapathStage] at invariant ⊢
    obtain ⟨empty, header, visible, entered, member, accepted⟩ := invariant
    have same : header = l2TunnelReceiveHeader iface :=
      Option.some.inj (visible.symm.trans (successful_unwrap_has_receiving_header iface _ _ unwrapped))
    subst header
    have input : PacketPolicy.AclAllows (c.ip.inputRules before.iface) (c.ip.inputDefaultPolicy before.iface)
        (l2TunnelInputPacket c before.iface before.conntrackState
          (c.l3PacketBytes before.frame.body before.frame.payload) iface) := by
      simpa only [policyHeader, DataPlaneForwarding.DataPlaneModel.aclPacket, l2TunnelInputPacket, entered, empty] using accepted
    exact ⟨trivial, l2TunnelCheck iface configured before.iface before.conntrackState
      (c.l3PacketBytes before.frame.body before.frame.payload) owner (entered ▸ member) input⟩
  case drop => exact ⟨invariant.1, trivial⟩

def BoundaryDecryption (c : TunnelForwardingModel) (tag : Nat) (left : TunnelForwardingState)
    (action : TunnelForwardingAction) (right : TunnelForwardingState) : Prop :=
  (action = .decryptIPsec ∧ ∃ policy ∈ c.ip.ingressPolicies left.iface,
    policy.tag = tag ∧ left.frame.body.protectionLayers = tag :: right.frame.body.protectionLayers) ∨
  (action = .decryptMACsec ∧ ∃ iface ∈ c.macsecPorts,
    left.iface = iface.commonPort ∧ right.iface = iface.controlledPort ∧
    ∃ association ∈ iface.receiveAssociations, association.tag = tag ∧
      ∃ transmitted body, left.frame.body = .macsecEncrypted transmitted body ∧
        right.frame.body = body ∧ SameMACWireIdentity transmitted association)

theorem inbound_crossing_has_actual_boundary_decryption
    (c : TunnelForwardingModel) (expectedEncapStack : Nat → List Nat) (tag component : Nat)
    (conditions : LocalConditions c expectedEncapStack) (l2TunnelCheck : L2TunnelInputCheck c expectedEncapStack tag)
    (ipTags : ∀ entry, c.ip.owner entry = component →
      ∀ policy ∈ c.ip.ingressPolicies entry, policy.tag = tag)
    (macTags : ∀ iface ∈ c.macsecPorts, c.ip.owner iface.commonPort = component →
      ∀ association ∈ iface.receiveAssociations, association.tag = tag)
    {before after : TunnelForwardingState} {actions : List TunnelForwardingAction}
    (run : (SubgraphScopedTraces.within (DeviceDatapath.lts c)
      (fun state => c.ip.owner state.iface = component)).MTr before actions after)
    (received : before.datapathStage = .received) (empty : before.authenticatedInboundPolicies = [])
    (wellformed : EncapStackConsistent c expectedEncapStack before)
    (outside : tag ∈ expectedEncapStack before.iface) (ready : after.datapathStage = .egressReady)
    (inside : tag ∉ expectedEncapStack after.iface) :
    TraceEvents.Contains (DeviceDatapath.lts c) before actions after
      (fun left action right => BoundaryDecryption c tag left action right ∧
        c.ip.owner left.iface = component ∧ left.frame.payload = before.frame.payload) := by
  have initial : UndecryptedRegion c expectedEncapStack tag before := by
    simpa [UndecryptedRegion, received] using And.intro empty outside
  have final : ¬ UndecryptedRegion c expectedEncapStack tag after := by
    intro valid
    exact inside (by simpa [UndecryptedRegion, ready] using valid.2)
  obtain ⟨earlier, later, left, action, right, sequence, first, step, last, good, bad⟩ :=
    TraceEvents.changing_predicate_has_event _
      (UndecryptedRegion c expectedEncapStack tag) run initial final
  have label : IsDecryption action := by
    by_contra absent
    have safe := all_traces_preserve_stack c expectedEncapStack conditions
      (SubgraphScopedTraces.project_trace _ _ first) wellformed
    exact bad (nondecryption_preserves_region conditions l2TunnelCheck (step.1) absent safe.1 good)
  have boundary : BoundaryDecryption c tag left action right := by
    have actual := step.1
    have owner := step.2.1
    cases_datapath actual <;> simp only [IsDecryption, reduceCtorEq, false_or, or_false] at label
    case decryptIPsecDecision policy association body header datapathStage encrypted visible permission tracking =>
      obtain ⟨configured, installed, bound, selected⟩ := permission
      have same := ipTags _ owner policy configured
      refine Or.inl ⟨rfl, policy, configured, same, ?_⟩
      simp [encrypted, EncapStack.protectionLayers, DataPlaneForwarding.IpsecPolicy.saTuple, same]
    case decryptMACsec iface association transmitted body configured datapathStage physical encrypted installed spi =>
      refine Or.inr ⟨rfl, iface, configured, physical, rfl, association, installed, ?_,
        transmitted, body, encrypted, (by simp), spi⟩
      exact macTags iface configured (physical ▸ owner) association installed
  exact ⟨earlier, later, left, action, right, sequence,
    SubgraphScopedTraces.project_trace _ _ first, step.1,
    SubgraphScopedTraces.project_trace _ _ last, boundary, step.2.1,
    (all_traces_preserve_payload c (SubgraphScopedTraces.project_trace _ _ first)).1⟩

end TDN.MultiProtocolForwarding
