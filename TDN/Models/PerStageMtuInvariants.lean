import TDN.Models.FirewallRuleLengthGuards
import TDN.Models.RecursiveEspWireCodec
import TDN.Models.HeaderAwareEncapPreservation
import TDN.Models.DecodedIpHeaderBounds

namespace TDN.MultiProtocolForwarding
open LayeredFrame IpsecFrameEncoding PacketSource

def BodySizeBudget (plaintextLimit : Nat → Nat) : EncapStack → Prop
  | .datagram header => NetworkTemplate header ∧ ∃ bytes,
      header.l3PacketBytes = some bytes ∧ bytes ≤ networkProtocolLimit header
  | .ethernet _ => True
  | .ipsec association contents => KnownIPv4SaTuple association ∧
      BodySizeBudget plaintextLimit contents ∧ ∃ bytes,
        networkLength contents = some bytes ∧ bytes ≤ plaintextLimit association.tag ∧
        PacketLength.alignedWireLength 4 2 52 (plaintextLimit association.tag) ≤ 65535
  | .macsecEncrypted _ _ | .macsecWithOptions _ _ _ _ | .l2Tunnel _ _ => False

lemma body_budget_has_length {limit : Nat → Nat} {body : EncapStack}
    (budget : BodySizeBudget limit body) (header : PacketPolicy.Packet)
    (visible : body.visibleHeader = some header) :
    ∃ bytes, networkLength body = some bytes ∧ (header.destination < 2^32 → bytes ≤ 65535) := by
  cases body with
  | datagram nominal =>
    have same : nominal = header := Option.some.inj visible
    subst nominal
    obtain ⟨bytes, length, upper⟩ := budget.2
    refine ⟨bytes, length, ?_⟩
    intro ipv4
    have source : header.source < 2^32 := by
      rcases budget.1 with first | second
      · exact first.1
      · have destination := second.2.2.1
        omega
    simpa only [networkProtocolLimit, source, ↓reduceIte] using upper
  | ethernet nominal => cases visible
  | ipsec association contents =>
    obtain ⟨known, inner, bytes, length, bound, maximum⟩ := budget
    refine ⟨PacketLength.alignedWireLength 4 2 52 bytes, ?_, ?_⟩
    · simp only [networkLength, length, Option.map_some]
    · intro _
      apply Nat.le_trans _ maximum
      unfold PacketLength.alignedWireLength
      omega
  | macsecEncrypted association contents => cases budget
  | macsecWithOptions association encryptFrames confidentialityOffset contents => cases budget
  | l2Tunnel endpoint contents => cases budget

lemma decoded_source_body_budget (source : EncodedDatagram) (decoded : source.Decoded)
    (limit : Nat → Nat) : BodySizeBudget limit source.body := by
  cases body : source.body with
  | datagram header =>
    obtain ⟨network, _, _, _, length⟩ := decoded_ip_header_properties source header body decoded
    have same := decoded
    simp only [EncodedDatagram.Decoded, body] at same
    exact ⟨network, source.Raw.length, same.2.1, length⟩
  | ethernet header => trivial
  | ipsec association contents => simp [EncodedDatagram.Decoded, body] at decoded
  | macsecEncrypted association contents => simp [EncodedDatagram.Decoded, body] at decoded
  | macsecWithOptions association encryptFrames confidentialityOffset contents => simp [EncodedDatagram.Decoded, body] at decoded
  | l2Tunnel endpoint contents => simp [EncodedDatagram.Decoded, body] at decoded


def AuthenticationSizeBound (configuration : TunnelForwardingModel) (limit : Nat → Nat) (state : TunnelForwardingState) : Prop :=
  ∀ bytes, configuration.l3PacketBytes state.frame.body state.frame.payload = some bytes →
    ∀ requestId ∈ state.authenticatedInboundPolicies, bytes ≤ limit requestId


def FilteredSizeBound (configuration : TunnelForwardingModel) (required : Nat → Bool)
    (mtu plaintextLimit : Nat → Nat) (state : TunnelForwardingState) (header : PacketPolicy.Packet) : Prop :=
  ∀ bytes, configuration.l3PacketBytes state.frame.body state.frame.payload = some bytes →
    (required state.iface = true → bytes ≤ mtu state.iface) ∧
    ∀ policy ∈ configuration.ip.egressPolicies state.iface,
      policy.matches header = true → bytes ≤ plaintextLimit policy.tag


def SizeRouted (configuration : TunnelForwardingModel) (state : TunnelForwardingState) (header : PacketPolicy.Packet) : Prop :=
  ∃ route ∈ configuration.ip.routes,
    route.ingress = state.ingressIface ∧ route.egress = state.iface ∧ route.matches header


def ReadySizeBound (configuration : TunnelForwardingModel) (required : Nat → Bool)
    (mtu : Nat → Nat) (state : TunnelForwardingState) : Prop :=
  required state.iface = true → ∀ bytes,
    configuration.l3PacketBytes state.frame.body state.frame.payload = some bytes → bytes ≤ mtu state.iface


def SizeInvariant (configuration : TunnelForwardingModel) (required : Nat → Bool)
    (mtu plaintextLimit authenticationLimit : Nat → Nat) (state : TunnelForwardingState) : Prop :=
  BodySizeBudget plaintextLimit state.frame.body ∧
  match state.datapathStage with
  | .ingress | .localOutput =>
      (∃ header, configuration.visibleHeader state.frame = some header) ∧
      AuthenticationSizeBound configuration authenticationLimit state ∧ state.ingressIface = state.iface
  | .routed | .outputRouted =>
      ∃ header, configuration.visibleHeader state.frame = some header ∧
        AuthenticationSizeBound configuration authenticationLimit state ∧ SizeRouted configuration state header
  | .filtered => ∃ header, configuration.visibleHeader state.frame = some header ∧
      FilteredSizeBound configuration required mtu plaintextLimit state header
  | .encapsulated => ∃ policy ∈ configuration.ip.egressPolicies state.iface,
      ∃ association ∈ configuration.ip.egressSAs state.iface,
        DataPlaneForwarding.saMatchesPolicy association policy ∧
        ∃ contents, state.frame.body = .ipsec (policy.saTuple association) contents
  | .egressReady => ReadySizeBound configuration required mtu state
  | _ => True

structure SizeChecks (configuration : TunnelForwardingModel) (required : Nat → Bool)
    (mtu plaintextLimit authenticationLimit : Nat → Nat) : Prop where
  noMAC : configuration.macsecPorts = []
  noL2Tunnels : configuration.l2Tunnels = []
  networkDefinition : ∀ body payload, configuration.l3PacketBytes body payload = networkLength body
  routeIPv4 : ∀ route ∈ configuration.ip.routes, route.destPrefixHigh < 2^32
  outboundIPv4 : ∀ iface policy association,
    policy ∈ configuration.ip.egressPolicies iface → association ∈ configuration.ip.egressSAs iface →
    DataPlaneForwarding.saMatchesPolicy association policy → KnownIPv4SaTuple (policy.saTuple association)
  plaintextMaximum : ∀ iface policy, policy ∈ configuration.ip.egressPolicies iface →
    PacketLength.alignedWireLength 4 2 52 (plaintextLimit policy.tag) ≤ 65535
  inboundLimit : ∀ iface policy, policy ∈ configuration.ip.ingressPolicies iface →
    plaintextLimit policy.tag ≤ authenticationLimit policy.id
  bridgeTarget : ∀ first last, configuration.bridge first last → required last = false
  forward : ∀ route ∈ configuration.ip.routes,
    (required route.egress = true ∨ configuration.ip.egressPolicies route.egress ≠ []) →
    configuration.ip.forwardDefaultPolicy route.egress = .deny ∧
    DataPlaneForwarding.SizedProgramChecks [] (configuration.ip.forwardRules route.egress) route
      (configuration.ip.interfaceName route.ingress) (configuration.ip.interfaceName route.egress)
      (required route.egress) (mtu route.egress) (configuration.ip.egressPolicies route.egress)
      authenticationLimit plaintextLimit
  output : ∀ route ∈ configuration.ip.routes,
    (required route.egress = true ∨ configuration.ip.egressPolicies route.egress ≠ []) →
    configuration.ip.outputDefaultPolicy route.egress = .deny ∧
    DataPlaneForwarding.SizedProgramChecks [] (configuration.ip.outputRules route.egress) route
      (configuration.ip.interfaceName route.ingress) (configuration.ip.interfaceName route.egress)
      (required route.egress) (mtu route.egress) (configuration.ip.egressPolicies route.egress)
      authenticationLimit plaintextLimit
  routeOuterPacket : ∀ iface policy, policy ∈ configuration.ip.egressPolicies iface →
    ∀ route ∈ configuration.ip.routes, route.ingress = iface →
    route.destPrefixLow ≤ policy.receiver → policy.receiver ≤ route.destPrefixHigh → required route.egress = true →
    PacketLength.alignedWireLength 4 2 52 (plaintextLimit policy.tag) ≤ mtu route.egress

lemma filtered_size_from_checks {configuration : TunnelForwardingModel} {required : Nat → Bool}
    {mtu plaintextLimit authenticationLimit : Nat → Nat}
    (checks : SizeChecks configuration required mtu plaintextLimit authenticationLimit)
    (processing : HeaderProcessing) (mode : configuration.headerProcessing = some processing)
    (state : TunnelForwardingState) (header : PacketPolicy.Packet) (coherent : state.frame.HeadersWellFormed)
    (budget : BodySizeBudget plaintextLimit state.frame.body)
    (visible : configuration.visibleHeader state.frame = some header)
    (authenticated : AuthenticationSizeBound configuration authenticationLimit state)
    (routed : SizeRouted configuration state header)
    (rules : List PacketPolicy.PacketAclRule) (fallback : Filter.Verdict)
    (checked : ∀ route ∈ configuration.ip.routes, route.egress = state.iface →
      (required route.egress = true ∨ configuration.ip.egressPolicies route.egress ≠ []) →
      fallback = .deny ∧ DataPlaneForwarding.SizedProgramChecks [] rules route
        (configuration.ip.interfaceName route.ingress) (configuration.ip.interfaceName route.egress)
        (required route.egress) (mtu route.egress) (configuration.ip.egressPolicies route.egress)
        authenticationLimit plaintextLimit)
    (accepted : PacketPolicy.AclAllows rules fallback (policyHeader configuration state header)) :
    FilteredSizeBound configuration required mtu plaintextLimit state header := by
  intro bytes length
  by_cases relevant : required state.iface = true ∨ configuration.ip.egressPolicies state.iface ≠ []
  · obtain ⟨route, member, entry, exit, matched⟩ := routed
    have certificate := checked route member exit (by simpa only [exit] using relevant)
    have destination : header.destination < 2^32 :=
      lt_of_le_of_lt matched.2 (checks.routeIPv4 route member)
    have actualVisible : state.frame.visibleHeader = some header := by
      simpa only [TunnelForwardingModel.visibleHeader, mode] using visible
    obtain ⟨nominal, nominalVisible, identity⟩ := state.frame.well_formed_visible coherent header actualVisible
    obtain ⟨actualBytes, actualLength, upper⟩ := body_budget_has_length budget nominal nominalVisible
    have sameBytes : actualBytes = bytes :=
      Option.some.inj (actualLength.symm.trans ((checks.networkDefinition _ _).symm.trans length))
    subst actualBytes
    have maximum : bytes ≤ 65535 := upper (by rw [← identity.destination]; exact destination)
    have result := DataPlaneForwarding.checked_program_size_bounds [] rules route
      (configuration.ip.interfaceName route.ingress) (configuration.ip.interfaceName route.egress)
      (required route.egress) (mtu route.egress) (configuration.ip.egressPolicies route.egress)
      authenticationLimit plaintextLimit certificate.2 (policyHeader configuration state header) bytes
      (by simp only [policyHeader, DataPlaneForwarding.DataPlaneModel.aclPacket, entry]) (by simp only [policyHeader, DataPlaneForwarding.DataPlaneModel.aclPacket, exit])
      (by simpa only [DataPlaneForwarding.FibRoute.matches, policyHeader, DataPlaneForwarding.DataPlaneModel.aclPacket] using matched) length maximum
      (authenticated bytes length) (by simp) (by simpa only [certificate.1] using accepted)
    refine ⟨by simpa only [exit] using result.1, ?_⟩
    intro policy member selected
    exact result.2 policy (by simpa only [exit] using member)
      (by
        unfold DataPlaneForwarding.IpsecPolicy.matches at selected ⊢
        apply decide_eq_true
        have holds := of_decide_eq_true selected
        exact holds)
  · have notRequired : required state.iface ≠ true := fun needed => relevant (Or.inl needed)
    have empty : configuration.ip.egressPolicies state.iface = [] := by
      by_contra nonempty
      exact relevant (Or.inr nonempty)
    exact ⟨fun needed => False.elim (notRequired needed), by simp [empty]⟩

lemma authentication_bound_empty (configuration : TunnelForwardingModel) (limit : Nat → Nat) (state : TunnelForwardingState)
    (empty : state.authenticatedInboundPolicies = []) : AuthenticationSizeBound configuration limit state := by
  intro bytes length requestId member
  simp only [empty, List.not_mem_nil] at member

lemma size_ready_if_not_required (configuration : TunnelForwardingModel) (required : Nat → Bool)
    (mtu : Nat → Nat) (state : TunnelForwardingState) (irrelevant : required state.iface = false) :
    ReadySizeBound configuration required mtu state := by
  intro needed
  rw [irrelevant] at needed
  contradiction


theorem device_step_preserves_size_budget {configuration : TunnelForwardingModel} {required : Nat → Bool}
    {mtu plaintextLimit authenticationLimit : Nat → Nat}
    (checks : SizeChecks configuration required mtu plaintextLimit authenticationLimit)
    (processing : HeaderProcessing) (mode : configuration.headerProcessing = some processing)
    {before after : TunnelForwardingState} {action : TunnelForwardingAction} (step : DeviceDatapath.Step configuration before action after)
    (coherent : before.frame.HeadersWellFormed)
    (invariant : SizeInvariant configuration required mtu plaintextLimit authenticationLimit before) :
    SizeInvariant configuration required mtu plaintextLimit authenticationLimit after := by
  obtain ⟨bodyBudget, phaseBudget⟩ := invariant
  cases_datapath step
  case receive header datapathStage visible tracking =>
    exact ⟨bodyBudget, ⟨header, visible⟩, authentication_bound_empty _ _ _ rfl, rfl⟩
  case routeDecision header route datapathStage visible permission =>
    obtain ⟨chosen, entry⟩ := permission
    simp only [datapathStage] at phaseBudget
    have actualVisible : before.frame.visibleHeader = some header := by
      simpa only [TunnelForwardingModel.visibleHeader, mode] using visible
    refine ⟨by simpa only [TunnelForwardingModel.forwarded_frame_body] using bodyBudget,
      { header with hopLimit := header.hopLimit - 1 }, ?_, ?_, ?_⟩
    · simpa only [TunnelForwardingModel.visibleHeader, mode, TunnelForwardingModel.forwardedFrame] using TunnelFrame.forwarded_visible actualVisible
    · simpa only [AuthenticationSizeBound, TunnelForwardingModel.forwarded_frame_body, TunnelFrame.forwarded_payload,
        TunnelForwardingModel.forwardedFrame, mode, TunnelFrame.forwarded_body] using phaseBudget.2.1
    · exact ⟨route, chosen.1, entry.trans phaseBudget.2.2.symm, rfl, chosen.2.1⟩
  case routeLocalOutputDecision header route datapathStage visible permission =>
    obtain ⟨chosen, entry⟩ := permission
    simp only [datapathStage] at phaseBudget
    exact ⟨bodyBudget, header, visible, phaseBudget.2.1,
      route, chosen.1, entry.trans phaseBudget.2.2.symm, rfl, chosen.2.1⟩
  case forwardFilterDecision header datapathStage visible permission =>
    have accepted := permission
    simp only [datapathStage] at phaseBudget
    obtain ⟨priorHeader, priorVisible, authenticated, routed⟩ := phaseBudget
    have same := Option.some.inj (priorVisible.symm.trans visible)
    subst priorHeader
    refine ⟨bodyBudget, header, visible, ?_⟩
    exact filtered_size_from_checks checks processing mode before header coherent bodyBudget
      visible authenticated routed _ _
      (fun route member exit relevant => by simpa only [exit] using checks.forward route member relevant) accepted
  case outputFilterDecision header datapathStage visible permission =>
    have accepted := permission
    simp only [datapathStage] at phaseBudget
    obtain ⟨priorHeader, priorVisible, authenticated, routed⟩ := phaseBudget
    have same := Option.some.inj (priorVisible.symm.trans visible)
    subst priorHeader
    refine ⟨bodyBudget, header, visible, ?_⟩
    exact filtered_size_from_checks checks processing mode before header coherent bodyBudget
      visible authenticated routed _ _
      (fun route member exit relevant => by simpa only [exit] using checks.output route member relevant) accepted
  case encryptIPsecDecision header policy association datapathStage visible permission =>
    obtain ⟨selected, installed, bound⟩ := permission
    simp only [datapathStage] at phaseBudget
    obtain ⟨priorHeader, priorVisible, filtered⟩ := phaseBudget
    have same := Option.some.inj (priorVisible.symm.trans visible)
    subst priorHeader
    have configured := DataPlaneForwarding.matched_policy_is_configured selected
    obtain ⟨nominal, nominalVisible, identity⟩ := before.frame.well_formed_visible coherent header
      (by simpa only [TunnelForwardingModel.visibleHeader, mode] using visible)
    obtain ⟨bytes, length, maximum⟩ := body_budget_has_length bodyBudget nominal nominalVisible
    have checkedLength : configuration.l3PacketBytes before.frame.body before.frame.payload = some bytes :=
      (checks.networkDefinition _ _).trans length
    refine ⟨?_, policy, configured.1, association, installed, bound, before.frame.body, ?_⟩
    · simp only [TunnelForwardingModel.ipsec_frame_body, BodySizeBudget]
      exact ⟨checks.outboundIPv4 _ policy association configured.1 installed bound, bodyBudget,
        bytes, length, (filtered bytes checkedLength).2 policy configured.1 configured.2,
        checks.plaintextMaximum _ policy configured.1⟩
    · exact TunnelForwardingModel.ipsec_frame_body ..
  case routeOuterPacketDecision header route datapathStage visible permission =>
    obtain ⟨chosen, entry⟩ := permission
    simp only [datapathStage] at phaseBudget
    obtain ⟨policy, configured, association, installed, bound, contents, body⟩ := phaseBudget
    have bodyFacts := bodyBudget
    rw [body] at bodyFacts
    obtain ⟨known, innerBudget, bytes, innerLength, innerBound, maximum⟩ := bodyFacts
    have actualVisible : before.frame.visibleHeader = some header := by
      simpa only [TunnelForwardingModel.visibleHeader, mode] using visible
    obtain ⟨nominal, nominalVisible, identity⟩ := before.frame.well_formed_visible coherent header actualVisible
    have nominalHeader : nominal = mkOuterHeader policy.sender policy.receiver "esp" 0 0 := by
      rw [body] at nominalVisible
      simpa only [EncapStack.visibleHeader, DataPlaneForwarding.IpsecPolicy.saTuple, mkOuterHeader, bound.2.1,
        bound.2.2.1] using Option.some.inj nominalVisible.symm
    have destination : header.destination = policy.receiver := by
      rw [identity.destination, nominalHeader]
      rfl
    refine ⟨bodyBudget, ?_⟩
    intro needed actualBytes actualLength
    have limit := checks.routeOuterPacket before.iface policy configured route chosen.1 entry
      (by simpa only [← destination] using chosen.2.1.1)
      (by simpa only [← destination] using chosen.2.1.2) needed
    have exactLength : actualBytes = PacketLength.alignedWireLength 4 2 52 bytes := by
      rw [checks.networkDefinition, body, networkLength, innerLength, Option.map_some] at actualLength
      exact (Option.some.inj actualLength).symm
    rw [exactLength]
    change bytes ≤ plaintextLimit policy.tag at innerBound
    apply Nat.le_trans _ limit
    unfold PacketLength.alignedWireLength
    omega
  case forwardWithoutEncapDecision header datapathStage visible permission =>
    have noPolicy := permission
    simp only [datapathStage] at phaseBudget
    obtain ⟨priorHeader, priorVisible, filtered⟩ := phaseBudget
    refine ⟨bodyBudget, ?_⟩
    intro needed bytes length
    exact (filtered bytes length).1 needed
  case decryptIPsecDecision policy association contents header datapathStage encrypted visible permission tracking =>
    obtain ⟨configured, installed, bound, selected⟩ := permission
    rw [encrypted] at bodyBudget
    obtain ⟨known, innerBudget, bytes, innerLength, innerBound, maximum⟩ := bodyBudget
    refine ⟨by simpa only [TunnelForwardingModel.restored_frame_body] using innerBudget, ?_, ?_, rfl⟩
    · simp only [TunnelForwardingModel.visibleHeader, mode, TunnelForwardingModel.restoredFrame, TunnelFrame.pop_visible _ _ _ visible]
      exact ⟨_, rfl⟩
    · intro actualBytes actualLength requestId member
      have sameId : requestId = policy.id := List.mem_singleton.mp member
      have sameLength : bytes = actualBytes := by
        rw [checks.networkDefinition, TunnelForwardingModel.restored_frame_body] at actualLength
        exact Option.some.inj (innerLength.symm.trans actualLength)
      rw [sameId, ← sameLength]
      exact innerBound.trans (checks.inboundLimit _ policy configured)
  case inputFilterDecision => exact ⟨bodyBudget, True.intro⟩
  case deliver => exact ⟨bodyBudget, True.intro⟩
  case deliverEthernet => exact ⟨bodyBudget, True.intro⟩
  case linkTransmit => exact ⟨bodyBudget, True.intro⟩
  case bridge next datapathStage member =>
    exact ⟨bodyBudget, size_ready_if_not_required _ _ _ _ (checks.bridgeTarget _ _ member)⟩
  case bridgeOutput next datapathStage member =>
    exact ⟨bodyBudget, size_ready_if_not_required _ _ _ _ (checks.bridgeTarget _ _ member)⟩
  case encryptMACsec iface association configured _ _ _ => simp only [checks.noMAC, List.not_mem_nil] at configured
  case protectMACsec iface association configured _ _ _ _ _ _ => simp only [checks.noMAC, List.not_mem_nil] at configured
  case validateMACsec iface association transmitted encryptFrames confidentialityOffset contents configured _ _ _ _ _ => simp only [checks.noMAC, List.not_mem_nil] at configured
  case unprotectedMACsec iface configured _ _ _ _ => simp only [checks.noMAC, List.not_mem_nil] at configured
  case decryptMACsec iface association transmitted contents configured _ _ _ _ _ => simp only [checks.noMAC, List.not_mem_nil] at configured
  case uncheckedMACsec iface configured _ _ _ => simp only [checks.noMAC, List.not_mem_nil] at configured
  case encapsulate iface configured _ _ => simp only [checks.noL2Tunnels, List.not_mem_nil] at configured
  case decapsulate iface contents configured _ _ _ => simp only [checks.noL2Tunnels, List.not_mem_nil] at configured
  case drop => exact ⟨bodyBudget, True.intro⟩

end TDN.MultiProtocolForwarding
