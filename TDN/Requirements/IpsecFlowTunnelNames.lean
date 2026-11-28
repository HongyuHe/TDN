import TDN.Requirements.NestedFlowChecks
import TDN.Models.HeaderAwareEncapPreservation

namespace TDN.Requirements.Msc
open Compliance LayeredFrame MultiProtocolForwarding

def FlowEspSa {S A : Type} (binding : DeviceExecutionBinding S A) (flow : Flow)
    (remoteHeader : Option PacketPolicy.Packet → Prop) (association : DataPlaneForwarding.EspSaTuple)
    (allowedSa : DataPlaneForwarding.EspSaTuple → Prop) (body : EncapStack) : Prop :=
  allowedSa association ∧ ((association.tag = 1 ∧ binding.ipsecTunnel association = flow.innerTunnel ∧ remoteHeader body.originalHeader) ∨
  (association.tag = 2 ∧ binding.ipsecTunnel association = flow.outerTunnel))

def FlowIPsecBody {S A : Type} (binding : DeviceExecutionBinding S A) (flow : Flow)
    (remoteHeader : Option PacketPolicy.Packet → Prop) (allowedSa : DataPlaneForwarding.EspSaTuple → Prop) : EncapStack → Prop
  | .datagram _ | .ethernet _ => True
  | .ipsec association body =>
      FlowEspSa binding flow remoteHeader association allowedSa body ∧ FlowIPsecBody binding flow remoteHeader allowedSa body
  | .macsecEncrypted _ _ | .macsecWithOptions _ _ _ _ | .l2Tunnel _ _ => False

def flowTunnelName (flow : Flow) (layer : Nat) : String :=
  if layer = 1 then flow.innerTunnel else flow.outerTunnel

lemma flow_ipsec_body_has_selected_tunnel_names {S A : Type} (binding : DeviceExecutionBinding S A)
    (flow : Flow) (remoteHeader : Option PacketPolicy.Packet → Prop) (allowedSa : DataPlaneForwarding.EspSaTuple → Prop) (body : EncapStack)
    (valid : FlowIPsecBody binding flow remoteHeader allowedSa body) :
    binding.LayerIds body = body.protectionLayers.map (flowTunnelName flow) := by
  induction body with
  | datagram | ethernet => rfl
  | ipsec association body ih =>
    have name : binding.ipsecTunnel association = flowTunnelName flow association.tag := by
      rcases valid.1.2 with inner | outer
      · simp [flowTunnelName, inner.1, inner.2.1]
      · simp [flowTunnelName, outer.1, outer.2]
    exact congrArg₂ List.cons name (ih valid.2)
  | macsecEncrypted | macsecWithOptions | l2Tunnel => exact False.elim valid

lemma flow_ipsec_inner_layer_has_remote_destination {S A : Type} (binding : DeviceExecutionBinding S A)
    (flow : Flow) (remoteHeader : Option PacketPolicy.Packet → Prop) (allowedSa : DataPlaneForwarding.EspSaTuple → Prop) (body : EncapStack)
    (valid : FlowIPsecBody binding flow remoteHeader allowedSa body) (inner : 1 ∈ body.protectionLayers) :
    remoteHeader body.originalHeader := by
  induction body with
  | datagram | ethernet => simp [EncapStack.protectionLayers] at inner
  | ipsec association body ih =>
    rcases valid.1.2 with selected | outer
    · exact selected.2.2
    · have member : 1 ∈ body.protectionLayers := by
        rcases List.mem_cons.mp inner with head | member
        · simp [outer.1] at head
        · exact member
      exact ih valid.2 member
  | macsecEncrypted | macsecWithOptions | l2Tunnel => exact False.elim valid

structure IpsecFlowTunnelChecks {S A : Type} (binding : DeviceExecutionBinding S A)
    (flow : Flow) (remoteHeader : Option PacketPolicy.Packet → Prop)
    (allowedSa : DataPlaneForwarding.EspSaTuple → Prop)
    (plainAllowed : Nat → EncapStack → Prop) (expectedEncapStack : Nat → List Nat) : Prop where
  noMACsec : binding.configuration.macsecPorts = []
  noL2Tunnels : binding.configuration.l2Tunnels = []
  routeOwners : ∀ route ∈ binding.configuration.ip.routes,
    binding.configuration.ip.owner route.egress = binding.configuration.ip.owner route.ingress
  ownerPlain : ∀ first last body, binding.configuration.ip.owner first = binding.configuration.ip.owner last →
    plainAllowed first body → plainAllowed last body
  physicalPlain : ∀ first last body, binding.configuration.physicalLink first last →
    expectedEncapStack first = [] → plainAllowed first body → plainAllowed last body
  bridgePlain : ∀ first last body, binding.configuration.bridge first last →
    expectedEncapStack first = [] → plainAllowed first body → plainAllowed last body
  outboundSa : ∀ iface frame header policy association,
    frame.HeadersWellFormed → binding.configuration.visibleHeader frame = some header →
    policy ∈ DataPlaneForwarding.lookupSpdPolicies (binding.configuration.ip.egressPolicies iface) header →
    association ∈ binding.configuration.ip.egressSAs iface → DataPlaneForwarding.saMatchesPolicy association policy →
    FlowIPsecBody binding flow remoteHeader allowedSa frame.body →
    (frame.body.protectionLayers = [] → plainAllowed iface frame.body) →
    policy.tag :: frame.body.protectionLayers = expectedEncapStack iface →
    FlowEspSa binding flow remoteHeader (policy.saTuple association) allowedSa frame.body
  inboundPlain : ∀ iface policy association body,
    policy ∈ binding.configuration.ip.ingressPolicies iface →
    association ∈ binding.configuration.ip.ingressSAs iface → DataPlaneForwarding.saMatchesPolicy association policy →
    FlowIPsecBody binding flow remoteHeader allowedSa (.ipsec (policy.saTuple association) body) →
    policy.tag :: body.protectionLayers = expectedEncapStack iface → body.protectionLayers = [] →
    plainAllowed iface body

def IPsecFlowInvariant {S A : Type} (binding : DeviceExecutionBinding S A)
    (flow : Flow) (remoteHeader : Option PacketPolicy.Packet → Prop)
    (allowedSa : DataPlaneForwarding.EspSaTuple → Prop)
    (plainAllowed : Nat → EncapStack → Prop) (expectedEncapStack : Nat → List Nat) (state : MultiProtocolForwarding.TunnelForwardingState) : Prop :=
  HeaderedStackInvariant binding.configuration expectedEncapStack state ∧
  FlowIPsecBody binding flow remoteHeader allowedSa state.frame.body ∧
  (state.frame.body.protectionLayers = [] → plainAllowed state.iface state.frame.body)

lemma ipsec_step_preserves_flow_tunnel_names {S A : Type} (binding : DeviceExecutionBinding S A)
    (flow : Flow) (remoteHeader : Option PacketPolicy.Packet → Prop)
    (allowedSa : DataPlaneForwarding.EspSaTuple → Prop)
    (plainAllowed : Nat → EncapStack → Prop) (expectedEncapStack : Nat → List Nat)
    (checks : IpsecFlowTunnelChecks binding flow remoteHeader allowedSa plainAllowed expectedEncapStack)
    (stackChecks : HeaderedLocalConditions binding.configuration expectedEncapStack)
    (processing : HeaderProcessing) (mode : binding.configuration.headerProcessing = some processing)
    (bounds : HeaderBounds processing) {before after : MultiProtocolForwarding.TunnelForwardingState}
    {operation : MultiProtocolForwarding.TunnelForwardingAction}
    (step : DeviceDatapath.Step binding.configuration before operation after)
    (safe : IPsecFlowInvariant binding flow remoteHeader allowedSa plainAllowed expectedEncapStack before) :
    IPsecFlowInvariant binding flow remoteHeader allowedSa plainAllowed expectedEncapStack after := by
  have nextStack := headered_step_preserves_stack stackChecks processing mode bounds step safe.1
  refine ⟨nextStack, ?_⟩
  cases_datapath step
  all_goals try simp only [TunnelForwardingModel.forwarded_frame_body, TunnelForwardingModel.restored_frame_body]
  all_goals try { simpa only [TunnelForwardingModel.forwarded_frame_body] using safe.2 }
  case routeDecision _ route stage visible permission =>
    obtain ⟨selected, entry⟩ := permission
    refine ⟨safe.2.1, ?_⟩
    intro empty
    apply checks.ownerPlain before.iface route.egress before.frame.body
    · exact ((checks.routeOwners route selected.1).trans (congrArg binding.configuration.ip.owner entry)).symm
    · exact safe.2.2 empty
  case routeLocalOutputDecision _ route stage visible permission =>
    obtain ⟨selected, entry⟩ := permission
    refine ⟨safe.2.1, ?_⟩
    intro empty
    apply checks.ownerPlain before.iface route.egress before.frame.body
    · exact ((checks.routeOwners route selected.1).trans (congrArg binding.configuration.ip.owner entry)).symm
    · exact safe.2.2 empty
  case routeOuterPacketDecision _ route stage visible permission =>
    obtain ⟨selected, entry⟩ := permission
    refine ⟨safe.2.1, ?_⟩
    intro empty
    apply checks.ownerPlain before.iface route.egress before.frame.body
    · exact ((checks.routeOwners route selected.1).trans (congrArg binding.configuration.ip.owner entry)).symm
    · exact safe.2.2 empty
  case encryptIPsecDecision _ policy association stage visible permission =>
    obtain ⟨selected, installed, bound⟩ := permission
    have postStack : policy.tag :: before.frame.body.protectionLayers = expectedEncapStack before.iface := by
      simpa only [HeaderedStackInvariant, TunnelForwardingModel.ipsec_frame_body, EncapStack.protectionLayers,
        DataPlaneForwarding.IpsecPolicy.saTuple] using nextStack.2.2.1
    have named := checks.outboundSa before.iface before.frame _ policy association safe.1.1
      visible selected installed bound safe.2.1 safe.2.2 postStack
    constructor
    · simpa only [TunnelForwardingModel.ipsec_frame_body, FlowIPsecBody] using And.intro named safe.2.1
    · simp only [TunnelForwardingModel.ipsec_frame_body, EncapStack.protectionLayers, List.cons_ne_nil, false_implies]
  case decryptIPsecDecision policy association body header stage encrypted visible permission tracking =>
    obtain ⟨configured, installed, bound, selected⟩ := permission
    have bodyValid := safe.2.1
    rw [encrypted] at bodyValid
    refine ⟨?_, ?_⟩
    · simpa only [TunnelForwardingModel.restored_frame_body] using bodyValid.2
    · intro empty
      have emptyBody : body.protectionLayers = [] := by simpa only [TunnelForwardingModel.restored_frame_body] using empty
      apply checks.inboundPlain before.iface policy association body configured installed bound bodyValid
      · simpa only [HeaderedStackInvariant, stage, encrypted, EncapStack.protectionLayers,
          DataPlaneForwarding.IpsecPolicy.saTuple] using safe.1.2.2
      · exact emptyBody
  case bridge last stage linked =>
    refine ⟨safe.2.1, ?_⟩
    intro empty
    have emptyStack : expectedEncapStack before.iface = [] := by
      have stack : before.frame.body.protectionLayers = expectedEncapStack before.iface := by
        simpa only [stage] using safe.1.2.2
      exact stack.symm.trans empty
    exact checks.bridgePlain before.iface last before.frame.body linked emptyStack (safe.2.2 empty)
  case bridgeOutput last stage linked =>
    refine ⟨safe.2.1, ?_⟩
    intro empty
    have emptyStack : expectedEncapStack before.iface = [] := by
      have stack : before.frame.body.protectionLayers = expectedEncapStack before.iface := by
        simpa only [stage] using safe.1.2.2
      exact stack.symm.trans empty
    exact checks.bridgePlain before.iface last before.frame.body linked emptyStack (safe.2.2 empty)
  case linkTransmit last stage linked =>
    refine ⟨safe.2.1, ?_⟩
    intro empty
    have emptyStack : expectedEncapStack before.iface = [] := by
      have stack : before.frame.body.protectionLayers = expectedEncapStack before.iface := by
        simpa only [stage] using safe.1.2.2
      exact stack.symm.trans empty
    exact checks.physicalPlain before.iface last before.frame.body linked emptyStack (safe.2.2 empty)
  all_goals simp_all only [checks.noMACsec, checks.noL2Tunnels, List.not_mem_nil]

end TDN.Requirements.Msc
