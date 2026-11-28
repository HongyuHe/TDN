import TDN.Models.MultiProtocolEncryptionEvents

namespace TDN.Requirements
open MultiProtocolForwarding LayeredFrame

def MultiProtocolRedOrigin (sources : List Nat) (state : MultiProtocolForwarding.TunnelForwardingState) : Prop :=
  state.iface ∈ sources ∧ state.ingressIface = state.iface ∧ state.authenticatedInboundPolicies = [] ∧
  ((state.datapathStage = .localOutput ∧ ∃ header, state.frame.body = .datagram header) ∨
   (state.datapathStage = .egressReady ∧ ∃ header, state.frame.body = .ethernet header))

lemma multi_protocol_red_initial_invariant (c : MultiProtocolForwarding.TunnelForwardingModel) (expectedEncapStack : Nat → List Nat)
    (sources : List Nat)
    (checked : ∀ iface ∈ sources, expectedEncapStack iface = [] ∧ c.ip.canOriginateTraffic iface)
    {state : MultiProtocolForwarding.TunnelForwardingState} (origin : MultiProtocolRedOrigin sources state) :
    MultiProtocolForwarding.EncapStackConsistent c expectedEncapStack state := by
  obtain ⟨member, entered, empty, source⟩ := origin
  obtain ⟨stack, admitted⟩ := checked state.iface member
  rcases source with ⟨datapathStage, header, plain⟩ | ⟨datapathStage, header, plain⟩
  · refine ⟨?_, ?_⟩
    · simp [L2TunnelBodies, plain]
    · simp only [datapathStage]
      refine ⟨header, by simp [plain, EncapStack.visibleHeader], ⟨?_, Or.inl empty, ?_⟩,
        Or.inl ?_, empty, entered⟩
      · simp [plain, EncapStack.protectionLayers, DataPlaneForwarding.encapStackAfterIngress, empty, entered, stack]
      · simp [entered]
      · simpa [entered] using admitted
  · exact ⟨by simp [L2TunnelBodies, plain], by simp [datapathStage, plain, EncapStack.protectionLayers, stack]⟩

def red_payload_has_two_layers_at_black_egress (model : TunnelForwardingModel)
    (sources blackIfaces : List Nat) : Prop :=
  ∀ start finish actions, MultiProtocolRedOrigin sources start →
    ForwardsAlongTrace model start actions finish → finish.datapathStage = .egressReady →
    finish.iface ∈ blackIfaces → finish.frame.body.protectionLayers = [2, 1]

theorem black_egress_layers_of_checked_interfaces {model : TunnelForwardingModel}
    {stack : Nat → List Nat} {sources blackIfaces : List Nat}
    (conditions : LocalConditions model stack)
    (sourceCheck : ∀ iface ∈ sources, stack iface = [] ∧ model.ip.canOriginateTraffic iface)
    (blackCheck : ∀ iface ∈ blackIfaces, stack iface = [2, 1]) :
    red_payload_has_two_layers_at_black_egress model sources blackIfaces := by
  intro start finish actions origin run ready black
  have initial := multi_protocol_red_initial_invariant model stack sources sourceCheck origin
  have invariant := all_traces_preserve_stack model stack conditions run initial
  exact (show finish.frame.body.protectionLayers = stack finish.iface by
    simpa only [ready] using invariant.2).trans (blackCheck finish.iface black)

lemma multi_protocol_red_origin_has_no_layers (sources : List Nat)
    {state : MultiProtocolForwarding.TunnelForwardingState} (origin : MultiProtocolRedOrigin sources state) :
    state.frame.body.protectionLayers = [] := by
  rcases origin.2.2.2 with ⟨_, header, plain⟩ | ⟨_, header, plain⟩ <;>
    simp [plain, EncapStack.protectionLayers]

theorem multi_protocol_black_transmission_has_ordered_encryptions
    (c : MultiProtocolForwarding.TunnelForwardingModel) (expectedEncapStack : Nat → List Nat)
    (sources blackIfaces : List Nat)
    (conditions : MultiProtocolForwarding.LocalConditions c expectedEncapStack)
    (sourceCheck : ∀ iface ∈ sources, expectedEncapStack iface = [] ∧ c.ip.canOriginateTraffic iface)
    (blackCheck : ∀ iface ∈ blackIfaces, expectedEncapStack iface = [2, 1])
    (placement : ∀ iface, (expectedEncapStack iface).head? = some 2 → expectedEncapStack iface = [2, 1])
    {start finish : MultiProtocolForwarding.TunnelForwardingState} {actions : List MultiProtocolForwarding.TunnelForwardingAction}
    (source : MultiProtocolRedOrigin sources start) (run : (DeviceDatapath.lts c).MTr start actions finish)
    (ready : finish.datapathStage = .egressReady) (black : finish.iface ∈ blackIfaces) :
    MultiProtocolForwarding.OrderedEncryptions c 1 2 start actions finish := by
  have initial := multi_protocol_red_initial_invariant c expectedEncapStack sources sourceCheck source
  have preserved := all_traces_preserve_stack c expectedEncapStack conditions run initial
  have layers : finish.frame.body.protectionLayers = expectedEncapStack finish.iface := by
    simpa only [ready] using preserved.2
  apply MultiProtocolForwarding.nested_stack_requires_ordered_encryptions c expectedEncapStack conditions 1 2
    placement run initial (multi_protocol_red_origin_has_no_layers sources source)
  simp [layers, blackCheck finish.iface black]

end TDN.Requirements
