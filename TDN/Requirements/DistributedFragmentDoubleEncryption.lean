import TDN.Requirements.DoubleEncryptionOnBlackLinks
import TDN.Models.MultiPathFragmentForwarding

namespace TDN.Requirements

theorem every_distributed_black_piece_is_double_protected {Byte : Type}
    (c : MultiProtocolForwarding.TunnelForwardingModel) (expectedEncapStack : Nat → List Nat) (sources blackIfaces : List Nat)
    (encodedBytes : LayeredFrame.TunnelFrame → List Byte)
    (conditions : MultiProtocolForwarding.LocalConditions c expectedEncapStack)
    (sourceCheck : ∀ iface ∈ sources, expectedEncapStack iface = [] ∧ c.ip.canOriginateTraffic iface)
    (blackCheck : ∀ iface ∈ blackIfaces, expectedEncapStack iface = [2, 1])
    {start : MultiProtocolForwarding.TunnelForwardingState}
    {located : List (MultiProtocolForwarding.TunnelForwardingState × Fragmentation.PayloadFragment MultiProtocolForwarding.FragmentDescriptor Byte)}
    {actions : List (Option MultiProtocolForwarding.TunnelForwardingAction)}
    (origin : MultiProtocolRedOrigin sources start)
    (run : (Fragmentation.distributed (DeviceDatapath.lts c)
      (MultiProtocolForwarding.encodeForFragmentation encodedBytes)).MTr (.whole start) actions (.pieces located)) :
    ∀ entry ∈ located, entry.1.datapathStage = .egressReady → entry.1.iface ∈ blackIfaces →
      entry.2.header.layers = [2, 1] ∧
      entry.2.header.payload = start.frame.payload ∧
      entry.2.header.originDomain = start.frame.originDomain := by
  let invariant := fun state : MultiProtocolForwarding.TunnelForwardingState =>
    MultiProtocolForwarding.EncapStackConsistent c expectedEncapStack state ∧ state.frame.payload = start.frame.payload ∧
      state.frame.originDomain = start.frame.originDomain
  have preserved : (DeviceDatapath.lts c).TrInv invariant := by
    intro before action after step valid
    obtain ⟨payload, domain⟩ := MultiProtocolForwarding.step_preserves_payload step
    exact ⟨MultiProtocolForwarding.step_preserves_stack conditions step valid.1,
      payload.trans valid.2.1, domain.trans valid.2.2⟩
  have initial : invariant start :=
    ⟨multi_protocol_red_initial_invariant c expectedEncapStack sources sourceCheck origin, rfl, rfl⟩
  have checked := Fragmentation.distributed_forwarding_preserves (DeviceDatapath.lts c)
    (MultiProtocolForwarding.encodeForFragmentation encodedBytes) invariant preserved run initial
  intro entry member ready black
  obtain ⟨valid, header⟩ := checked entry member
  have stack : entry.1.frame.body.protectionLayers = expectedEncapStack entry.1.iface := by
    simpa [MultiProtocolForwarding.EncapStackConsistent, ready] using valid.1.2
  rw [header]
  exact ⟨stack.trans (blackCheck entry.1.iface black), valid.2.1, valid.2.2⟩

end TDN.Requirements
