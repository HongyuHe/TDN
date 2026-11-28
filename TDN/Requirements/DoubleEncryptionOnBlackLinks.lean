import TDN.Requirements.MultiProtocolPacketDefinitions
import TDN.Models.MultiProtocolForwarding
import TDN.Models.TableDrivenDataPlane
import TDN.Models.ForwardedFragments

namespace TDN.Requirements

theorem fragmented_black_transmission_keeps_layers {Header Byte : Type} [DecidableEq Header]
    (c : MultiProtocolForwarding.TunnelForwardingModel) (expectedEncapStack : Nat → List Nat) (sources blackIfaces : List Nat)
    (encode : MultiProtocolForwarding.TunnelForwardingState → Fragmentation.PayloadDatagram Header Byte)
    (conditions : MultiProtocolForwarding.LocalConditions c expectedEncapStack)
    (sourceCheck : ∀ iface ∈ sources, expectedEncapStack iface = [] ∧ c.ip.canOriginateTraffic iface)
    (blackCheck : ∀ iface ∈ blackIfaces, expectedEncapStack iface = [2, 1])
    {start finish : Fragmentation.SegmentedState MultiProtocolForwarding.TunnelForwardingState Header Byte}
    {actions : List (Option MultiProtocolForwarding.TunnelForwardingAction)}
    (origin : MultiProtocolRedOrigin sources start.logical)
    (run : (Fragmentation.segmented (DeviceDatapath.lts c) encode).MTr start actions finish)
    (ready : finish.logical.datapathStage = .egressReady) (black : finish.logical.iface ∈ blackIfaces) :
    finish.logical.frame.body.protectionLayers = [2, 1] := by
  have preserved := Fragmentation.fragmented_forwarding_preserves_invariant
    (Fragmentation.segmented (DeviceDatapath.lts c) encode) (DeviceDatapath.lts c)
    Fragmentation.SegmentedState.logical
    (Fragmentation.segmented_projection_checked (DeviceDatapath.lts c) encode)
    (MultiProtocolForwarding.EncapStackConsistent c expectedEncapStack)
    (fun _ _ _ step invariant => MultiProtocolForwarding.step_preserves_stack conditions step invariant)
    run (multi_protocol_red_initial_invariant c expectedEncapStack sources sourceCheck origin)
  have stack : finish.logical.frame.body.protectionLayers = expectedEncapStack finish.logical.iface := by
    simpa [MultiProtocolForwarding.EncapStackConsistent, ready] using preserved.2
  exact stack.trans (blackCheck finish.logical.iface black)

theorem every_black_fragment_has_both_layers {Byte : Type}
    (c : MultiProtocolForwarding.TunnelForwardingModel) (expectedEncapStack : Nat → List Nat) (sources blackIfaces : List Nat)
    (encodedBytes : LayeredFrame.TunnelFrame → List Byte)
    (conditions : MultiProtocolForwarding.LocalConditions c expectedEncapStack)
    (sourceCheck : ∀ iface ∈ sources, expectedEncapStack iface = [] ∧ c.ip.canOriginateTraffic iface)
    (blackCheck : ∀ iface ∈ blackIfaces, expectedEncapStack iface = [2, 1])
    {start finish : Fragmentation.SegmentedState MultiProtocolForwarding.TunnelForwardingState MultiProtocolForwarding.FragmentDescriptor Byte}
    {actions : List (Option MultiProtocolForwarding.TunnelForwardingAction)}
    (origin : MultiProtocolRedOrigin sources start.logical) (whole : start.fragments = none)
    (run : (Fragmentation.segmented (DeviceDatapath.lts c)
      (MultiProtocolForwarding.encodeForFragmentation encodedBytes)).MTr start actions finish)
    (ready : finish.logical.datapathStage = .egressReady) (black : finish.logical.iface ∈ blackIfaces) :
    ∀ pieces, finish.fragments = some pieces → ∀ piece ∈ pieces,
      piece.header.layers = [2, 1] ∧
      piece.header.payload = finish.logical.frame.payload ∧
      piece.header.originDomain = finish.logical.frame.originDomain ∧
      piece.header.source = finish.logical.frame.visibleHeader.map (·.source) ∧
      piece.header.destination = finish.logical.frame.visibleHeader.map (·.destination) := by
  have stack := fragmented_black_transmission_keeps_layers c expectedEncapStack sources blackIfaces
    (MultiProtocolForwarding.encodeForFragmentation encodedBytes) conditions sourceCheck blackCheck origin run ready black
  intro pieces existsPieces piece member
  rw [MultiProtocolForwarding.forwarding_fragment_descriptors_match c encodedBytes run whole pieces existsPieces piece member]
  exact ⟨stack, rfl, rfl, rfl, rfl⟩

end TDN.Requirements
