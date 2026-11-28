import TDN.Models.DeviceDatapath
import TDN.Models.DatagramFragmentationAndSimulation

namespace TDN.MultiProtocolForwarding
open LayeredFrame

structure FragmentDescriptor where
  payload : Nat
  originDomain : Nat
  source : Option Nat
  destination : Option Nat
  layers : List Nat
  deriving DecidableEq, Repr

def fragmentDescriptor (state : TunnelForwardingState) : FragmentDescriptor :=
  ⟨state.frame.payload, state.frame.originDomain, state.frame.visibleHeader.map (·.source),
    state.frame.visibleHeader.map (·.destination), state.frame.body.protectionLayers⟩

def encodeForFragmentation {Byte : Type} (encodedBytes : TunnelFrame → List Byte)
    (state : TunnelForwardingState) : Fragmentation.PayloadDatagram FragmentDescriptor Byte :=
  ⟨fragmentDescriptor state, encodedBytes state.frame⟩

theorem forwarding_fragment_descriptors_match {Byte : Type} (c : TunnelForwardingModel)
    (encodedBytes : TunnelFrame → List Byte)
    {before after : Fragmentation.SegmentedState TunnelForwardingState FragmentDescriptor Byte}
    {actions : List (Option TunnelForwardingAction)}
    (run : (Fragmentation.segmented (DeviceDatapath.lts c) (encodeForFragmentation encodedBytes)).MTr
      before actions after)
    (whole : before.fragments = none) :
    ∀ pieces, after.fragments = some pieces →
      ∀ piece ∈ pieces, piece.header = fragmentDescriptor after.logical := by
  have initial : Fragmentation.PiecesConsistent (encodeForFragmentation encodedBytes) before := by
    intro pieces equal
    rw [whole] at equal
    cases equal
  have consistent := Fragmentation.forwarding_preserves_piece_consistency
    (DeviceDatapath.lts c) (encodeForFragmentation encodedBytes) run initial
  intro pieces equal piece member
  exact (consistent pieces equal).2.1 piece member

end TDN.MultiProtocolForwarding
