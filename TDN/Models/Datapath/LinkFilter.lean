import TDN.Models.L2FrameFilter
import Mathlib.Data.List.Zip

namespace TDN.LinkAdmission

private instance (packet : PacketPolicy.Packet) (network : List UInt8) (bytes : Nat) :
    Decidable (PacketSource.NetworkHeaderMatches packet network bytes) := by
  unfold PacketSource.NetworkHeaderMatches
  infer_instance

private instance (packet : PacketPolicy.Packet) (transport payload : List UInt8) :
    Decidable (PacketSource.TransportHeaderMatches packet transport payload) := by
  unfold PacketSource.TransportHeaderMatches
  infer_instance

private def splits (bytes : List UInt8) := bytes.inits.zip bytes.tails

private def decideParts (bytes : List UInt8) (p : List UInt8 → List UInt8 → List UInt8 → Prop)
    [∀ n t b, Decidable (p n t b)] :
    Decidable (∃ n t b, bytes = n ++ t ++ b ∧ p n t b) :=
  decidable_of_iff (∃ first ∈ splits bytes, ∃ second ∈ splits first.2, p first.1 second.1 second.2) (by
    constructor
    · rintro ⟨⟨n, rest⟩, h, ⟨t, b⟩, k, valid⟩
      have x := List.mem_zip_inits_tails.mp h
      have y := List.mem_zip_inits_tails.mp k
      exact ⟨n, t, b, by simpa [List.append_assoc, y] using x.symm, valid⟩
    · rintro ⟨n, t, b, rfl, valid⟩
      exact ⟨(n, t ++ b), List.mem_zip_inits_tails.mpr (List.append_assoc ..).symm,
        (t,b), List.mem_zip_inits_tails.mpr rfl, valid⟩)

private instance (body : LayeredFrame.EncapStack) (p : Prop) [Decidable p] :
    Decidable (∀ h, body = .datagram h → p) := by
  cases body <;> simp <;> infer_instance

private instance (body : LayeredFrame.EncapStack) (p : Prop) [Decidable p] :
    Decidable (∀ h, body = .ethernet h → p) := by
  cases body <;> simp <;> infer_instance

instance (frame : EthernetFrame) (native : LayeredFrame.TunnelFrame) :
    Decidable (frame.Describes native) := by
  unfold EthernetFrame.Describes
  cases native.visibleHeader with
  | none => infer_instance
  | some packet =>
    letI := decideParts frame.payload (fun network transport payload =>
      PacketSource.NetworkHeaderMatches packet network (transport.length + payload.length) ∧
      (∀ header, native.body = .datagram header →
        packet.payloadBytes = some payload ∧ native.payload = payloadCode payload) ∧
      (PacketSource.TransportHeaderMatches packet transport payload ∨
        packet.protocol = "esp" ∧ transport = [] ∧ 8 ≤ payload.length))
    infer_instance

end TDN.LinkAdmission
