import TDN.Models.EndpointTransmitSpec

namespace TDN.LinkAdmission

structure Program where
  rules : List PacketPolicy.PacketAclRule
  fallback : Filter.Verdict
  deriving DecidableEq, Repr

structure IfacePolicy where
  inbound : Program
  outbound : Program
  deriving DecidableEq, Repr

def Program.PermitsPacket (program : Program) (packet : PacketPolicy.Packet) : Prop :=
  PacketPolicy.AclAllows program.rules program.fallback packet

structure EthernetFrame where
  header : LayeredFrame.EthernetHeader
  headerBytes : List UInt8
  payload : List UInt8
  deriving DecidableEq

def EthernetFrame.Packet (frame : EthernetFrame) (ingress egress : String) : PacketPolicy.Packet :=
  { source := frame.header.source, destination := frame.header.destination,
    protocol := "ethernet", ingress := ingress, egress := egress,
    sourcePort := 0, destinationPort := 0, ipv4Ihl := 0,
    matchedInboundPolicyIds := [], matchedOutboundPolicyIds := [], connectionState := "",
    etherType := some frame.header.etherType, payloadBytes := some frame.payload,
    l3PacketBytes := some (frame.headerBytes.length + frame.payload.length) }

def EthernetFrame.Decoded (frame : EthernetFrame) : Prop :=
  PacketSource.EthernetHeaderMatches frame.header frame.headerBytes

def MACsecFraming (association : LayeredFrame.MacsecAssociation) (bytes : List UInt8) : Prop :=
  22 ≤ bytes.length ∧ PacketSource.field bytes 0 1 % 4 = association.associationNumber ∧
  (if PacketSource.field bytes 0 1 / 32 % 2 = 1 then
    30 ≤ bytes.length ∧ PacketSource.field bytes 6 8 = association.sci
   else True)

instance (frame : EthernetFrame) : Decidable frame.Decoded := by
  unfold EthernetFrame.Decoded PacketSource.EthernetHeaderMatches
  infer_instance

def EthernetFrame.DescribesBody (frame : EthernetFrame) (body : LayeredFrame.EncapStack) : Prop :=
  frame.Decoded ∧
  match body with
  | .ethernet header => frame.header = header
  | .macsecEncrypted association _ =>
      frame.header.etherType = 35045 ∧ MACsecFraming association frame.payload ∧
      (PacketSource.field frame.payload 0 1 / 32 % 2 = 0 →
        frame.header.source = association.sci / 65536) ∧
      PacketSource.field frame.payload 0 1 / 8 % 2 = 1
  | .macsecWithOptions association encryptFrames _ _ =>
      frame.header.etherType = 35045 ∧ MACsecFraming association frame.payload ∧
      (PacketSource.field frame.payload 0 1 / 32 % 2 = 0 →
        frame.header.source = association.sci / 65536) ∧
      PacketSource.field frame.payload 0 1 / 8 % 2 = if encryptFrames then 1 else 0
  | _ => False

instance (association : LayeredFrame.MacsecAssociation) (bytes : List UInt8) :
    Decidable (MACsecFraming association bytes) := by
  unfold MACsecFraming
  infer_instance

instance (frame : EthernetFrame) (body : LayeredFrame.EncapStack) : Decidable (frame.DescribesBody body) := by
  unfold EthernetFrame.DescribesBody
  cases body <;> dsimp <;> infer_instance

def lookup (policies : List (Nat × IfacePolicy)) (iface : Nat) : Option IfacePolicy :=
  (policies.find? (fun entry => entry.1 == iface)).map Prod.snd

def Admitted (policies : List (Nat × IfacePolicy)) (iface : Nat) (outbound : Bool)
    (packet : PacketPolicy.Packet) : Prop :=
  ∃ policy, lookup policies iface = some policy ∧
    (if outbound then policy.outbound else policy.inbound).PermitsPacket packet

instance (program : Program) (packet : PacketPolicy.Packet) :
    Decidable (program.PermitsPacket packet) := by
  unfold Program.PermitsPacket
  infer_instance

instance (policies : List (Nat × IfacePolicy)) (iface : Nat) (outbound : Bool)
    (packet : PacketPolicy.Packet) : Decidable (Admitted policies iface outbound packet) := by
  unfold Admitted
  infer_instance

def payloadCode (bytes : List UInt8) : Nat :=
  bytes.foldl (fun accumulator byte => accumulator * 256 + byte.toNat) 1

def EthernetFrame.Describes (frame : EthernetFrame) (native : LayeredFrame.TunnelFrame) : Prop :=
  match native.visibleHeader with
  | none => frame.DescribesBody native.body ∧
      (∀ header, native.body = .ethernet header → native.payload = payloadCode frame.payload)
  | some packet =>
      frame.Decoded ∧
      (if packet.source < 2^32 then frame.header.etherType = 2048
        else frame.header.etherType = 34525) ∧
      ∃ network transport payload,
        frame.payload = network ++ transport ++ payload ∧
        PacketSource.NetworkHeaderMatches packet network (transport.length + payload.length) ∧
        (∀ header, native.body = .datagram header →
          packet.payloadBytes = some payload ∧ native.payload = payloadCode payload) ∧
        (PacketSource.TransportHeaderMatches packet transport payload ∨
          packet.protocol = "esp" ∧ transport = [] ∧ 8 ≤ payload.length)

end TDN.LinkAdmission
