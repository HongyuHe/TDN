import TDN.Models.IpForwardingTables
import TDN.Models.MacsecPortProtection

namespace TDN.LayeredFrame

structure MacsecAssociation where
  tag : Nat
  sci : Nat
  associationNumber : Nat

  keyGeneration : Nat
  deriving DecidableEq, Repr

def SameMACWireIdentity (first second : MacsecAssociation) : Prop :=
  first.sci = second.sci ∧ first.associationNumber = second.associationNumber

instance (first second : MacsecAssociation) : Decidable (SameMACWireIdentity first second) := by
  unfold SameMACWireIdentity
  infer_instance

structure EthernetTunnelHeader where
  source : Nat
  destination : Nat
  sourcePort : Nat
  destinationPort : Nat
  peerSession : Nat
  protocol : String := "l2tpv3"
  networkProtocol : String := "udp"
  deriving DecidableEq, Repr

structure EthernetHeader where
  source : Nat
  destination : Nat
  etherType : Nat
  vlanTags : List Nat
  deriving DecidableEq, Repr

inductive EncapStack where
  | datagram (header : PacketPolicy.Packet)
  | ethernet (header : EthernetHeader)
  | ipsec (sa : DataPlaneForwarding.EspSaTuple) (body : EncapStack)
  | macsecEncrypted (association : MacsecAssociation) (body : EncapStack)
  | macsecWithOptions (association : MacsecAssociation) (encryptFrames : Bool)
      (confidentialityOffset : Nat) (body : EncapStack)
  | l2Tunnel (endpoint : EthernetTunnelHeader) (body : EncapStack)

  deriving DecidableEq

structure TunnelFrame where
  payload : Nat
  originDomain : Nat
  body : EncapStack
  outerHeader : Option PacketPolicy.Packet := none
  innerHeaders : List (Option PacketPolicy.Packet) := []
  deriving DecidableEq

def mkOuterHeader (source destination : Nat) (protocol : String)
    (sourcePort destinationPort : Nat) : PacketPolicy.Packet :=
  { source := source, destination := destination, protocol := protocol
    ingress := "", egress := "", sourcePort := sourcePort, destinationPort := destinationPort
    ipv4Ihl := InternetAddresses.headerWords source,
    ipv6NextHeader := if source < 2^32 then 0 else if protocol = "esp" then 50 else 17, matchedInboundPolicyIds := [], matchedOutboundPolicyIds := [], connectionState := "" }

def EncapStack.visibleHeader : EncapStack → Option PacketPolicy.Packet
  | .datagram header => some header
  | .ethernet _ => none
  | .ipsec sa _ => some (mkOuterHeader sa.sender sa.receiver "esp" 0 0)
  | .macsecEncrypted _ _ | .macsecWithOptions _ _ _ _ => none
  | .l2Tunnel endpoint _ => some (mkOuterHeader endpoint.source endpoint.destination endpoint.networkProtocol
      endpoint.sourcePort endpoint.destinationPort)

def EncapStack.protectionLayers : EncapStack → List Nat
  | .datagram _ | .ethernet _ => []
  | .ipsec sa body => sa.tag :: body.protectionLayers
  | .macsecEncrypted association body => association.tag :: body.protectionLayers
  | .l2Tunnel _ body | .macsecWithOptions _ _ _ body => body.protectionLayers

def EncapStack.originalHeader : EncapStack → Option PacketPolicy.Packet
  | .datagram header => some header
  | .ethernet _ => none
  | .ipsec _ body | .macsecEncrypted _ body | .macsecWithOptions _ _ _ body | .l2Tunnel _ body => body.originalHeader

def EncapStack.originalEthernet : EncapStack → Option EthernetHeader
  | .datagram _ => none
  | .ethernet header => some header
  | .ipsec _ body | .macsecEncrypted _ body | .macsecWithOptions _ _ _ body | .l2Tunnel _ body => body.originalEthernet

def EncapStack.isMACsecPdu : EncapStack → Bool
  | .macsecEncrypted _ _ | .macsecWithOptions _ _ _ _ => true
  | _ => false

lemma macsec_has_no_routable_inner_header (association : MacsecAssociation) (body : EncapStack) :
    (EncapStack.macsecEncrypted association body).visibleHeader = none := rfl

lemma l2_tunnel_preserves_protection_layers (endpoint : EthernetTunnelHeader) (body : EncapStack) :
    (EncapStack.l2Tunnel endpoint body).protectionLayers = body.protectionLayers := rfl

lemma nested_outer_inner_order (outer inner : MacsecAssociation) (header : PacketPolicy.Packet) :
    (EncapStack.macsecEncrypted outer (.macsecEncrypted inner (.datagram header))).protectionLayers =
      [outer.tag, inner.tag] := rfl

def unwrapL2Tunnel (localAddress remote sourcePort destinationPort localSession : Nat)
    (envelope : EncapStack) (protocol : String := "l2tpv3") (networkProtocol : String := "udp") :
    Option EncapStack :=
  match envelope with
  | .l2Tunnel endpoint body =>
      if endpoint.destination = localAddress ∧ endpoint.source = remote ∧
        endpoint.sourcePort = sourcePort ∧ endpoint.destinationPort = destinationPort ∧
        endpoint.peerSession = localSession ∧ endpoint.protocol = protocol ∧
        endpoint.networkProtocol = networkProtocol then some body else none
  | _ => none

theorem successful_l2_tunnel_unwrap_preserves_layers
    (localAddress remote sourcePort destinationPort localSession : Nat) {protocol networkProtocol : String} (before after : EncapStack)
    (unwrapped : unwrapL2Tunnel localAddress remote sourcePort destinationPort localSession before protocol networkProtocol = some after) :
    after.protectionLayers = before.protectionLayers := by
  cases before <;> simp only [unwrapL2Tunnel] at unwrapped
  all_goals try cases unwrapped
  case l2Tunnel endpoint body =>
    split at unwrapped
    next matched => cases unwrapped; rfl
    next missed => cases unwrapped

end TDN.LayeredFrame

namespace TDN.LayeredFrame

def TunnelFrame.visibleHeader (frame : TunnelFrame) : Option PacketPolicy.Packet :=
  match frame.body.visibleHeader with
  | none => none
  | some header => some (frame.outerHeader.getD header)

def TunnelFrame.pushHeader (frame : TunnelFrame) (body : EncapStack) (header : Option PacketPolicy.Packet) : TunnelFrame :=
  { frame with
    body := body, outerHeader := header,
    innerHeaders := frame.outerHeader :: frame.innerHeaders }

def TunnelFrame.popHeader (frame : TunnelFrame) (body : EncapStack) : TunnelFrame :=
  { frame with
    body := body, outerHeader := frame.innerHeaders.head?.getD none,
    innerHeaders := frame.innerHeaders.drop 1 }

def TunnelFrame.forwarded (frame : TunnelFrame) : TunnelFrame :=
  match frame.visibleHeader with
  | none => frame
  | some header => { frame with outerHeader := some { header with hopLimit := header.hopLimit - 1 } }

end TDN.LayeredFrame

namespace TDN.LayeredFrame

@[simp] lemma TunnelFrame.forwarded_payload (frame : TunnelFrame) : frame.forwarded.payload = frame.payload := by
  unfold TunnelFrame.forwarded
  cases frame.visibleHeader <;> rfl

@[simp] lemma TunnelFrame.forwarded_origin (frame : TunnelFrame) :
    frame.forwarded.originDomain = frame.originDomain := by
  unfold TunnelFrame.forwarded
  cases frame.visibleHeader <;> rfl

end TDN.LayeredFrame

namespace TDN.LayeredFrame

def HeaderIdentity (actual nominal : PacketPolicy.Packet) : Prop :=
  { actual with hopLimit := nominal.hopLimit } = nominal ∧ actual.hopLimit ≤ 255

def EncapStack.HeadersWellFormed : EncapStack → Option PacketPolicy.Packet →
    List (Option PacketPolicy.Packet) → Prop
  | .datagram nominal, active, hidden =>
      HeaderIdentity (active.getD nominal) nominal ∧ hidden = []
  | .ethernet _, active, hidden => active = none ∧ hidden = []
  | .ipsec association body, active, hidden =>
      HeaderIdentity (active.getD (mkOuterHeader association.sender association.receiver "esp" 0 0))
        (mkOuterHeader association.sender association.receiver "esp" 0 0) ∧
      ∃ inner rest, hidden = inner :: rest ∧ body.HeadersWellFormed inner rest
  | .l2Tunnel endpoint body, active, hidden =>
      HeaderIdentity (active.getD (mkOuterHeader endpoint.source endpoint.destination
        endpoint.networkProtocol endpoint.sourcePort endpoint.destinationPort))
        (mkOuterHeader endpoint.source endpoint.destination endpoint.networkProtocol
          endpoint.sourcePort endpoint.destinationPort) ∧
      ∃ inner rest, hidden = inner :: rest ∧ body.HeadersWellFormed inner rest
  | .macsecEncrypted _ body, active, hidden | .macsecWithOptions _ _ _ body, active, hidden =>
      active = none ∧
      ∃ inner rest, hidden = inner :: rest ∧ body.HeadersWellFormed inner rest

def TunnelFrame.HeadersWellFormed (frame : TunnelFrame) : Prop :=
  frame.body.HeadersWellFormed frame.outerHeader frame.innerHeaders

end TDN.LayeredFrame

namespace TDN.LayeredFrame

@[simp] lemma TunnelFrame.forwarded_body (frame : TunnelFrame) : frame.forwarded.body = frame.body := by
  unfold TunnelFrame.forwarded
  cases frame.visibleHeader <;> rfl

end TDN.LayeredFrame
