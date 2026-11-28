import TDN.Models.Datapath.IpRouting
import TDN.Models.Datapath.NetfilterAcl
import TDN.Models.Datapath.IpsecXfrm
import TDN.Models.NestedTunnelFrame
import TDN.Models.Datapath.LinkFilter

namespace TDN.MultiProtocolForwarding
open LayeredFrame

structure MacsecSecY where
  controlledPort : Nat
  commonPort : Nat
  settings : LinkProtection.MacsecPortConfig
  transmitAssociation : Option MacsecAssociation
  receiveAssociations : List MacsecAssociation
  isStrictValidation : Bool
  deriving DecidableEq

structure L2TunnelIface where
  virtualIface : Nat
  routingIface : Nat
  transmit : EthernetTunnelHeader
  localSession : Nat
  deriving DecidableEq

structure HeaderProcessing where
  ipsecHopLimit : Nat → Nat
  l2TunnelHopLimit : Nat → Nat

structure TunnelForwardingModel where
  ip : DataPlaneForwarding.DataPlaneModel
  macsecPorts : List MacsecSecY
  l2Tunnels : List L2TunnelIface
  headerProcessing : Option HeaderProcessing := none
  linkPolicies : List (Nat × LinkAdmission.IfacePolicy) := []
  linkEncoding : Nat → LayeredFrame.TunnelFrame → Option LinkAdmission.EthernetFrame := fun _ _ => none
  trackingStates : List String := ["new", "established", "related", "invalid", "untracked", "NEW", "ESTABLISHED", "RELATED", "INVALID", "UNTRACKED", ""]
  l3PacketBytes : EncapStack → Nat → Option Nat := fun body _ =>
    body.visibleHeader.bind PacketPolicy.Packet.l3PacketBytes

@[simp] abbrev TunnelForwardingModel.bridge (model : TunnelForwardingModel) := model.ip.bridge

@[simp] abbrev TunnelForwardingModel.physicalLink (model : TunnelForwardingModel) := model.ip.link

def TunnelForwardingModel.forwardedFrame (configuration : TunnelForwardingModel) (frame : TunnelFrame) : TunnelFrame :=
  match configuration.headerProcessing with
  | none => frame
  | some _ => frame.forwarded

def TunnelForwardingModel.ipsecFrame (configuration : TunnelForwardingModel) (iface : Nat) (frame : TunnelFrame)
    (association : DataPlaneForwarding.EspSaTuple) : TunnelFrame :=
  match configuration.headerProcessing with
  | none => { frame with body := .ipsec association frame.body }
  | some processing =>
      frame.pushHeader (.ipsec association frame.body)
        (some { mkOuterHeader association.sender association.receiver "esp" 0 0 with
          hopLimit := processing.ipsecHopLimit iface })

def TunnelForwardingModel.encryptedMacsecFrame (configuration : TunnelForwardingModel) (frame : TunnelFrame)
    (association : MacsecAssociation) : TunnelFrame :=
  match configuration.headerProcessing with
  | none => { frame with body := .macsecEncrypted association frame.body }
  | some _ => frame.pushHeader (.macsecEncrypted association frame.body) none

def TunnelForwardingModel.macsecFrameWithOptions (configuration : TunnelForwardingModel) (frame : TunnelFrame)
    (association : MacsecAssociation) (encryptFrames : Bool) (confidentialityOffset : Nat) : TunnelFrame :=
  match configuration.headerProcessing with
  | none => { frame with body := .macsecWithOptions association encryptFrames confidentialityOffset frame.body }
  | some _ => frame.pushHeader (.macsecWithOptions association encryptFrames confidentialityOffset frame.body) none

def TunnelForwardingModel.l2TunnelFrame (configuration : TunnelForwardingModel) (iface : Nat) (frame : TunnelFrame)
    (l2Tunnel : EthernetTunnelHeader) : TunnelFrame :=
  match configuration.headerProcessing with
  | none => { frame with body := .l2Tunnel l2Tunnel frame.body }
  | some processing =>
      frame.pushHeader (.l2Tunnel l2Tunnel frame.body)
        (some { mkOuterHeader l2Tunnel.source l2Tunnel.destination l2Tunnel.networkProtocol
          l2Tunnel.sourcePort l2Tunnel.destinationPort with hopLimit := processing.l2TunnelHopLimit iface })

def TunnelForwardingModel.restoredFrame (configuration : TunnelForwardingModel) (frame : TunnelFrame) (body : EncapStack) : TunnelFrame :=
  match configuration.headerProcessing with
  | none => { frame with body := body }
  | some _ => frame.popHeader body

def TunnelForwardingModel.visibleHeader (configuration : TunnelForwardingModel) (frame : TunnelFrame) : Option PacketPolicy.Packet :=
  match configuration.headerProcessing with
  | none => frame.body.visibleHeader
  | some _ => frame.visibleHeader

structure TunnelForwardingState where
  isInitialEntry : Bool := false
  iface : Nat
  datapathStage : DataPlaneForwarding.DatapathStage
  frame : TunnelFrame
  ingressIface : Nat
  authenticatedInboundPolicies : List Nat
  conntrackState : String
  deriving DecidableEq

inductive TunnelForwardingAction where
  | receive | route | forwardFilter | inputFilter | outputFilter
  | encryptIPsec | decryptIPsec | encryptMACsec | decryptMACsec | protectMACsec | validateMACsec
  | encapsulate | decapsulate | linkTransmit | bridge | forwardWithoutEncap | deliver | drop
  deriving DecidableEq, Repr

def policyHeader (c : TunnelForwardingModel) (state : TunnelForwardingState) (header : PacketPolicy.Packet) : PacketPolicy.Packet :=
  { c.ip.aclPacket state.iface header state.authenticatedInboundPolicies with
    ingress := c.ip.interfaceName state.ingressIface, connectionState := state.conntrackState,
    l3PacketBytes := c.l3PacketBytes state.frame.body state.frame.payload }

@[simp] lemma policyHeader_destination (model : TunnelForwardingModel) (state : TunnelForwardingState)
    (header : PacketPolicy.Packet) : (policyHeader model state header).destination = header.destination := rfl

def fullMACsecTransmit (iface : MacsecSecY) (association : MacsecAssociation) (body : EncapStack) : Prop :=
  iface.transmitAssociation = some association ∧
  LinkProtection.transmit iface.settings (some association.keyGeneration) body =
    some (.encrypted association.keyGeneration 0 body)

def TunnelForwardingModel.LinkPath (c : TunnelForwardingModel) (iface : Nat) : Prop :=
  (∃ mac ∈ c.macsecPorts, mac.commonPort = iface) ∨
  (∃ next, c.bridge iface next ∨ c.bridge next iface) ∨
  ∃ l2Tunnel ∈ c.l2Tunnels, l2Tunnel.virtualIface = iface

def TunnelForwardingModel.LinkAdmitted (c : TunnelForwardingModel) (iface : Nat) (outbound : Bool)
    (frame : LayeredFrame.TunnelFrame) : Prop :=
  ∃ encoded, c.linkEncoding iface frame = some encoded ∧ encoded.Describes frame ∧
    LinkAdmission.Admitted c.linkPolicies iface outbound
      (encoded.Packet (if outbound then "" else c.ip.interfaceName iface)
        (if outbound then c.ip.interfaceName iface else ""))

def ForwardableHeader (header : PacketPolicy.Packet) : Prop :=
  1 < header.hopLimit

def TunnelForwardingModel.HeaderGenerationKnown (c : TunnelForwardingModel) (ifaces : List Nat) : Prop :=
  ∃ processing, c.headerProcessing = some processing ∧
    ∀ iface ∈ ifaces,
      0 < processing.ipsecHopLimit iface ∧ processing.ipsecHopLimit iface ≤ 255 ∧
      0 < processing.l2TunnelHopLimit iface ∧ processing.l2TunnelHopLimit iface ≤ 255

def TunnelForwardingModel.LinkEncodingComplete (c : TunnelForwardingModel) (state : TunnelForwardingState) : Prop :=
  c.LinkPath state.iface →
    ∃ encoded, c.linkEncoding state.iface state.frame = some encoded ∧
      encoded.Describes state.frame

@[simp] lemma TunnelForwardingModel.forwarded_frame_body (c : TunnelForwardingModel) (frame : TunnelFrame) :
    (c.forwardedFrame frame).body = frame.body := by
  cases mode : c.headerProcessing <;> simp [TunnelForwardingModel.forwardedFrame, mode]

@[simp] lemma TunnelForwardingModel.ipsec_frame_body (c : TunnelForwardingModel) (iface : Nat) (frame : TunnelFrame)
    (association : DataPlaneForwarding.EspSaTuple) :
    (c.ipsecFrame iface frame association).body = .ipsec association frame.body := by
  unfold TunnelForwardingModel.ipsecFrame
  cases c.headerProcessing <;> rfl

@[simp] lemma TunnelForwardingModel.macsec_frame_body (c : TunnelForwardingModel) (frame : TunnelFrame)
    (association : MacsecAssociation) :
    (c.encryptedMacsecFrame frame association).body = .macsecEncrypted association frame.body := by
  unfold TunnelForwardingModel.encryptedMacsecFrame
  cases c.headerProcessing <;> rfl

@[simp] lemma TunnelForwardingModel.macsec_pdu_frame_body (c : TunnelForwardingModel) (frame : TunnelFrame)
    (association : MacsecAssociation) (encryptFrames : Bool) (confidentialityOffset : Nat) :
    (c.macsecFrameWithOptions frame association encryptFrames confidentialityOffset).body =
      .macsecWithOptions association encryptFrames confidentialityOffset frame.body := by
  unfold TunnelForwardingModel.macsecFrameWithOptions
  cases c.headerProcessing <;> rfl

@[simp] lemma TunnelForwardingModel.l2_tunnel_frame_body (c : TunnelForwardingModel) (iface : Nat) (frame : TunnelFrame)
    (endpoint : EthernetTunnelHeader) :
    (c.l2TunnelFrame iface frame endpoint).body = .l2Tunnel endpoint frame.body := by
  unfold TunnelForwardingModel.l2TunnelFrame
  cases c.headerProcessing <;> rfl

@[simp] lemma TunnelForwardingModel.restored_frame_body (c : TunnelForwardingModel) (frame : TunnelFrame) (body : EncapStack) :
    (c.restoredFrame frame body).body = body := by
  unfold TunnelForwardingModel.restoredFrame
  cases c.headerProcessing <;> rfl

end TDN.MultiProtocolForwarding

namespace TDN.MultiProtocolForwarding
open LayeredFrame

instance (c : TunnelForwardingModel) (iface : Nat) : Decidable (c.LinkPath iface) := by
  let connected := ∃ e ∈ c.ip.bridges, e.1 = iface ∨ e.2 = iface
  have directions : connected ↔ ∃ next, c.bridge iface next ∨ c.bridge next iface := by
    constructor
    · rintro ⟨⟨a, b⟩, member, rfl | rfl⟩
      · exact ⟨b, Or.inl member⟩
      · exact ⟨a, Or.inr member⟩
    · rintro ⟨next, h | h⟩
      · exact ⟨(iface, next), h, Or.inl rfl⟩
      · exact ⟨(next, iface), h, Or.inr rfl⟩
  unfold TunnelForwardingModel.LinkPath
  rw [← directions]
  dsimp [connected]
  infer_instance

instance (c : TunnelForwardingModel) (iface : Nat) (outbound : Bool) (frame : TunnelFrame) :
    Decidable (c.LinkAdmitted iface outbound frame) := by
  unfold TunnelForwardingModel.LinkAdmitted
  infer_instance

end TDN.MultiProtocolForwarding

namespace TDN.MultiProtocolForwarding
open LayeredFrame

abbrev Outcomes := List (TunnelForwardingAction × TunnelForwardingState)

def TunnelForwardingState.advance (state : TunnelForwardingState) (stage : DataPlaneForwarding.DatapathStage) :
    TunnelForwardingState := {state with isInitialEntry := false, datapathStage := stage}

def TunnelForwardingModel.wireAllowed (c : TunnelForwardingModel) (source target : Nat)
    (frame : TunnelFrame) : Bool :=
  decide ((c.LinkPath source → c.LinkAdmitted source true frame) ∧
    (c.LinkPath target → c.LinkAdmitted target false frame) ∧
    (c.LinkPath source ∨ c.LinkPath target → c.linkEncoding source frame = c.linkEncoding target frame))

def TunnelForwardingModel.bridgeAllowed (c : TunnelForwardingModel) (source target : Nat)
    (frame : TunnelFrame) : Bool :=
  decide (c.LinkAdmitted source false frame ∧ c.LinkAdmitted target true frame)

def TunnelForwardingModel.deliveryAllowed (c : TunnelForwardingModel) (iface : Nat) (frame : TunnelFrame) : Bool :=
  decide (frame.visibleHeader = none → c.LinkPath iface → c.LinkAdmitted iface false frame)

end TDN.MultiProtocolForwarding
