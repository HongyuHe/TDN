import TDN.Requirements.TwoLayerOverlayArchitecture
import TDN.Requirements.MultiProtocolPacketDefinitions
import TDN.Models.EncapDecapBalance

namespace TDN.Requirements

structure TunnelBoundaryView (State Action : Type) where
  lts : Cslib.LTS State Action
  outboundEntry : State → Prop
  outboundExit : State → Prop
  inboundEntry : State → Prop
  inboundExit : State → Prop
  outboundProtected : State → Prop
  inboundDecryptionOccurred : State → List Action → State → Prop
  splitTunnelExit : State → Prop

structure EncryptionComponentConfiguration where
  id : String
  protocol : EncryptionProtocol
  isEspTunnelMode : Bool
  hasAssociatedIPTunnel : Bool
  outboundMACPolicy : Bool
  inboundMACPolicy : Bool

def BoundaryNoBypass {S A : Type} (view : TunnelBoundaryView S A) : Prop :=
  (∀ start finish actions, view.outboundEntry start → view.lts.MTr start actions finish →
    view.outboundExit finish → view.outboundProtected finish) ∧
  (∀ start finish actions, view.inboundEntry start → view.lts.MTr start actions finish →
    view.inboundExit finish → view.inboundDecryptionOccurred start actions finish) ∧
  ∀ start finish actions, view.outboundEntry start → view.lts.MTr start actions finish →
    ¬ view.splitTunnelExit finish

def state_level_inner_no_bypass {S A : Type} (view : TunnelBoundaryView S A)
    (components : List EncryptionComponentConfiguration)
    (outboundMACObjective inboundMACObjective : Bool) : Prop :=
  BoundaryNoBypass view ∧ ∀ component ∈ components,
    (component.protocol = .ipsec → component.isEspTunnelMode = true ∧ component.hasAssociatedIPTunnel = true) ∧
    (outboundMACObjective = true → component.outboundMACPolicy = true) ∧
    (inboundMACObjective = true → component.inboundMACPolicy = true)

def state_level_outer_no_bypass {S A : Type} (view : TunnelBoundaryView S A)
    (components : List EncryptionComponentConfiguration)
    (outboundMACObjective inboundMACObjective : Bool)
    (receivedGrayNonControl : S → Prop) (alreadyEncrypted : S → Prop) : Prop :=
  BoundaryNoBypass view ∧
  (∀ state, receivedGrayNonControl state → alreadyEncrypted state) ∧
  ∀ component ∈ components,
    (component.protocol = .ipsec → component.isEspTunnelMode = true) ∧
    (outboundMACObjective = true → component.outboundMACPolicy = true) ∧
    (inboundMACObjective = true → component.inboundMACPolicy = true)

open MultiProtocolForwarding in
theorem protected_black_forwarding_has_two_encryptions (model : TunnelForwardingModel)
    (sources blackIfaces : List Nat) (protection : red_payload_has_two_layers_at_black_egress model sources blackIfaces)
    {start finish : TunnelForwardingState} {actions : List TunnelForwardingAction}
    (origin : MultiProtocolRedOrigin sources start) (run : (DeviceDatapath.lts model).MTr start actions finish)
    (ready : finish.datapathStage = .egressReady) (black : finish.iface ∈ blackIfaces) :
    2 ≤ (actions.map encapsulationCount).sum := by
  have growth := stack_growth_requires_encryptions model run
  simpa [multi_protocol_red_origin_has_no_layers sources origin, protection start finish actions origin run ready black] using growth

open MultiProtocolForwarding in
theorem two_layer_plaintext_restoration_has_two_decryptions (model : TunnelForwardingModel)
    {start finish : TunnelForwardingState} {actions : List TunnelForwardingAction}
    (run : (DeviceDatapath.lts model).MTr start actions finish)
    (initial : start.frame.body.protectionLayers.length = 2) (plaintext : finish.frame.body.protectionLayers = []) :
    2 ≤ (actions.map decapsulationCount).sum := by
  simpa [initial, plaintext] using stack_removal_requires_decryptions model run

end TDN.Requirements
