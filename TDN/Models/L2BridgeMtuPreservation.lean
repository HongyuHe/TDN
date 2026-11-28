import TDN.Models.PerStageMtuInvariants
import TDN.Models.PayloadToNatEncoding

namespace TDN.MultiProtocolForwarding
open LayeredFrame PacketSource IpsecFrameEncoding


def EthernetSizeBound (mtu : Nat → Nat) (state : TunnelForwardingState) : Prop :=
  ∀ header, state.frame.body = .ethernet header →
    (LinkAdmission.decodePayload state.frame.payload).length ≤ mtu state.iface

structure EthernetMtuChecks (configuration : TunnelForwardingModel) (mtu : Nat → Nat) : Prop where
  physical : ∀ first last, configuration.physicalLink first last → mtu first ≤ mtu last
  bridge : ∀ first last, configuration.bridge first last → mtu first ≤ mtu last

lemma ethernet_no_visible (configuration : TunnelForwardingModel) (frame : TunnelFrame) (header : EthernetHeader)
    (body : frame.body = .ethernet header) : configuration.visibleHeader frame = none := by
  cases mode : configuration.headerProcessing <;>
    simp only [TunnelForwardingModel.visibleHeader, mode, TunnelFrame.visibleHeader, body, EncapStack.visibleHeader]


theorem device_step_preserves_ethernet_size {configuration : TunnelForwardingModel}
    {required : Nat → Bool} {mtu plaintextLimit authenticationLimit : Nat → Nat}
    (checks : SizeChecks configuration required mtu plaintextLimit authenticationLimit)
    (links : EthernetMtuChecks configuration mtu)
    {before after : TunnelForwardingState} {action : TunnelForwardingAction} (step : DeviceDatapath.Step configuration before action after)
    (invariant : EthernetSizeBound mtu before) : EthernetSizeBound mtu after := by
  intro header plain
  cases_datapath step
  case receive => exact invariant header plain
  case routeDecision _ route datapathStage visible permission =>
    obtain ⟨chosen, entry⟩ := permission
    have previous : before.frame.body = .ethernet header := by simpa only [TunnelForwardingModel.forwarded_frame_body] using plain
    rw [ethernet_no_visible configuration before.frame header previous] at visible
    cases visible
  case routeLocalOutputDecision _ route datapathStage visible permission =>
    obtain ⟨chosen, entry⟩ := permission
    rw [ethernet_no_visible configuration before.frame header plain] at visible
    cases visible
  case forwardFilterDecision => exact invariant header plain
  case outputFilterDecision => exact invariant header plain
  case encryptIPsecDecision => simp only [TunnelForwardingModel.ipsec_frame_body] at plain; cases plain
  case routeOuterPacketDecision _ route datapathStage visible permission =>
    obtain ⟨chosen, entry⟩ := permission
    rw [ethernet_no_visible configuration before.frame header plain] at visible
    cases visible
  case forwardWithoutEncapDecision => exact invariant header plain
  case decryptIPsecDecision policy association contents packet datapathStage encrypted visible permission tracking =>
    obtain ⟨configured, installed, bound, selected⟩ := permission
    have contentBody : contents = .ethernet header := by simpa only [TunnelForwardingModel.restored_frame_body] using plain
    rw [contentBody, EncapStack.visibleHeader] at visible
    cases visible
  case inputFilterDecision => exact invariant header plain
  case deliver => exact invariant header plain
  case deliverEthernet => exact invariant header plain
  case linkTransmit next datapathStage linked => exact (invariant header plain).trans (links.physical _ _ linked)
  case bridge next datapathStage member => exact (invariant header plain).trans (links.bridge _ _ member)
  case bridgeOutput next datapathStage member => exact (invariant header plain).trans (links.bridge _ _ member)
  case encryptMACsec iface association configured _ _ _ => simp only [checks.noMAC, List.not_mem_nil] at configured
  case protectMACsec iface association configured _ _ _ _ _ _ => simp only [checks.noMAC, List.not_mem_nil] at configured
  case validateMACsec iface association transmitted encryptFrames confidentialityOffset contents configured _ _ _ _ _ => simp only [checks.noMAC, List.not_mem_nil] at configured
  case unprotectedMACsec iface configured _ _ _ _ => simp only [checks.noMAC, List.not_mem_nil] at configured
  case decryptMACsec iface association transmitted contents configured _ _ _ _ _ => simp only [checks.noMAC, List.not_mem_nil] at configured
  case uncheckedMACsec iface configured _ _ _ => simp only [checks.noMAC, List.not_mem_nil] at configured
  case encapsulate iface configured _ _ => simp only [checks.noL2Tunnels, List.not_mem_nil] at configured
  case decapsulate iface contents configured _ _ _ => simp only [checks.noL2Tunnels, List.not_mem_nil] at configured
  case drop => exact invariant header plain

end TDN.MultiProtocolForwarding

namespace TDN.PacketSource

lemma ethernet_reassembly_size (datagram : EncodedDatagram) (header : LayeredFrame.EthernetHeader)
    (body : datagram.body = .ethernet header) (mtu : Nat) (reassembles : datagram.Reassembles mtu)
    (decoded : datagram.Decoded) : datagram.application.length ≤ mtu := by
  have lengths : datagram.fragments.length = 1 := by
    have rest := reassembles.2.2
    rw [body] at rest
    exact rest.1
  obtain ⟨fragment, fragments⟩ := List.length_eq_one_iff.mp lengths
  have bounded := (reassembles.2.1 fragment (by simp [fragments])).2
  have data := reassembles.1.2.2.2
  rw [fragments] at data
  have payload : fragment.data = datagram.application := by
    rw [EncodedDatagram.Decoded, body] at decoded
    simpa only [List.map_singleton, List.flatten_singleton, EncodedFragment.AsPiece, EncodedDatagram.Data,
      decoded.1, List.nil_append] using data
  simpa only [EncodedFragment.mtuPayloadBytes, body, payload] using bounded

end TDN.PacketSource
