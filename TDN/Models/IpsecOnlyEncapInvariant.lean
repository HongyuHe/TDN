import TDN.Models.MultiProtocolForwarding

namespace TDN.LayeredFrame

def EncapStack.IPsecOnly (known : DataPlaneForwarding.EspSaTuple → Prop) : EncapStack → Prop
  | .datagram _ | .ethernet _ => True
  | .ipsec association body => known association ∧ body.IPsecOnly known ∧
      body.visibleHeader.isSome = true
  | .macsecEncrypted _ _ | .macsecWithOptions _ _ _ _ | .l2Tunnel _ _ => False

end TDN.LayeredFrame

namespace TDN.MultiProtocolForwarding
open LayeredFrame

lemma TunnelForwardingModel.visible_implies_body_header {configuration : TunnelForwardingModel} {frame : TunnelFrame}
    {header : PacketPolicy.Packet} (visible : configuration.visibleHeader frame = some header) :
    frame.body.visibleHeader.isSome = true := by
  cases mode : configuration.headerProcessing with
  | none => simpa only [TunnelForwardingModel.visibleHeader, mode, Option.isSome_some] using
      congrArg Option.isSome visible
  | some processing =>
    cases shape : frame.body.visibleHeader with
    | none => simp [TunnelForwardingModel.visibleHeader, mode, TunnelFrame.visibleHeader, shape] at visible
    | some nominal => rfl

lemma step_preserves_ipsec_body_shape {configuration : TunnelForwardingModel}
    (noMAC : configuration.macsecPorts = []) (noL2Tunnels : configuration.l2Tunnels = [])
    (known : DataPlaneForwarding.EspSaTuple → Prop)
    (installed : ∀ iface policy association,
      policy ∈ configuration.ip.egressPolicies iface → association ∈ configuration.ip.egressSAs iface →
      DataPlaneForwarding.saMatchesPolicy association policy → known (policy.saTuple association))
    {before after : TunnelForwardingState} {action : TunnelForwardingAction} (step : DeviceDatapath.Step configuration before action after)
    (shape : before.frame.body.IPsecOnly known) : after.frame.body.IPsecOnly known := by
  cases_datapath step
  case receive => exact shape
  case routeDecision => simpa only [TunnelForwardingModel.forwarded_frame_body] using shape
  case routeLocalOutputDecision => exact shape
  case forwardFilterDecision => exact shape
  case outputFilterDecision => exact shape
  case encryptIPsecDecision _ policy association datapathStage visible permission =>
    obtain ⟨selected, member, bound⟩ := permission
    simp only [TunnelForwardingModel.ipsec_frame_body, EncapStack.IPsecOnly]
    exact ⟨installed _ policy association (DataPlaneForwarding.matched_policy_is_configured selected).1 member bound,
      shape, TunnelForwardingModel.visible_implies_body_header visible⟩
  case routeOuterPacketDecision => exact shape
  case forwardWithoutEncapDecision => exact shape
  case decryptIPsecDecision policy association contents header datapathStage encrypted visible permission tracking =>
    obtain ⟨configured, member, bound, selected⟩ := permission
    rw [encrypted] at shape
    simpa only [TunnelForwardingModel.restored_frame_body] using shape.2.1
  case inputFilterDecision => exact shape
  case deliver => exact shape
  case deliverEthernet => exact shape
  case linkTransmit => exact shape
  case bridge => exact shape
  case bridgeOutput => exact shape
  case encryptMACsec iface association configured _ _ _ => simp only [noMAC, List.not_mem_nil] at configured
  case protectMACsec iface association configured _ _ _ _ _ _ => simp only [noMAC, List.not_mem_nil] at configured
  case validateMACsec iface association transmitted encryptFrames confidentialityOffset contents configured _ _ _ _ _ => simp only [noMAC, List.not_mem_nil] at configured
  case unprotectedMACsec iface configured _ _ _ _ => simp only [noMAC, List.not_mem_nil] at configured
  case decryptMACsec iface association transmitted contents configured _ _ _ _ _ =>
    simp only [noMAC, List.not_mem_nil] at configured
  case uncheckedMACsec iface configured _ _ _ => simp only [noMAC, List.not_mem_nil] at configured
  case encapsulate iface configured _ _ => simp only [noL2Tunnels, List.not_mem_nil] at configured
  case decapsulate iface contents configured _ _ _ => simp only [noL2Tunnels, List.not_mem_nil] at configured
  case drop => exact shape

end TDN.MultiProtocolForwarding
