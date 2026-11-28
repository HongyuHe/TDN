import TDN.Models.MultiProtocolForwarding
import TDN.Models.TunnelSaOriginAttribution

namespace TDN.MultiProtocolForwarding
open LayeredFrame

def ProducedIPBodies (c : TunnelForwardingModel) : EncapStack → Prop
  | .datagram _ | .ethernet _ => True
  | .ipsec token body => DataPlaneForwarding.ProducedSaTuple c.ip token ∧ ProducedIPBodies c body
  | .macsecEncrypted _ body | .macsecWithOptions _ _ _ body | .l2Tunnel _ body => ProducedIPBodies c body

lemma unwrap_preserves_ip_provenance (c : TunnelForwardingModel)
    (localAddress remote sourcePort destinationPort localSession : Nat) {protocol networkProtocol : String} (before after : EncapStack)
    (valid : ProducedIPBodies c before)
    (unwrapped : unwrapL2Tunnel localAddress remote sourcePort destinationPort localSession before protocol networkProtocol = some after) :
    ProducedIPBodies c after := by
  cases before <;> simp only [unwrapL2Tunnel] at unwrapped
  all_goals try cases unwrapped
  case l2Tunnel endpoint body =>
    split at unwrapped
    next matched => cases unwrapped; exact valid
    next missed => cases unwrapped

lemma step_preserves_ip_provenance {c : TunnelForwardingModel} {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (step : DeviceDatapath.Step c before action after) (valid : ProducedIPBodies c before.frame.body) :
    ProducedIPBodies c after.frame.body := by
  cases_datapath step <;>
    try simp only [TunnelForwardingModel.forwarded_frame_body, TunnelForwardingModel.ipsec_frame_body, TunnelForwardingModel.macsec_frame_body, TunnelForwardingModel.macsec_pdu_frame_body,
      TunnelForwardingModel.l2_tunnel_frame_body, TunnelForwardingModel.restored_frame_body] <;> try exact valid
  case encryptIPsecDecision _ policy association datapathStage visible permission =>
    obtain ⟨selected, installed, bound⟩ := permission
    exact ⟨⟨before.iface, policy, (DataPlaneForwarding.matched_policy_is_configured selected).1,
      association, installed, bound, rfl⟩, valid⟩
  case decryptIPsecDecision policy association body header datapathStage encrypted visible permission tracking =>
    obtain ⟨configured, installed, bound, selected⟩ := permission
    rw [encrypted] at valid
    exact valid.2
  case decryptMACsec iface association transmitted body configured datapathStage physical encrypted installed spi =>
    simpa only [encrypted, ProducedIPBodies] using valid
  case validateMACsec iface association transmitted encryptFrames offset body configured datapathStage physical framed installed spi =>
    simpa only [framed, ProducedIPBodies] using valid
  case drop => exact valid
  case decapsulate iface body configured datapathStage owner unwrapped =>
    exact unwrap_preserves_ip_provenance c _ _ _ _ _ _ _ valid unwrapped

theorem all_traces_preserve_ip_provenance (c : TunnelForwardingModel)
    {before after : TunnelForwardingState} {actions : List TunnelForwardingAction} (run : (DeviceDatapath.lts c).MTr before actions after)
    (initial : ProducedIPBodies c before.frame.body) : ProducedIPBodies c after.frame.body := by
  have preservation : (DeviceDatapath.lts c).TrInv (fun state => ProducedIPBodies c state.frame.body) :=
    fun _ _ _ step valid => step_preserves_ip_provenance (step) valid
  exact Cslib.LTS.mtrInv_of_trInv preservation before actions after run initial

theorem wire_matching_ipsec_decryption_is_admitted (c : TunnelForwardingModel)
    (agreement : DataPlaneForwarding.PeerTagAgreement c.ip) (state : TunnelForwardingState)
    (policy : DataPlaneForwarding.IpsecPolicy) (association : DataPlaneForwarding.InstalledSa)
    (transmitted : DataPlaneForwarding.EspSaTuple) (body : EncapStack) (header : PacketPolicy.Packet)
    (datapathStage : state.datapathStage = .received)
    (encrypted : state.frame.body = .ipsec transmitted body)
    (provenance : ProducedIPBodies c state.frame.body)
    (configured : policy ∈ c.ip.ingressPolicies state.iface)
    (installed : association ∈ c.ip.ingressSAs state.iface)
    (bound : DataPlaneForwarding.saMatchesPolicy association policy)
    (wire : DataPlaneForwarding.WireMatchesSaTuple transmitted association)
    (visible : body.visibleHeader = some header)
    (selected : policy.matches header = true) (tracking : String)
    (tracked : tracking ∈ c.trackingStates) :
    DeviceDatapath.Step c state .decryptIPsec
      { state with isInitialEntry := false, datapathStage := .ingress, ingressIface := state.iface, frame := c.restoredFrame state.frame body, authenticatedInboundPolicies := [policy.id], conntrackState := tracking } := by
  have produced : DataPlaneForwarding.ProducedSaTuple c.ip transmitted := by
    rw [encrypted] at provenance
    exact provenance.1
  have same := DataPlaneForwarding.wire_match_determines_annotated_sa_tuple agreement produced state.iface
    policy configured association installed bound wire
  exact .ipsec (IpsecXfrm.mem_decrypt policy association body header datapathStage (same ▸ encrypted)
    visible ⟨configured, installed, bound, selected⟩ tracking tracked)

end TDN.MultiProtocolForwarding
