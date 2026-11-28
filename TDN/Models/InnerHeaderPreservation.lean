import TDN.Models.MultiProtocolEncryptionEvents

namespace TDN.MultiProtocolForwarding
open LayeredFrame

lemma unwrap_preserves_original_header
    (localAddress remote sourcePort destinationPort localSession : Nat)
    {protocol networkProtocol : String} (before after : EncapStack)
    (unwrapped : unwrapL2Tunnel localAddress remote sourcePort destinationPort localSession
      before protocol networkProtocol = some after) :
    after.originalHeader = before.originalHeader := by
  cases before <;> simp only [unwrapL2Tunnel] at unwrapped
  all_goals try cases unwrapped
  case l2Tunnel endpoint body =>
    split at unwrapped
    next matched => cases unwrapped; rfl
    next missed => cases unwrapped

lemma step_preserves_original_header {c : TunnelForwardingModel} {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (step : DeviceDatapath.Step c before action after) :
    after.frame.body.originalHeader = before.frame.body.originalHeader := by
  cases_datapath step <;> simp only [TunnelForwardingModel.forwarded_frame_body, TunnelForwardingModel.ipsec_frame_body,
    TunnelForwardingModel.macsec_frame_body, TunnelForwardingModel.macsec_pdu_frame_body, TunnelForwardingModel.l2_tunnel_frame_body, TunnelForwardingModel.restored_frame_body] <;> try rfl
  all_goals try simp_all only [EncapStack.originalHeader]
  all_goals exact unwrap_preserves_original_header _ _ _ _ _ _ _ ‹_›

theorem all_traces_preserve_original_header (c : TunnelForwardingModel)
    {before after : TunnelForwardingState} {actions : List TunnelForwardingAction} (run : (DeviceDatapath.lts c).MTr before actions after) :
    after.frame.body.originalHeader = before.frame.body.originalHeader := by
  have preserved : (DeviceDatapath.lts c).TrInv
      (fun state => state.frame.body.originalHeader = before.frame.body.originalHeader) := by
    intro first action last step valid
    exact (step_preserves_original_header (step)).trans valid
  exact Cslib.LTS.mtrInv_of_trInv preserved before actions after run rfl

end TDN.MultiProtocolForwarding
