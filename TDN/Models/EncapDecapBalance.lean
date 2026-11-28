import TDN.Models.MultiProtocolEncryptionEvents
import TDN.Models.TracePushPopBalance

namespace TDN.MultiProtocolForwarding
open LayeredFrame

def encapsulationCount : TunnelForwardingAction → Nat
  | .encryptIPsec | .encryptMACsec => 1
  | _ => 0

def decapsulationCount : TunnelForwardingAction → Nat
  | .decryptIPsec | .decryptMACsec => 1
  | _ => 0

lemma step_envelope_balance {c : TunnelForwardingModel} {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (step : DeviceDatapath.Step c before action after) :
    after.frame.body.protectionLayers.length + decapsulationCount action =
      before.frame.body.protectionLayers.length + encapsulationCount action := by
  cases_datapath step <;> simp only [TunnelForwardingModel.forwarded_frame_body, TunnelForwardingModel.ipsec_frame_body,
    TunnelForwardingModel.macsec_frame_body, TunnelForwardingModel.macsec_pdu_frame_body,
    TunnelForwardingModel.l2_tunnel_frame_body, TunnelForwardingModel.restored_frame_body,
    encapsulationCount, decapsulationCount] <;> try rfl
  all_goals try simp_all [EncapStack.protectionLayers]
  all_goals exact congrArg List.length (successful_l2_tunnel_unwrap_preserves_layers _ _ _ _ _ _ _ ‹_›)

theorem forwarding_envelope_balance (c : TunnelForwardingModel) {before after : TunnelForwardingState} {actions : List TunnelForwardingAction}
    (run : (DeviceDatapath.lts c).MTr before actions after) :
    after.frame.body.protectionLayers.length + (actions.map decapsulationCount).sum =
      before.frame.body.protectionLayers.length + (actions.map encapsulationCount).sum :=
  TracePushPopBalance.trace_balance (DeviceDatapath.lts c) (fun s => s.frame.body.protectionLayers.length)
    encapsulationCount decapsulationCount (fun _ _ _ step => step_envelope_balance step) run

theorem stack_growth_requires_encryptions (c : TunnelForwardingModel)
    {before after : TunnelForwardingState} {actions : List TunnelForwardingAction} (run : (DeviceDatapath.lts c).MTr before actions after) :
    after.frame.body.protectionLayers.length - before.frame.body.protectionLayers.length ≤
      (actions.map encapsulationCount).sum :=
  TracePushPopBalance.increase_requires_pushes (DeviceDatapath.lts c) (fun s => s.frame.body.protectionLayers.length)
    encapsulationCount decapsulationCount (fun _ _ _ step => step_envelope_balance step) run

theorem stack_removal_requires_decryptions (c : TunnelForwardingModel)
    {before after : TunnelForwardingState} {actions : List TunnelForwardingAction} (run : (DeviceDatapath.lts c).MTr before actions after) :
    before.frame.body.protectionLayers.length - after.frame.body.protectionLayers.length ≤
      (actions.map decapsulationCount).sum := by
  have balance := forwarding_envelope_balance c run
  omega

end TDN.MultiProtocolForwarding
