import TDN.Models.Datapath.Cases

namespace TDN.MultiProtocolForwarding
open LayeredFrame

def ForwardsAlongTrace (net : TunnelForwardingModel) (startPkt : TunnelForwardingState)
    (actions : List TunnelForwardingAction) (endPkt : TunnelForwardingState) : Prop :=
  (DeviceDatapath.lts net).MTr startPkt actions endPkt

lemma _root_.TDN.DeviceDatapath.receive_preserves_payload {c : TunnelForwardingModel} {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (execution : (action, after) ∈ DeviceDatapath.receive c before) :
    after.frame.payload = before.frame.payload ∧
    after.frame.originDomain = before.frame.originDomain := by
  cases mode : c.headerProcessing <;> cases_component execution using DeviceDatapath.cases_receive <;>
    simp [TunnelForwardingState.advance, TunnelForwardingModel.forwardedFrame, TunnelForwardingModel.ipsecFrame, TunnelForwardingModel.encryptedMacsecFrame,
      TunnelForwardingModel.l2TunnelFrame, TunnelForwardingModel.macsecFrameWithOptions, TunnelForwardingModel.restoredFrame, mode, TunnelFrame.pushHeader, TunnelFrame.popHeader]

lemma _root_.TDN.IpRouting.steps_preserves_payload {c : TunnelForwardingModel} {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (execution : (action, after) ∈ IpRouting.steps c before) :
    after.frame.payload = before.frame.payload ∧
    after.frame.originDomain = before.frame.originDomain := by
  cases mode : c.headerProcessing <;> cases_component execution using IpRouting.cases_steps <;>
    simp [TunnelForwardingState.advance, TunnelForwardingModel.forwardedFrame, TunnelForwardingModel.ipsecFrame, TunnelForwardingModel.encryptedMacsecFrame,
      TunnelForwardingModel.l2TunnelFrame, TunnelForwardingModel.macsecFrameWithOptions, TunnelForwardingModel.restoredFrame, mode, TunnelFrame.pushHeader, TunnelFrame.popHeader]

lemma _root_.TDN.NetfilterAcl.steps_preserves_payload {c : TunnelForwardingModel} {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (execution : (action, after) ∈ NetfilterAcl.steps c before) :
    after.frame.payload = before.frame.payload ∧
    after.frame.originDomain = before.frame.originDomain := by
  cases mode : c.headerProcessing <;> cases_component execution using NetfilterAcl.cases_steps <;>
    simp [TunnelForwardingState.advance, TunnelForwardingModel.forwardedFrame, TunnelForwardingModel.ipsecFrame, TunnelForwardingModel.encryptedMacsecFrame,
      TunnelForwardingModel.l2TunnelFrame, TunnelForwardingModel.macsecFrameWithOptions, TunnelForwardingModel.restoredFrame, mode, TunnelFrame.pushHeader, TunnelFrame.popHeader]

lemma _root_.TDN.IpsecXfrm.steps_preserves_payload {c : TunnelForwardingModel} {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (execution : (action, after) ∈ IpsecXfrm.steps c before) :
    after.frame.payload = before.frame.payload ∧
    after.frame.originDomain = before.frame.originDomain := by
  cases mode : c.headerProcessing <;> cases_component execution using IpsecXfrm.cases_steps <;>
    simp [TunnelForwardingState.advance, TunnelForwardingModel.forwardedFrame, TunnelForwardingModel.ipsecFrame, TunnelForwardingModel.encryptedMacsecFrame,
      TunnelForwardingModel.l2TunnelFrame, TunnelForwardingModel.macsecFrameWithOptions, TunnelForwardingModel.restoredFrame, mode, TunnelFrame.pushHeader, TunnelFrame.popHeader]

lemma _root_.TDN.MacsecSecY.steps_preserves_payload {c : TunnelForwardingModel} {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (execution : (action, after) ∈ MacsecSecY.steps c before) :
    after.frame.payload = before.frame.payload ∧
    after.frame.originDomain = before.frame.originDomain := by
  cases mode : c.headerProcessing <;> cases_component execution using MacsecSecY.cases_steps <;>
    simp [TunnelForwardingState.advance, TunnelForwardingModel.forwardedFrame, TunnelForwardingModel.ipsecFrame, TunnelForwardingModel.encryptedMacsecFrame,
      TunnelForwardingModel.l2TunnelFrame, TunnelForwardingModel.macsecFrameWithOptions, TunnelForwardingModel.restoredFrame, mode, TunnelFrame.pushHeader, TunnelFrame.popHeader]

lemma _root_.TDN.L2Tunnel.steps_preserves_payload {c : TunnelForwardingModel} {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (execution : (action, after) ∈ L2Tunnel.steps c before) :
    after.frame.payload = before.frame.payload ∧
    after.frame.originDomain = before.frame.originDomain := by
  cases mode : c.headerProcessing <;> cases_component execution using L2Tunnel.cases_steps <;>
    simp [TunnelForwardingState.advance, TunnelForwardingModel.forwardedFrame, TunnelForwardingModel.ipsecFrame, TunnelForwardingModel.encryptedMacsecFrame,
      TunnelForwardingModel.l2TunnelFrame, TunnelForwardingModel.macsecFrameWithOptions, TunnelForwardingModel.restoredFrame, mode, TunnelFrame.pushHeader, TunnelFrame.popHeader]

lemma _root_.TDN.L2Bridge.steps_preserves_payload {c : TunnelForwardingModel} {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (execution : (action, after) ∈ L2Bridge.steps c before) :
    after.frame.payload = before.frame.payload ∧
    after.frame.originDomain = before.frame.originDomain := by
  cases mode : c.headerProcessing <;> cases_component execution using L2Bridge.cases_steps <;>
    simp [TunnelForwardingState.advance, TunnelForwardingModel.forwardedFrame, TunnelForwardingModel.ipsecFrame, TunnelForwardingModel.encryptedMacsecFrame,
      TunnelForwardingModel.l2TunnelFrame, TunnelForwardingModel.macsecFrameWithOptions, TunnelForwardingModel.restoredFrame, mode, TunnelFrame.pushHeader, TunnelFrame.popHeader]

lemma _root_.TDN.L2Bridge.transmit_preserves_payload {c : TunnelForwardingModel} {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (execution : (action, after) ∈ L2Bridge.transmit c before) :
    after.frame.payload = before.frame.payload ∧
    after.frame.originDomain = before.frame.originDomain := by
  cases mode : c.headerProcessing <;> cases_component execution using L2Bridge.cases_transmit <;>
    simp [TunnelForwardingState.advance, TunnelForwardingModel.forwardedFrame, TunnelForwardingModel.ipsecFrame, TunnelForwardingModel.encryptedMacsecFrame,
      TunnelForwardingModel.l2TunnelFrame, TunnelForwardingModel.macsecFrameWithOptions, TunnelForwardingModel.restoredFrame, mode, TunnelFrame.pushHeader, TunnelFrame.popHeader]

lemma _root_.TDN.DeviceDatapath.deliver_preserves_payload {c : TunnelForwardingModel} {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (execution : (action, after) ∈ DeviceDatapath.deliver c before) :
    after.frame.payload = before.frame.payload ∧
    after.frame.originDomain = before.frame.originDomain := by
  cases mode : c.headerProcessing <;> cases_component execution using DeviceDatapath.cases_deliver <;>
    simp [TunnelForwardingState.advance, TunnelForwardingModel.forwardedFrame, TunnelForwardingModel.ipsecFrame, TunnelForwardingModel.encryptedMacsecFrame,
      TunnelForwardingModel.l2TunnelFrame, TunnelForwardingModel.macsecFrameWithOptions, TunnelForwardingModel.restoredFrame, mode, TunnelFrame.pushHeader, TunnelFrame.popHeader]

lemma step_preserves_payload {c : TunnelForwardingModel} {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (step : DeviceDatapath.Step c before action after) :
    after.frame.payload = before.frame.payload ∧
    after.frame.originDomain = before.frame.originDomain := by
  cases step with
  | receive member => exact DeviceDatapath.receive_preserves_payload member
  | routing member => exact IpRouting.steps_preserves_payload member
  | filter member => exact NetfilterAcl.steps_preserves_payload member
  | ipsec member => exact IpsecXfrm.steps_preserves_payload member
  | macsec member => exact MacsecSecY.steps_preserves_payload member
  | tunnel member => exact L2Tunnel.steps_preserves_payload member
  | bridge member => exact L2Bridge.steps_preserves_payload member
  | link member => exact L2Bridge.transmit_preserves_payload member
  | deliver member => exact DeviceDatapath.deliver_preserves_payload member
  | drop => exact ⟨rfl, rfl⟩

theorem all_traces_preserve_payload (c : TunnelForwardingModel)
    {before after : TunnelForwardingState} {actions : List TunnelForwardingAction}
    (run : (DeviceDatapath.lts c).MTr before actions after) :
    after.frame.payload = before.frame.payload ∧
    after.frame.originDomain = before.frame.originDomain := by
  have preserved : (DeviceDatapath.lts c).TrInv (fun state =>
      state.frame.payload = before.frame.payload ∧
      state.frame.originDomain = before.frame.originDomain) := by
    intro first action last step valid
    obtain ⟨payload, origin⟩ := step_preserves_payload step
    exact ⟨payload.trans valid.1, origin.trans valid.2⟩
  exact Cslib.LTS.mtrInv_of_trInv preserved before actions after run ⟨rfl, rfl⟩

end TDN.MultiProtocolForwarding
