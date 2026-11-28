import TDN.Models.MultiProtocolForwarding

namespace TDN.Requirements
open MultiProtocolForwarding LayeredFrame

theorem l2_tunnel_step_wraps_the_exact_input_body (config : TunnelForwardingModel)
    {before after : TunnelForwardingState} (step : DeviceDatapath.Step config before .encapsulate after) :
    ∃ l2Tunnel, after.frame.body = .l2Tunnel l2Tunnel before.frame.body := by
  cases_datapath step
  case encapsulate iface configured datapathStage virtualIface => exact ⟨iface.transmit, by simp⟩

theorem l2_tunnel_step_preserves_existing_protection (config : TunnelForwardingModel)
    {before after : TunnelForwardingState} (step : DeviceDatapath.Step config before .encapsulate after) :
    after.frame.body.protectionLayers = before.frame.body.protectionLayers ∧
      after.frame.body.originalEthernet = before.frame.body.originalEthernet := by
  obtain ⟨l2Tunnel, body⟩ := l2_tunnel_step_wraps_the_exact_input_body config step
  rw [body]
  exact ⟨rfl, rfl⟩

end TDN.Requirements
