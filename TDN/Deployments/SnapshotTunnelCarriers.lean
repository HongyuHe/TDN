import TDN.Requirements.OuterL2TunnelSpec
import TDN.Deployments.TunnelMatrix_InnerMacsec_OuterIpsec_Integrated_Fwd_VLAN0
import TDN.Deployments.TunnelMatrix_InnerMacsec_OuterIpsec_Integrated_Rev_VLAN0

namespace TDN.Deployments.PairingInnerMacsecOuterIpsec.ForwardVlan0

theorem actual_l2_tunnel_precedes_outer_encryption :
    (∃ l2Tunnel, usefulState6.frame.body =
      LayeredFrame.EncapStack.l2Tunnel l2Tunnel usefulState5.frame.body) ∧
    usefulState8.frame.body = usefulState6.frame.body ∧
    DeviceDatapath.Step config usefulState8 .encryptIPsec usefulState9 :=
  ⟨Requirements.l2_tunnel_step_wraps_the_exact_input_body config useful_step5, rfl, useful_step8⟩

theorem actual_l2_tunnel_preserves_inner_protection :
    usefulState6.frame.body.protectionLayers = usefulState5.frame.body.protectionLayers ∧
    usefulState6.frame.body.originalEthernet = usefulState5.frame.body.originalEthernet :=
  Requirements.l2_tunnel_step_preserves_existing_protection config useful_step5

end TDN.Deployments.PairingInnerMacsecOuterIpsec.ForwardVlan0

namespace TDN.Deployments.PairingInnerMacsecOuterIpsec.ReverseVlan0

theorem actual_l2_tunnel_precedes_outer_encryption :
    (∃ l2Tunnel, usefulState6.frame.body =
      LayeredFrame.EncapStack.l2Tunnel l2Tunnel usefulState5.frame.body) ∧
    usefulState8.frame.body = usefulState6.frame.body ∧
    DeviceDatapath.Step config usefulState8 .encryptIPsec usefulState9 :=
  ⟨Requirements.l2_tunnel_step_wraps_the_exact_input_body config useful_step5, rfl, useful_step8⟩

end TDN.Deployments.PairingInnerMacsecOuterIpsec.ReverseVlan0
