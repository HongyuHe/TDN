import TDN.Deployments.NestedProtection_HybridIpsecMacsecTraceData

namespace TDN.Deployments.NestedProtection_HybridIpsecMacsec
open Compliance Requirements Requirements.Msc MtuSizing_Records StandardDataPlaneBridge MultiProtocolForwarding LayeredFrame

set_option maxRecDepth 1000000

def ProtectionMove.Check (move : ProtectionMove) (before : MultiProtocolForwarding.TunnelForwardingState) : Prop :=
  DeviceDatapath.Step configuration before move.operation (move.after before) ∧ move.operation ≠ .validateMACsec

instance (move : ProtectionMove) (before : MultiProtocolForwarding.TunnelForwardingState) : Decidable (move.Check before) :=
  inferInstanceAs (Decidable (DeviceDatapath.Step configuration before move.operation (move.after before) ∧
    move.operation ≠ .validateMACsec))

end TDN.Deployments.NestedProtection_HybridIpsecMacsec
