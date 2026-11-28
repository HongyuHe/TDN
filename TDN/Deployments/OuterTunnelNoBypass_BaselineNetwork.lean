import TDN.Deployments.OuterTunnelNoBypass_BaselineNetworkInventoryChecks
import TDN.Deployments.OuterTunnelNoBypass_BaselineNetworkConfigChecks
import TDN.Deployments.OuterTunnelNoBypass_BaselineNetworkMtuChecks

namespace TDN.Deployments.OuterTunnelNoBypass_BaselineNetwork
open Compliance Requirements Requirements.Msc OuterToGray_DeviceModel MtuSizing_Records StandardDataPlaneBridge

def codec (material : String → IpsecKeyMaterial) (primitive : ESPWire.GCMPrimitive IpsecKeyMaterial)
    (parameters : DataPlaneForwarding.EspSaTuple → IpsecFrameEncoding.Parameters) :=
  capturedCodec installations material primitive parameters

def deployment (material : String → IpsecKeyMaterial) (primitive : ESPWire.GCMPrimitive IpsecKeyMaterial)
    (parameters : DataPlaneForwarding.EspSaTuple → IpsecFrameEncoding.Parameters) (base : MscNetwork) :=
  completeDeployment records installations linkPolicies (codec material primitive parameters)
    networks attachments services base

lemma network_well_formed (material : String → IpsecKeyMaterial) (primitive : ESPWire.GCMPrimitive IpsecKeyMaterial)
    (parameters : DataPlaneForwarding.EspSaTuple → IpsecFrameEncoding.Parameters) (base : MscNetwork) :
    (deployment material primitive parameters base).WellFormed := by
  refine ⟨?_, captured_devices_unique, captured_interfaces_unique, captured_tunnels_unique⟩
  change ArchitectureReferences ((records.components.map Device.inventory).map DeviceInventory.id) networks records.tunnels
  native_decide

def deviceBinding (material : String → IpsecKeyMaterial) (primitive : ESPWire.GCMPrimitive IpsecKeyMaterial)
    (parameters : DataPlaneForwarding.EspSaTuple → IpsecFrameEncoding.Parameters) :=
  prototype records installations entries roles linkPolicies epoch (codec material primitive parameters) material

end TDN.Deployments.OuterTunnelNoBypass_BaselineNetwork
