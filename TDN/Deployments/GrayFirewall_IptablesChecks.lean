import TDN.Deployments.Perimeter_DeviceModel
import TDN.Requirements.GrayFirewallDevicePolicyBridge
import TDN.Requirements.AuthorizedGrayControlFlows

namespace TDN.Deployments.GrayFirewall_IptablesChecks
open Compliance Requirements Requirements.Msc Requirements.DeriveEndpointInputOutputRules OuterToGray_DeviceModel Perimeter_DeviceModel

instance instDecidableGrayFirewallRole (net : MscNetwork) (component : String) :
    Decidable (net.IsDevice component .grayFirewall) := by
  unfold MscNetwork.IsDevice
  infer_instance

instance instDecidableRoutedGrayIface (inventory : PacketProcessing.Inventory) (iface : Nat)
    [DecidableRel inventory.configuration.bridge] :
    Decidable (DeriveDataPlaneFromDeviceRecords.RoutedIface inventory iface) := by
  unfold DeriveDataPlaneFromDeviceRecords.RoutedIface
  infer_instance

instance instDecidableBoundGrayPeer (record : InnerIpsecPair) (net : MscNetwork)
    [DecidableRel net.intendedPeer] : Decidable (record.Bound net) := by
  unfold InnerIpsecPair.Bound SameLevelComponents
  infer_instance

instance instDecidableRegisteredGrayReachableSource
    (records : Records) (services : List ServiceRegistration)
    (endpoints : List RedServiceEndpoint) (base : MscNetwork)
    (controls : List BoundaryControlFlow) (interface : String) :
    DecidablePred ((registeredDeployment records services endpoints base controls).reachableSource interface) := by
  change DecidablePred (records.reachableSource interface)
  infer_instance

def GrayCoreChecks (net : MscNetwork) (inventory : PacketProcessing.Inventory)
    (pairs : List InnerIpsecPair) (controls : List BoundaryControlFlow) : Prop :=
  (∀ record ∈ pairs, record.Bound net) ∧
  (∀ first ∈ net.devices, ∀ second ∈ net.devices, first.id = second.id → first = second) ∧
  GrayIPsecObservationChecks net ∧ GrayRevocationServiceAbsent net ∧
  (∀ tunnel ∈ net.tunnels, tunnel.layer = .inner → tunnel.protocol = .ipsec) ∧
  InnerIPsecAddressCoverage net pairs ∧ DeviceNamesUniqueByComponent inventory ∧
  (∀ record ∈ pairs, 0 < record.endpoints.sourceAddress ∧
    record.endpoints.sourceAddress < 2^32 ∧ record.endpoints.destinationAddress < 2^32) ∧
  GrayControlInventoryDisjoint net controls

instance (net : MscNetwork) (inventory : PacketProcessing.Inventory) (pairs : List InnerIpsecPair)
    (controls : List BoundaryControlFlow) [DecidableRel net.intendedPeer] :
    Decidable (GrayCoreChecks net inventory pairs controls) := by
  unfold GrayCoreChecks
  infer_instance

def GrayInterfaceChecks (net : MscNetwork) (inventory : PacketProcessing.Inventory)
    (pairs : List InnerIpsecPair) (interface : Interface) : Prop :=
  net.IsDevice interface.device .grayFirewall →
    (∀ device ∈ net.devices, device.id = interface.device →
      device.kind = .grayFirewall ∧ device.layer = none) ∧
    (∀ iface ∈ inventory.ifaces,
      inventory.componentName (inventory.configuration.ip.owner iface) = interface.device →
      inventory.configuration.ip.ingressPolicies iface = []) ∧
    PeerEndpointSeparation net pairs interface ∧
    (∀ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface.id →
      DeriveDataPlaneFromDeviceRecords.RoutedIface inventory iface) ∧
    InterfaceMtuBound net interface (interface.mtu.getD 0) ∧
    (∀ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface.id →
      ∀ policy ∈ net.policies, policy.interface = interface.id →
        policy.defaultVerdict = .deny ∧ ∀ rule ∈ policy.rules, rule.verdict = .allow →
          GrayIPsecRuleChecks net interface (inventory.configuration.ip.interfaceName iface)
            policy.direction pairs rule)

set_option synthInstance.maxSize 2048 in
instance (net : MscNetwork) (inventory : PacketProcessing.Inventory) (pairs : List InnerIpsecPair)
    (interface : Interface) [DecidableRel inventory.configuration.bridge]
    [DecidablePred (net.reachableSource interface.id)] :
    Decidable (GrayInterfaceChecks net inventory pairs interface) := by
  unfold GrayInterfaceChecks
  infer_instance

def GrayPermitChecks (net : MscNetwork) (inventory : PacketProcessing.Inventory)
    (pairs : List InnerIpsecPair) (interface : Interface) : Prop :=
  net.IsDevice interface.device .grayFirewall →
    ∀ direction ∈ [Direction.inbound, .outbound], GrayForwardChecks net inventory pairs interface direction

set_option synthInstance.maxSize 2048 in
instance (net : MscNetwork) (inventory : PacketProcessing.Inventory) (pairs : List InnerIpsecPair)
    (interface : Interface) [∀ name, DecidablePred (net.reachableSource name)] :
    Decidable (GrayPermitChecks net inventory pairs interface) := by
  unfold GrayPermitChecks
  infer_instance

end TDN.Deployments.GrayFirewall_IptablesChecks
