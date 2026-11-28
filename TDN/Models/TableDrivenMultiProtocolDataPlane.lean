import TDN.Models.MultiProtocolEncapPreservation
import TDN.Models.RouteAwareAclChecks

namespace TDN.MultiProtocolForwarding
open LayeredFrame

def dataPlaneModelFromRecords (devices : List DataPlaneForwarding.DeviceData) (ifaces : List DataPlaneForwarding.IfaceData)
    (routes : List DataPlaneForwarding.FibRoute) (links bridges : List (Nat × Nat))
    (macsecPorts : List MacsecSecY) (l2Tunnels : List L2TunnelIface) : TunnelForwardingModel :=
  { ip := DataPlaneForwarding.dataPlaneModelFromRecords devices ifaces routes links bridges,
    macsecPorts := macsecPorts, l2Tunnels := l2Tunnels }

def MACTransmitCheck (ifaces : List DataPlaneForwarding.IfaceData) (iface : MacsecSecY) : Prop :=
  match iface.transmitAssociation with
  | none => True
  | some association =>
      association.tag :: (DataPlaneForwarding.ifaceAt ifaces iface.controlledPort).stack =
        (DataPlaneForwarding.ifaceAt ifaces iface.commonPort).stack

def L2TunnelRouteChecks (devices : List DataPlaneForwarding.DeviceData) (ifaces : List DataPlaneForwarding.IfaceData)
    (routes : List DataPlaneForwarding.FibRoute) (l2Tunnels : List L2TunnelIface) : Prop :=
  ∀ l2Tunnel ∈ l2Tunnels, ∀ route ∈ routes, route.ingress = l2Tunnel.routingIface →
    route.destPrefixLow ≤ (l2TunnelHeader l2Tunnel).destination →
    (l2TunnelHeader l2Tunnel).destination ≤ route.destPrefixHigh →
    let selected := DataPlaneForwarding.lookupSpdPolicies
      (DataPlaneForwarding.deviceAt devices (DataPlaneForwarding.ifaceAt ifaces route.egress).owner).egressPolicies
        (l2TunnelHeader l2Tunnel)
    (selected = [] → (DataPlaneForwarding.ifaceAt ifaces l2Tunnel.routingIface).stack =
      (DataPlaneForwarding.ifaceAt ifaces route.egress).stack) ∧
    (∀ policy ∈ selected, policy.tag :: (DataPlaneForwarding.ifaceAt ifaces l2Tunnel.routingIface).stack =
      (DataPlaneForwarding.ifaceAt ifaces route.egress).stack)

instance (ifaces : List DataPlaneForwarding.IfaceData) (iface : MacsecSecY) :
    Decidable (MACTransmitCheck ifaces iface) := by
  unfold MACTransmitCheck
  split <;> infer_instance

instance (devices : List DataPlaneForwarding.DeviceData) (ifaces : List DataPlaneForwarding.IfaceData)
    (routes : List DataPlaneForwarding.FibRoute) (l2Tunnels : List L2TunnelIface) :
    Decidable (L2TunnelRouteChecks devices ifaces routes l2Tunnels) := by
  unfold L2TunnelRouteChecks
  infer_instance

instance (sender receiver : L2TunnelIface) : Decidable (L2TunnelPeers sender receiver) := by
  unfold L2TunnelPeers
  infer_instance

theorem ip_conditions_from_routed_checks (devices : List DataPlaneForwarding.DeviceData)
    (ifaces : List DataPlaneForwarding.IfaceData) (routes : List DataPlaneForwarding.FibRoute)
    (links bridges : List (Nat × Nat))
    (checked : DataPlaneForwarding.PerHopEncapConditions
      (DataPlaneForwarding.dataPlaneModelFromRecords devices ifaces routes links [])
      (DataPlaneForwarding.expectedEncapStackFromRecords ifaces)) :
    DataPlaneForwarding.IpEncapConditions
      (DataPlaneForwarding.dataPlaneModelFromRecords devices ifaces routes links bridges)
      (DataPlaneForwarding.expectedEncapStackFromRecords ifaces) :=
  ⟨checked.routeOwner, checked.forward, checked.output, checked.routeOuterPacket⟩

theorem local_conditions_from_finite_checks (devices : List DataPlaneForwarding.DeviceData)
    (ifaces : List DataPlaneForwarding.IfaceData) (routes : List DataPlaneForwarding.FibRoute)
    (links bridges : List (Nat × Nat)) (macsecPorts : List MacsecSecY) (l2Tunnels : List L2TunnelIface)
    (ipChecks : DataPlaneForwarding.IpEncapConditions
      (DataPlaneForwarding.dataPlaneModelFromRecords devices ifaces routes links bridges) (DataPlaneForwarding.expectedEncapStackFromRecords ifaces))
    (linkChecks : ∀ edge ∈ links,
      (DataPlaneForwarding.ifaceAt ifaces edge.1).stack = (DataPlaneForwarding.ifaceAt ifaces edge.2).stack)
    (bridgeChecks : ∀ edge ∈ bridges,
      (DataPlaneForwarding.ifaceAt ifaces edge.1).stack = (DataPlaneForwarding.ifaceAt ifaces edge.2).stack)
    (macTransmitChecks : ∀ iface ∈ macsecPorts, MACTransmitCheck ifaces iface)
    (macReceiveChecks : ∀ iface ∈ macsecPorts, ∀ association ∈ iface.receiveAssociations,
      association.tag :: (DataPlaneForwarding.ifaceAt ifaces iface.controlledPort).stack =
        (DataPlaneForwarding.ifaceAt ifaces iface.commonPort).stack)
    (macRoleChecks : ∀ sender ∈ macsecPorts, ∀ transmitted,
      sender.transmitAssociation = some transmitted → ∀ receiver ∈ macsecPorts,
      ∀ association ∈ receiver.receiveAssociations, SameMACWireIdentity transmitted association →
      transmitted.tag = association.tag)
    (macSecureChecks : ∀ iface ∈ macsecPorts,
      iface.settings.protectFrames = true ∧ iface.settings.encryptFrames = true ∧
      iface.settings.confidentialityOffset = 0 ∧ iface.isStrictValidation = true)
    (l2TunnelOutputChecks : ∀ l2Tunnel ∈ l2Tunnels,
      (DataPlaneForwarding.ifaceAt ifaces l2Tunnel.virtualIface).stack =
        (DataPlaneForwarding.ifaceAt ifaces l2Tunnel.routingIface).stack)
    (l2TunnelRoutes : L2TunnelRouteChecks devices ifaces routes l2Tunnels)
    (l2TunnelPeerChecks : ∀ sender ∈ l2Tunnels, ∀ receiver ∈ l2Tunnels,
      L2TunnelPeers sender receiver →
        (DataPlaneForwarding.ifaceAt ifaces sender.virtualIface).stack =
          (DataPlaneForwarding.ifaceAt ifaces receiver.virtualIface).stack) :
    LocalConditions (dataPlaneModelFromRecords devices ifaces routes links bridges macsecPorts l2Tunnels)
      (DataPlaneForwarding.expectedEncapStackFromRecords ifaces) := by
  refine ⟨rfl, ipChecks, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · exact fun a b member => linkChecks (a,b) member
  · exact fun a b member => bridgeChecks (a,b) member
  · intro iface member association installed
    have checked := macTransmitChecks iface member
    simpa only [MACTransmitCheck, installed, DataPlaneForwarding.expectedEncapStackFromRecords] using checked
  · exact macReceiveChecks
  · exact macRoleChecks
  · exact macSecureChecks
  · exact l2TunnelOutputChecks
  · intro l2Tunnel member route chosen ingress
    exact l2TunnelRoutes l2Tunnel member route chosen.1 ingress chosen.2.1.1 chosen.2.1.2
  · exact l2TunnelPeerChecks

end TDN.MultiProtocolForwarding
