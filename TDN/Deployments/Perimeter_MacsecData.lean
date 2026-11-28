import TDN.Requirements.MacsecWireFrameTraceBridge
import TDN.Requirements.CapturedWireFrameMtuChecks
import TDN.Requirements.MacsecControlledPortPolicy
import TDN.Models.TableDrivenMultiProtocolDataPlane
import TDN.Import.SnapshotLoader

namespace TDN.Deployments.BoundaryMacsec
open Compliance Requirements Requirements.Msc MultiProtocolForwarding

structure Records where
  interfaces : List Interface
  sender : Interface
  receiver : Interface
  ownerNames : List String
  nativeDevices : List DataPlaneForwarding.DeviceData
  nativeIfaces : List DataPlaneForwarding.IfaceData
  routes : List DataPlaneForwarding.FibRoute
  links : List (Nat × Nat)
  macsecPorts : List MacsecSecY
  linkPolicies : List (Nat × LinkAdmission.IfacePolicy)
  sourceCase : RoutedMacsecCase
  sourceFrame : LinkAdmission.EthernetFrame
  logicalFrame : LinkAdmission.EthernetFrame
  physicalFrame : LinkAdmission.EthernetFrame
  sourceNetwork : List UInt8
  sourceTransport : List UInt8
  logicalNetwork : List UInt8
  logicalTransport : List UInt8

load_network_records protectedCase : Records from "../../data/evidence/continuation/BoundaryMACsec.json" ["protected"]
load_network_records unprotectedAllowed : Records from "../../data/evidence/continuation/BoundaryMACsec.json" ["unprotectedAllowed"]
load_network_records unprotectedDenied : Records from "../../data/evidence/continuation/BoundaryMACsec.json" ["unprotectedDenied"]

def Records.ifaceName (records : Records) (iface : Nat) : String :=
  (DataPlaneForwarding.ifaceAt records.nativeIfaces iface).name

def Records.componentName (records : Records) (owner : Nat) : String :=
  records.ownerNames[owner]?.getD "unlisted-owner"

def Records.configuration (records : Records) : TunnelForwardingModel :=
  { dataPlaneModelFromRecords records.nativeDevices records.nativeIfaces records.routes records.links [] records.macsecPorts [] with
    headerProcessing := some ⟨fun _ => 64, fun _ => 64⟩
    linkPolicies := records.linkPolicies
    linkEncoding := fun iface _ =>
      if iface ∈ records.macsecPorts.map MacsecSecY.commonPort then some records.physicalFrame else none }

def Records.inventory (records : Records) : PacketProcessing.Inventory :=
  { ifaces := List.range records.nativeIfaces.length
    configuration := records.configuration
    ifaceName := records.ifaceName
    componentName := records.componentName
    mkaPeers := []
    ipsecSizes := []
    macsecTunnel := fun _ => "static-SA-boundary-experiment" }

def devices : List Device :=
  [⟨"R", "source", .other, none, ⟨"test", {}, {}, {}⟩, false⟩,
   ⟨"A", "sender", .macsec, some .outer, ⟨"test", {}, {}, {}⟩, true⟩,
   ⟨"B", "receiver", .macsec, some .outer, ⟨"test", {}, {}, {}⟩, true⟩]

def Records.deployment (records : Records) (base : MscNetwork) : MscNetwork :=
  (MscNetwork.ofRecords devices records.interfaces
    { base.snapshot.toSnapshotObservations with
      processing := records.inventory,
      services := [],
      managementServices := [],
      managementExchanges := [],
      managementHistory := [],
      udpBindings := [],
      l2TunnelBindings := [] }
    { base.architecture.toMscPolicy with
      policyApproved := fun _ _ => False,
      aoApproved := fun _ _ => False,
      intendedPeer := fun source destination => (source, destination) ∈ [("A", "B"), ("B", "A")] })

def Records.physicalReady (records : Records) : MultiProtocolForwarding.TunnelForwardingState :=
  let ready := records.sourceCase.egressReady records.configuration
  { ready with
    isInitialEntry := false
    iface := records.sourceCase.mac.commonPort
    frame := if records.sourceCase.mac.settings.protectFrames then
      records.configuration.encryptedMacsecFrame ready.frame
        (records.sourceCase.mac.transmitAssociation.getD ⟨0, 0, 0, 0⟩)
      else ready.frame }

def Records.wired (records : Records) : MultiProtocolForwarding.TunnelForwardingState :=
  { records.physicalReady with
    isInitialEntry := false
    iface := records.sourceCase.peerIface
    datapathStage := .received
    authenticatedInboundPolicies := [] }

def Records.packet (records : Records) (direction : Direction) : PacketPolicy.Packet :=
  PhysicalBoundaryPacket records.configuration
    (if direction = .outbound then records.sourceCase.mac.commonPort else records.sourceCase.peerIface)
    direction records.physicalFrame

end TDN.Deployments.BoundaryMacsec
