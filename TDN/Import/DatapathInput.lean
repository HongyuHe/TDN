import TDN.Import.SnapshotLoader
import TDN.Models.DeviceDatapath
import TDN.Models.Datapath.InterfaceTables

open Lean TDN TDN.MultiProtocolForwarding TDN.LayeredFrame TDN.DataPlaneForwarding

namespace TDN.Import.Datapath
open TDN.Import

deriving instance FromJson, ToJson for Filter.Verdict, PacketPolicy.Packet, PacketPolicy.MatchCondition,
  PacketPolicy.PacketAclRule, DatapathStage, EspSaTuple, FibRoute, IpsecPolicy, InstalledSa,
  DeviceData, IfaceData, LinkProtection.MacsecPortConfig, MacsecAssociation, EthernetTunnelHeader,
  EthernetHeader, EncapStack, TunnelFrame, MacsecSecY, L2TunnelIface, LinkAdmission.EthernetFrame,
  LinkAdmission.Program, LinkAdmission.IfacePolicy, TunnelForwardingAction, TunnelForwardingState

structure WireImage where
  iface : Nat
  encoded : LinkAdmission.EthernetFrame
  deriving FromJson, ToJson

structure HeaderLimits where
  ipsec : List Nat
  l2Tunnel : List Nat
  deriving FromJson, ToJson

structure Input where
  state : TunnelForwardingState
  devices : List DeviceData := []
  ifaces : List IfaceData := []
  routes : List FibRoute := []
  links : List (Nat × Nat) := []
  bridges : List (Nat × Nat) := []
  macsecPorts : List MacsecSecY := []
  l2Tunnels : List L2TunnelIface := []
  headers : Option HeaderLimits := none
  linkPolicies : List (Nat × LinkAdmission.IfacePolicy) := []
  wireImages : List WireImage := []
  trackingStates : List String := ["new"]
  deriving FromJson, ToJson

private def recordsWithDefaults (rows : Json) (defaults : Json) : Except String Json := do
  let records ← rows.getArr?
  return .arr (records.map (defaults.mergeObj ·))

def Input.parse (json : Json) : Except String Input := do
  let state : TunnelForwardingState ← json.getObjValAs? _ "state"
  let full := (toJson ({state} : Input)).mergeObj json
  let devices ← recordsWithDefaults (← full.getObjVal? "devices") (toJson ({} : DeviceData))
  let ifaces ← recordsWithDefaults (← full.getObjVal? "ifaces") (toJson ({} : IfaceData))
  let normalized := (full.setObjVal! "devices" devices).setObjVal! "ifaces" ifaces
  let parsed : Input ← fromJson? normalized
  if toJson parsed != normalized then throw "Unknown or noncanonical datapath evidence field"
  return parsed

def Input.model (i : Input) : TunnelForwardingModel where
  ip := dataPlaneModelFromRecords i.devices i.ifaces i.routes i.links i.bridges
  macsecPorts := i.macsecPorts
  l2Tunnels := i.l2Tunnels
  trackingStates := i.trackingStates
  headerProcessing := i.headers.map fun h => ⟨fun n => h.ipsec[n]?.getD 0, fun n => h.l2Tunnel[n]?.getD 0⟩
  linkPolicies := i.linkPolicies
  linkEncoding := fun iface frame =>
    match (i.wireImages.filterMap fun image =>
      if image.iface == iface && decide (image.encoded.Describes frame) then some image.encoded else none).eraseDups with
    | [encoded] => some encoded
    | _ => none

end TDN.Import.Datapath
