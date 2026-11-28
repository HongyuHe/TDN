import TDN.Models.IpForwardingTables

namespace TDN.DataPlaneForwarding

structure DeviceData where
  forwardRules : List PacketPolicy.PacketAclRule := []
  inputRules : List PacketPolicy.PacketAclRule := []
  outputRules : List PacketPolicy.PacketAclRule := []
  forwardDefaultPolicy : Filter.Verdict := .deny
  inputDefaultPolicy : Filter.Verdict := .deny
  outputDefaultPolicy : Filter.Verdict := .deny
  egressPolicies : List IpsecPolicy := []
  ingressPolicies : List IpsecPolicy := []
  states : List InstalledSa := []
  localAddresses : List Nat := []
  ifaceSecurityDomain : Option Nat := none

structure IfaceData where
  owner : Nat := 0
  name : String := ""
  stack : List Nat := []
  canOriginateTraffic : Bool := false
  deriving DecidableEq, Repr

def deviceAt (devices : List DeviceData) (index : Nat) : DeviceData :=
  devices[index]?.getD {}

def ifaceAt (ifaces : List IfaceData) (index : Nat) : IfaceData :=
  ifaces[index]?.getD {}

def dataPlaneModelFromRecords (devices : List DeviceData) (ifaces : List IfaceData) (routes : List FibRoute)
    (links switches : List (Nat × Nat)) : DataPlaneModel where
  routes := routes
  forwardRules p := (deviceAt devices (ifaceAt ifaces p).owner).forwardRules
  inputRules p := (deviceAt devices (ifaceAt ifaces p).owner).inputRules
  outputRules p := (deviceAt devices (ifaceAt ifaces p).owner).outputRules
  forwardDefaultPolicy p := (deviceAt devices (ifaceAt ifaces p).owner).forwardDefaultPolicy
  inputDefaultPolicy p := (deviceAt devices (ifaceAt ifaces p).owner).inputDefaultPolicy
  outputDefaultPolicy p := (deviceAt devices (ifaceAt ifaces p).owner).outputDefaultPolicy
  egressPolicies p := (deviceAt devices (ifaceAt ifaces p).owner).egressPolicies
  ingressPolicies p := (deviceAt devices (ifaceAt ifaces p).owner).ingressPolicies
  egressSAs p := (deviceAt devices (ifaceAt ifaces p).owner).states
  ingressSAs p := (deviceAt devices (ifaceAt ifaces p).owner).states
  interfaceName p := (ifaceAt ifaces p).name
  owner p := (ifaceAt ifaces p).owner
  links := links
  bridges := switches
  localAddress p address := address ∈ (deviceAt devices (ifaceAt ifaces p).owner).localAddresses
  ifaceSecurityDomain p := (deviceAt devices (ifaceAt ifaces p).owner).ifaceSecurityDomain
  canOriginateTraffic p := (ifaceAt ifaces p).canOriginateTraffic = true

end TDN.DataPlaneForwarding
