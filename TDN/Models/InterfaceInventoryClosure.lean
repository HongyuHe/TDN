import TDN.Models.MultiProtocolForwarding

namespace TDN.MultiProtocolForwarding

structure IfaceConditions (configuration : TunnelForwardingModel) (ifaces : List Nat) : Prop where
  routeTargets : ∀ route ∈ configuration.ip.routes, route.egress ∈ ifaces
  physicalEndpoints : ∀ first second, configuration.physicalLink first second →
    first ∈ ifaces ∧ second ∈ ifaces
  bridgeEndpoints : ∀ first second, configuration.bridge first second →
    first ∈ ifaces ∧ second ∈ ifaces
  macEndpoints : ∀ mac ∈ configuration.macsecPorts,
    mac.controlledPort ∈ ifaces ∧ mac.commonPort ∈ ifaces
  l2TunnelEndpoints : ∀ l2Tunnel ∈ configuration.l2Tunnels,
    l2Tunnel.virtualIface ∈ ifaces ∧ l2Tunnel.routingIface ∈ ifaces

lemma step_preserves_iface_inventory {configuration : TunnelForwardingModel} {ifaces : List Nat}
    (conditions : IfaceConditions configuration ifaces)
    {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (step : DeviceDatapath.Step configuration before action after) (present : before.iface ∈ ifaces) :
    after.iface ∈ ifaces := by
  cases_datapath step
  case receive => exact present
  case routeDecision _ route _ _ permission =>
    obtain ⟨chosen, _⟩ := permission
    exact conditions.routeTargets route chosen.1
  case routeLocalOutputDecision _ route _ _ permission =>
    obtain ⟨chosen, _⟩ := permission
    exact conditions.routeTargets route chosen.1
  case forwardFilterDecision => exact present
  case outputFilterDecision => exact present
  case encryptIPsecDecision => exact present
  case routeOuterPacketDecision _ route _ _ permission =>
    obtain ⟨chosen, _⟩ := permission
    exact conditions.routeTargets route chosen.1
  case forwardWithoutEncapDecision => exact present
  case decryptIPsecDecision => exact present
  case inputFilterDecision => exact present
  case deliver => exact present
  case deliverEthernet => exact present
  case linkTransmit next _ linked => exact (conditions.physicalEndpoints _ next linked).2
  case bridge next _ linked => exact (conditions.bridgeEndpoints _ next linked).2
  case bridgeOutput next _ linked => exact (conditions.bridgeEndpoints _ next linked).2
  case encryptMACsec iface _ configured _ _ _ => exact (conditions.macEndpoints iface configured).2
  case protectMACsec iface _ configured _ _ _ _ _ _ => exact (conditions.macEndpoints iface configured).2
  case validateMACsec iface _ _ _ _ _ configured _ _ _ _ _ => exact (conditions.macEndpoints iface configured).1
  case unprotectedMACsec iface configured _ _ _ _ => exact (conditions.macEndpoints iface configured).2
  case decryptMACsec iface _ _ _ configured _ _ _ _ _ =>
    exact (conditions.macEndpoints iface configured).1
  case uncheckedMACsec iface configured _ _ _ => exact (conditions.macEndpoints iface configured).1
  case encapsulate iface configured _ _ => exact (conditions.l2TunnelEndpoints iface configured).2
  case decapsulate iface _ configured _ _ _ => exact (conditions.l2TunnelEndpoints iface configured).1
  case drop => exact present

theorem all_traces_stay_in_iface_inventory {configuration : TunnelForwardingModel} {ifaces : List Nat}
    (conditions : IfaceConditions configuration ifaces)
    {before after : TunnelForwardingState} {actions : List TunnelForwardingAction}
    (run : (DeviceDatapath.lts configuration).MTr before actions after) (present : before.iface ∈ ifaces) :
    after.iface ∈ ifaces := by
  have preserved : (DeviceDatapath.lts configuration).TrInv (fun state => state.iface ∈ ifaces) :=
    fun _ _ _ step member => step_preserves_iface_inventory conditions (step) member
  exact Cslib.LTS.mtrInv_of_trInv preserved _ _ _ run present

end TDN.MultiProtocolForwarding
