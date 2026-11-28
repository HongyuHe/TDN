import TDN.Import.DatapathInput
import TDN.Models.Datapath.TraceReplay

namespace TDN.Deployments.FreshVlan0Delivery
open TDN.Import.Datapath MultiProtocolForwarding

load_network_records capture : Input from "../../data/snapshots/msc-2026-11-27T045545Z-vlan0-datapath/execution.json" ["input"]
load_network_records path : List (TunnelForwardingAction × Nat) from "../../data/snapshots/msc-2026-11-27T045545Z-vlan0-datapath/execution.json" ["path"]
load_network_records destination : Nat from "../../data/snapshots/msc-2026-11-27T045545Z-vlan0-datapath/execution.json" ["destination"]

def receivedOriginal (s : TunnelForwardingState) : Bool :=
  decide (s.iface = destination ∧ s.datapathStage = .delivered ∧ s.frame = capture.state.frame)

private lemma replay_delivers : (DeviceDatapath.replay capture.model capture.state path).any receivedOriginal = true := by
  native_decide

theorem observed_ethernet_delivery :
    ∃ finish, (DeviceDatapath.lts capture.model).MTr capture.state (path.map Prod.fst) finish ∧
      finish.iface = destination ∧ finish.datapathStage = .delivered ∧ finish.frame = capture.state.frame := by
  obtain ⟨finish, reachable, received⟩ := List.any_eq_true.mp replay_delivers
  exact ⟨finish, DeviceDatapath.replay_is_execution reachable, of_decide_eq_true received⟩

end TDN.Deployments.FreshVlan0Delivery
