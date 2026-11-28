import TDN.Deployments.SnapshotByteEncryptionOrder
import TDN.Deployments.SnapshotFreshVlan0Delivery
import TDN.Models.MultiProtocolByteFlows

open TDN TDN.MultiProtocolForwarding TDN.Deployments.FreshVlan0Delivery

example : (path.map Prod.fst).idxOf .encryptMACsec < (path.map Prod.fst).idxOf .encryptIPsec ∧
    (path.map Prod.fst).idxOf .encryptIPsec < path.length := by native_decide

example : ∃ finish actions, (ByteFlows.lts (DeviceDatapath.lts capture.model)
    (fun state (byte : Nat) => state = capture.state ∧ byte = 65) PlainByteAssembly).MTr [] actions
      [⟨finish, [65]⟩] ∧ finish.iface = destination ∧ finish.frame = capture.state.frame := by
  obtain ⟨finish, pathProof, iface, _, frame⟩ := observed_ethernet_delivery
  have moved := ByteFlows.network_trace_on_one_carrier (DeviceDatapath.lts capture.model)
    (fun state (byte : Nat) => state = capture.state ∧ byte = 65) PlainByteAssembly [65] pathProof
  exact ⟨finish, _, .stepL (ByteFlows.ByteFlowStep.inject (by simp)) moved, iface, frame⟩

#check TDN.Deployments.ProfileShared_EnclaveIsolation.every_assembled_black_byte_has_inner_before_outer
