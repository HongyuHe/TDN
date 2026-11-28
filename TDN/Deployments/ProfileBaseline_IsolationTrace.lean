import TDN.Import.IpTrace
import TDN.Deployments.ProfileBaseline_EnclaveIsolation

namespace TDN.Deployments.ProfileBaseline_EnclaveIsolation

def recordedModel := MultiProtocolForwarding.ipsecOnly config

read_ip_trace recordedModel from "../../data/evidence/spec006-fragment-offset/spec005-size-field/spec004-wire-fields/ProfileBaseline_IsolationTrace.json"

lemma recorded_step_gaps : rejectedRecordedSteps = [5, 9, 11, 12, 14, 20, 25, 30, 35, 38, 40, 41, 43] := by native_decide

def source_to_first_link : List (MultiProtocolForwarding.TunnelForwardingAction × MultiProtocolForwarding.TunnelForwardingState) :=
  [(.route, recordedState1.packetState), (.outputFilter, recordedState2.packetState), (.forwardWithoutEncap, recordedState3.packetState), (.linkTransmit, recordedState4.packetState)]

theorem recorded_source_to_first_link :
    (DeviceDatapath.lts recordedModel).MTr recordedState0.packetState
      (source_to_first_link.map Prod.fst) recordedState4.packetState :=
  TDN.RecordedPath.execution_of_check (path := source_to_first_link) (by native_decide)

end TDN.Deployments.ProfileBaseline_EnclaveIsolation
