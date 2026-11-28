import TDN.Import.IpTrace
import TDN.Deployments.ProfileShared_DataPlane

namespace TDN.Deployments.ProfileShared_DataPlane

read_ip_trace forwardingModel from "../../data/evidence/spec006-fragment-offset/spec005-size-field/spec004-wire-fields/ProfileShared_SampleTrace.json"

lemma recorded_step_gaps : rejectedRecordedSteps = [5, 11, 14, 16, 17, 19, 25, 30, 35, 40, 43, 45, 46, 48, 53] := by native_decide

def source_to_first_link : List (MultiProtocolForwarding.TunnelForwardingAction × MultiProtocolForwarding.TunnelForwardingState) :=
  [(.route, recordedState1.packetState), (.outputFilter, recordedState2.packetState), (.forwardWithoutEncap, recordedState3.packetState), (.linkTransmit, recordedState4.packetState)]

theorem recorded_source_to_first_link :
    (DeviceDatapath.lts forwardingModel).MTr recordedState0.packetState
      (source_to_first_link.map Prod.fst) recordedState4.packetState :=
  TDN.RecordedPath.execution_of_check (path := source_to_first_link) (by native_decide)

end TDN.Deployments.ProfileShared_DataPlane
