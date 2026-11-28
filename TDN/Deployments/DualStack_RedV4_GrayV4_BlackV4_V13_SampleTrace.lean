import TDN.Import.IpTrace
import TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4_V13

namespace TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4_V13
open DataPlaneForwarding

set_option maxRecDepth 1000000
set_option linter.unusedSimpArgs false

read_ip_trace forwardingModel from "../../data/evidence/spec006-fragment-offset/spec005-size-field/spec004-wire-fields/DualStack_RedV4_GrayV4_BlackV4_V13_SampleTrace.json"

lemma recorded_step_gaps : rejectedRecordedSteps = [11, 17, 22, 27] := by native_decide

lemma recorded_initial_stack :
    MultiProtocolForwarding.EncapStackConsistent forwardingModel expectedEncapStack recordedState0.packetState := by
  apply Requirements.multi_protocol_red_initial_invariant forwardingModel expectedEncapStack redSources sources_checked
  exact ⟨by native_decide, rfl, rfl, Or.inl ⟨rfl, _, rfl⟩⟩

end TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4_V13
