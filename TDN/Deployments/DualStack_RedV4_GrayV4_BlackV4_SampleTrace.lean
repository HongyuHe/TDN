import TDN.Import.IpTrace
import TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4

namespace TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4
open DataPlaneForwarding

set_option maxRecDepth 1000000
set_option linter.unusedSimpArgs false

read_ip_trace forwardingModel from "../../data/evidence/spec006-fragment-offset/spec005-size-field/spec004-wire-fields/DualStack_RedV4_GrayV4_BlackV4_SampleTrace.json"

lemma recorded_step_gaps : rejectedRecordedSteps = [5, 11, 17, 22, 27, 32] := by native_decide

lemma recorded_initial_stack :
    MultiProtocolForwarding.EncapStackConsistent forwardingModel expectedEncapStack recordedState0.packetState := by
  apply Requirements.multi_protocol_red_initial_invariant forwardingModel expectedEncapStack redSources sources_checked
  exact ⟨by native_decide, rfl, rfl, Or.inl ⟨rfl, _, rfl⟩⟩

theorem recorded_outer_esp_egress :
    (DeviceDatapath.lts forwardingModel).MTr recordedState14.packetState
      [.route, .linkTransmit] recordedState16.packetState := by
  have route : DeviceDatapath.Step forwardingModel recordedState14.packetState .route recordedState15.packetState := by native_decide
  have wire : DeviceDatapath.Step forwardingModel recordedState15.packetState .linkTransmit recordedState16.packetState := by native_decide
  exact .stepL route (.stepL wire .refl)

end TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4
