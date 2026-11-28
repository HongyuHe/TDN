import TDN.Import.IpTrace
import TDN.Deployments.DualStack_RedV6_GrayV6_BlackV6

namespace TDN.Deployments.DualStack_RedV6_GrayV6_BlackV6
open DataPlaneForwarding

set_option maxRecDepth 1000000
set_option linter.unusedSimpArgs false

read_ip_trace forwardingModel from "../../data/evidence/spec006-fragment-offset/spec005-size-field/spec004-wire-fields/DualStack_RedV6_GrayV6_BlackV6_SampleTrace.json"

lemma witness_immediate_header_checks : recordedState4.frame.packet.ipv6NextHeader ∈ [6, 17, 50, 58] ∧ recordedState8.frame.packet.ipv6NextHeader ∈ [6, 17, 50, 58] ∧ recordedState10.frame.packet.ipv6NextHeader ∈ [6, 17, 50, 58] ∧ recordedState14.frame.packet.ipv6NextHeader ∈ [6, 17, 50, 58] ∧ recordedState26.frame.packet.ipv6NextHeader ∈ [6, 17, 50, 58] ∧ recordedState31.frame.packet.ipv6NextHeader ∈ [6, 17, 50, 58] ∧ True := by native_decide

lemma recorded_step_gaps : rejectedRecordedSteps = [5, 11, 17, 22, 27, 32] := by native_decide

lemma recorded_initial_stack :
    MultiProtocolForwarding.EncapStackConsistent forwardingModel expectedEncapStack recordedState0.packetState := by
  apply Requirements.multi_protocol_red_initial_invariant forwardingModel expectedEncapStack redSources sources_checked
  exact ⟨by native_decide, rfl, rfl, Or.inl ⟨rfl, _, rfl⟩⟩

end TDN.Deployments.DualStack_RedV6_GrayV6_BlackV6
