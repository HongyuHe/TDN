import TDN.Import.SnapshotLoader
import TDN.Models.SourceGuardedAutoReplyNetwork
import TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4_V13_ReplyGuards

namespace TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4_V13
open DataPlaneForwarding
set_option maxRecDepth 100000

load_network_records responseData : GuardedResponseNetwork.Data from "../../data/evidence/DualStack_RedV4_GrayV4_BlackV4_V13_ReplyForwarding.json" ["TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4_V13.responseData"]

lemma response_default_checks : ∀ guard ∈ responseSourceGuards,
    (deviceAt devices guard.1).outputDefaultPolicy = .deny := by native_decide

theorem gateway_response_traces_keep_stack
    {before after : MultiProtocolForwarding.TunnelForwardingState} {actions : List (KernelResponses.ReplyAction MultiProtocolForwarding.TunnelForwardingAction)}
    (run : (KernelResponses.lts (GuardedResponseNetwork.network responseData)
      (GuardedResponseNetwork.responseConfig responseData)).MTr
      (.network before) actions (.network after))
    (initial : GuardedResponseNetwork.Safe responseData before) :
    MultiProtocolForwarding.EncapStackConsistent forwardingModel expectedEncapStack after :=
  GuardedResponseNetwork.all_guarded_response_traces_preserve_stack responseData
    local_stack_conditions all_source_output_reply_pairs_checked all_input_interfaces_covered
    response_default_checks run initial

def recorded_inner_path : List (MultiProtocolForwarding.TunnelForwardingAction × MultiProtocolForwarding.TunnelForwardingState) :=
  [(.route, recordedState1.packetState),
   (.outputFilter, recordedState2.packetState),
   (.forwardWithoutEncap, recordedState3.packetState),
   (.linkTransmit, recordedState4.packetState),
   (.receive, recordedState5.packetState),
   (.route, recordedState6.packetState),
   (.forwardFilter, recordedState7.packetState),
   (.encryptIPsec, recordedState8.packetState),
   (.route, recordedState9.packetState),
   (.linkTransmit, recordedState10.packetState),
   (.receive, recordedState11.packetState)]

theorem recorded_inner_forwarding_with_guards :
    (GuardedResponseNetwork.network responseData).MTr recordedState0.packetState
      (recorded_inner_path.map Prod.fst) recordedState11.packetState :=
  TDN.RecordedPath.execution_of_check (path := recorded_inner_path) (by native_decide)

lemma initial_guarded_state_is_safe : GuardedResponseNetwork.Safe responseData recordedState0.packetState := by
  exact ⟨recorded_initial_stack, rfl, by native_decide⟩

end TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4_V13
