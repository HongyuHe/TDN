import TDN.Models.BlockRepliesToLocalCiphertext
import TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4_V13_ReplyForwarding

namespace TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4_V13
set_option maxRecDepth 100000

lemma locally_encrypted_response_rules_checked :
    EncryptedResponseGuards.TableDrivenDeny devices := by
  unfold EncryptedResponseGuards.TableDrivenDeny
  native_decide
lemma locally_encrypted_response_denial : EncryptedResponseGuards.LocalDeny config :=
  EncryptedResponseGuards.table_driven_deny_sound devices ifaces routes links switches
    locally_encrypted_response_rules_checked

theorem gateway_pre_and_post_encryption_responses_keep_stack
    {before after : MultiProtocolForwarding.TunnelForwardingState} {actions : List (KernelResponses.ReplyAction MultiProtocolForwarding.TunnelForwardingAction)}
    (run : (KernelResponses.lts (GuardedResponseNetwork.network responseData)
      (EncryptedResponseGuards.combinedConfig responseData)).MTr
      (.network before) actions (.network after))
    (initial : GuardedResponseNetwork.Safe responseData before) :
    MultiProtocolForwarding.EncapStackConsistent forwardingModel expectedEncapStack after :=
  EncryptedResponseGuards.combined_traces_preserve_stack responseData
    local_stack_conditions all_source_output_reply_pairs_checked all_input_interfaces_covered
    response_default_checks locally_encrypted_response_denial run initial

theorem recorded_inner_path_with_gateway_responses :
    (KernelResponses.lts (GuardedResponseNetwork.network responseData)
      (EncryptedResponseGuards.combinedConfig responseData)).MTr
      (.network recordedState0.packetState) ((recorded_inner_path.map Prod.fst).map KernelResponses.ReplyAction.network)
      (.network recordedState11.packetState) :=
  EncryptedResponseGuards.network_trace_in_response_system _ _
    recorded_inner_forwarding_with_guards

end TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4_V13
