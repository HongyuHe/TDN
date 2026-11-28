import TDN.Requirements.IpsecOuterBoundaryChecks

namespace TDN.Requirements.Msc
open Compliance MultiProtocolForwarding LayeredFrame

lemma non_network_event_has_gray_receive_shape (net : MscNetwork) (genuineControl : PayloadId → Prop)
    (event : NetworkEvent) (other : event.NetworkOperation = false) :
    OuterGrayReceiveShape net genuineControl event := by
  cases event <;> simp_all [NetworkEvent.NetworkOperation, OuterGrayReceiveShape]

lemma ipsec_source_events_have_gray_receive_shape {S A : Type} (binding : DeviceExecutionBinding S A)
    (net : MscNetwork) (stack : Nat → List Nat) (outer : Nat → Prop) (processing : HeaderProcessing)
    (checks : IpsecOuterBoundaryChecks binding net stack outer processing)
    (genuineControl : PayloadId → Prop) (before : S) :
    ∀ event ∈ binding.SourceEvents before, OuterGrayReceiveShape net genuineControl event := by
  dsimp only [DeviceExecutionBinding.SourceEvents]
  split
  next initial =>
    cases origin : binding.origin (binding.state before).frame.originDomain with
    | protectedNetwork network =>
      dsimp only
      split
      next selected =>
        intro event member
        simp only [List.mem_cons, List.not_mem_nil, or_false] at member
        rcases member with rfl | rfl
        · trivial
        · intro data interface stored name gray owner
          exact False.elim (checks.sourceNotGray _ _ selected.1 interface stored name owner gray)
      next missing => simp
    | management component | control component protocol => simp
  next other => simp

lemma nontransmit_operation_events_have_gray_receive_shape {S A : Type} (binding : DeviceExecutionBinding S A)
    (net : MscNetwork) (genuineControl : PayloadId → Prop) (before after : S)
    (operation : MultiProtocolForwarding.TunnelForwardingAction) (other : operation ≠ .linkTransmit) :
    ∀ event ∈ binding.OperationEvents before operation after, OuterGrayReceiveShape net genuineControl event := by
  cases operation <;> simp_all only [DeviceExecutionBinding.OperationEvents]
  all_goals repeat' first
    | split
    | simp_all [OuterGrayReceiveShape]

lemma ipsec_operation_events_have_gray_receive_shape {S A : Type} (binding : DeviceExecutionBinding S A)
    (net : MscNetwork) (stack : Nat → List Nat) (outer : Nat → Prop) (processing : HeaderProcessing)
    (checks : IpsecOuterBoundaryChecks binding net stack outer processing) (genuineControl : PayloadId → Prop)
    {before after : MultiProtocolForwarding.TunnelForwardingState} {operation : MultiProtocolForwarding.TunnelForwardingAction}
    (step : DeviceDatapath.Step binding.configuration before operation after)
    (safe : IPsecOuterBoundaryStateSafe binding net binding.configuration stack outer before) :
    ∀ event ∈ (binding.withProjection id (fun action => some action)).OperationEvents before operation after,
      OuterGrayReceiveShape net genuineControl event := by
  by_cases transmitting : operation = .linkTransmit
  · subst operation
    have safeAfter := ipsec_outer_boundary_state_preserved binding net stack outer processing checks step safe
    cases_datapath step
    case linkTransmit next ready linked =>
      have names : ∀ body, (binding.withProjection (id : MultiProtocolForwarding.TunnelForwardingState → MultiProtocolForwarding.TunnelForwardingState)
          (fun action : MultiProtocolForwarding.TunnelForwardingAction => some action)).LayerIds body = binding.LayerIds body :=
        layer_ids_with_tunnel_names binding _ _
      dsimp only [DeviceExecutionBinding.withProjection] at names
      intro event member
      simp only [DeviceExecutionBinding.OperationEvents, DeviceExecutionBinding.withProjection, id_eq,
        List.mem_cons, List.not_mem_nil, or_false] at member
      rcases member with rfl | rfl | rfl | rfl
      · trivial
      · trivial
      · intro data interface stored name gray component
        have expected := checks.internalInputs _ _ linked interface stored name component gray
        have actual : before.frame.body.protectionLayers = [1] := by
          have invariant := safeAfter.1.2.2
          simpa [expected] using invariant
        simpa only [names] using single_inner_ipsec_stack_has_configured_name binding net _ safeAfter.2.2 actual
      · trivial
  · exact nontransmit_operation_events_have_gray_receive_shape _ net genuineControl before after operation transmitting

def ipsecOuterGrayReceiveChecks {S A : Type} (model : ForwardingModel S A) (net : MscNetwork)
    (stack : Nat → List Nat) (outer : Nat → Prop) (processing : HeaderProcessing)
    (covered : model.AlignWith net)
    (checks : IpsecOuterBoundaryChecks model.deviceDataPlane net stack outer processing) : OuterGrayReceiveLocalChecks net model := by
  refine ⟨fun state => IPsecOuterBoundaryStateSafe model.deviceDataPlane net model.deviceDataPlane.configuration stack outer (model.deviceDataPlane.state state), ?_, ?_, ?_⟩
  · intro state initial
    exact ipsec_outer_boundary_state_initialized model.deviceDataPlane net stack outer processing checks _
      (covered.sources.2.2.2.1 state initial).1
  · intro before action after step safe
    have faithful := covered.faithful before action after step
    cases selected : model.deviceDataPlane.action action with
    | none => rw [selected] at faithful; rw [← faithful.1]; exact safe
    | some operation =>
      rw [selected] at faithful
      exact ipsec_outer_boundary_state_preserved model.deviceDataPlane net stack outer processing checks faithful.1.1 safe
  · intro before action after step safe event member
    by_cases network : event.NetworkOperation = true
    · have recorded := List.mem_filter.mpr ⟨member, network⟩
      have faithful := covered.faithful before action after step
      cases selected : model.deviceDataPlane.action action with
      | none => rw [selected] at faithful; rw [faithful.2] at recorded; simp at recorded
      | some operation =>
        rw [selected] at faithful
        rw [faithful.2, DeviceExecutionBinding.RequiredEvents] at recorded
        rcases List.mem_append.mp recorded with source | operationEvent
        · exact ipsec_source_events_have_gray_receive_shape model.deviceDataPlane net stack outer processing checks _ before event source
        · have localEvents := ipsec_operation_events_have_gray_receive_shape model.deviceDataPlane net stack outer processing checks
            model.GenuineControl faithful.1.1 safe
          have projected : (model.deviceDataPlane.withProjection id (fun action => some action)).OperationEvents
              (model.deviceDataPlane.state before) operation (model.deviceDataPlane.state after) =
              model.deviceDataPlane.OperationEvents before operation after := by
            have names : ∀ body, (model.deviceDataPlane.withProjection
                (id : MultiProtocolForwarding.TunnelForwardingState → MultiProtocolForwarding.TunnelForwardingState)
                (fun action : MultiProtocolForwarding.TunnelForwardingAction => some action)).LayerIds body =
                model.deviceDataPlane.LayerIds body := layer_ids_with_tunnel_names model.deviceDataPlane _ _
            dsimp only [DeviceExecutionBinding.withProjection] at names
            simp only [DeviceExecutionBinding.OperationEvents, DeviceExecutionBinding.withProjection, id_eq, names]
          rw [projected] at localEvents
          exact localEvents event operationEvent
    · exact non_network_event_has_gray_receive_shape net model.GenuineControl event (by cases value : event.NetworkOperation <;> simp_all)

end TDN.Requirements.Msc
