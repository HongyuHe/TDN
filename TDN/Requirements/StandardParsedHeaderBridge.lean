import TDN.Requirements.AllRedOriginIfacesCovered
import TDN.Models.MultiProtocolHeaderInvariants

namespace TDN.Compliance

lemma DeviceExecutionBinding.source_initial_headers {S A : Type}
    (binding : DeviceExecutionBinding S A) (net : MscNetwork)
    (state : MultiProtocolForwarding.TunnelForwardingState) (source : binding.SourceInitial net state) :
    state.frame.HeadersWellFormed := by
  obtain ⟨request, datagrams, datagram, _, _, _, valid, same⟩ := source.2.2.1
  rw [same]
  simpa only [DeviceExecutionBinding.SourceState, LayeredFrame.TunnelFrame.HeadersWellFormed] using
    PacketSource.decoded_source_headers datagram valid.1

theorem reachable_headers_from_local_steps {S A : Type} (model : ForwardingModel S A)
    (faithful : model.Faithful) (processing : MultiProtocolForwarding.HeaderProcessing)
    (mode : model.deviceDataPlane.configuration.headerProcessing = some processing)
    (bounds : MultiProtocolForwarding.HeaderBounds processing)
    {start finish : S} {actions : List A} (run : model.ForwardsAlongTrace start actions finish)
    (initial : (model.deviceDataPlane.state start).frame.HeadersWellFormed) :
    (model.deviceDataPlane.state finish).frame.HeadersWellFormed := by
  have preserved : model.lts.TrInv
      (fun state => (model.deviceDataPlane.state state).frame.HeadersWellFormed) := by
    intro before action after step coherent
    have exactStep := faithful before action after step
    cases projection : model.deviceDataPlane.action action with
    | none =>
      rw [projection] at exactStep
      rw [← exactStep.1]
      exact coherent
    | some native =>
      rw [projection] at exactStep
      exact MultiProtocolForwarding.step_preserves_headers processing mode bounds
        exactStep.1.1 coherent
  exact Cslib.LTS.mtrInv_of_trInv preserved start actions finish run initial

end TDN.Compliance

namespace TDN.Requirements.StandardDataPlaneBridge
open Compliance

theorem standard_reachable_headers {S A : Type}
    (prototype : DeviceExecutionBinding S A) (ifaces : List Nat)
    (net : MscNetwork) (history : ObservedHistory)
    (processing : MultiProtocolForwarding.HeaderProcessing)
    (mode : prototype.configuration.headerProcessing = some processing)
    (bounds : MultiProtocolForwarding.HeaderBounds processing)
    (start finish : State ifaces) (actions : List (Action ifaces))
    (initialized : (model prototype ifaces net history).initial start)
    (run : (model prototype ifaces net history).lts.MTr start actions finish) :
    finish.deviceState.frame.HeadersWellFormed := by
  exact reachable_headers_from_local_steps (model prototype ifaces net history)
    (standard_model_faithful prototype ifaces net history) processing mode bounds run
    ((binding prototype ifaces).source_initial_headers net start.deviceState initialized.1)

end TDN.Requirements.StandardDataPlaneBridge
