import TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4_SampleTrace
import TDN.Requirements.ReassembledDatagramEnclaveIsolation
import TDN.Models.BlockedRepliesReduceToForwarding

open TDN TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4

private def arrival : Requirements.FragmentArrival :=
  ⟨recordedState0.packetState, recordedState4.packetState, [.route, .outputFilter, .forwardWithoutEncap, .linkTransmit]⟩

private theorem received_prefix : (DeviceDatapath.lts forwardingModel).MTr arrival.start arrival.actions arrival.finish := by
  have first : DeviceDatapath.Step forwardingModel recordedState0.packetState .route recordedState1.packetState := by native_decide
  have second : DeviceDatapath.Step forwardingModel recordedState1.packetState .outputFilter recordedState2.packetState := by native_decide
  have third : DeviceDatapath.Step forwardingModel recordedState2.packetState .forwardWithoutEncap recordedState3.packetState := by native_decide
  have fourth : DeviceDatapath.Step forwardingModel recordedState3.packetState .linkTransmit recordedState4.packetState := by native_decide
  exact .stepL first (.stepL second (.stepL third (.stepL fourth .refl)))

abbrev B := ReassemblyOrigins.ByteOrigin Nat Nat Nat
private def goodPiece : Fragmentation.PayloadFragment Nat B := ⟨42, 0, [⟨65, 1, 1⟩]⟩
private def foreignPiece : Fragmentation.PayloadFragment Nat B := ⟨42, 0, [⟨65, 2, 1⟩]⟩

example : Requirements.ArrivedFragment config redSources 12 arrival goodPiece := by
  refine ⟨?_, received_prefix, rfl, rfl, rfl, ?_⟩
  · exact ⟨by native_decide, rfl, rfl, Or.inl ⟨rfl, _, rfl⟩⟩
  · intro byte member
    have same : byte = ⟨65, 1, 1⟩ := by simpa [goodPiece] using member
    subst byte
    constructor <;> native_decide

example : ¬ Requirements.ArrivedFragment config redSources 12 arrival foreignPiece := by
  intro arrived
  have wrong := (arrived.2.2.2.2.2 ⟨65, 2, 1⟩ (by simp [foreignPiece])).1
  have actual : config.ifaceSecurityDomain arrival.start.iface = some 1 := by native_decide
  rw [actual] at wrong
  contradiction

-- A blocked response extension preserves an underlying execution for any state space.
example {S A : Type} (network : Cslib.LTS S A) (responses : KernelResponses.ReplyConfig S)
    (guards : ∀ source, responses.generates source → ∀ iface,
      responses.outputDefaultPolicy source iface = .deny ∧
      ∀ rule ∈ responses.outputRules source iface, rule.verdict = .allow →
        KernelResponses.SafeResponseRule rule)
    {a b : S} {labels : List (KernelResponses.ReplyAction A)}
    (run : (KernelResponses.lts network responses).MTr (.network a) labels (.network b)) :
    ∃ actions, network.MTr a actions b :=
  KernelResponses.strict_response_result_has_network_forwarding network responses guards run
