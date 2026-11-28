import TDN.Models.KernelGeneratedReplies

namespace TDN.HistoricalResponses

structure ReplyHistoryState (S : Type) where
  current : S
  retained : List S

inductive ReplyHistoryAction (A : Type) where
  | network (action : A)
  | selectRetained

inductive ReplyHistoryStep {S A : Type} (network : Cslib.LTS S A) :
    ReplyHistoryState S → ReplyHistoryAction A → ReplyHistoryState S → Prop where
  | network {before after : S} {action : A} {retained : List S}
      (step : network.Tr before action after) :
      ReplyHistoryStep network ⟨before, retained⟩ (.network action) ⟨after, before :: retained⟩
  | select {current saved : S} {retained : List S} (present : saved ∈ retained) :
      ReplyHistoryStep network ⟨current, retained⟩ .selectRetained ⟨saved, retained⟩

def lts {S A : Type} (network : Cslib.LTS S A) : Cslib.LTS (ReplyHistoryState S) (ReplyHistoryAction A) :=
  ⟨ReplyHistoryStep network⟩

def Safe {S : Type} (safe : S → Prop) (state : ReplyHistoryState S) : Prop :=
  safe state.current ∧ ∀ saved ∈ state.retained, safe saved

lemma network_preserves_retained_safety {S A : Type}
    (network : Cslib.LTS S A) (safe : S → Prop) (preserves : network.TrInv safe) :
    (lts network).TrInv (Safe safe) := by
  intro before action after step valid
  cases step with
  | network step =>
    refine ⟨preserves _ _ _ step valid.1, ?_⟩
    intro saved member
    rcases List.mem_cons.mp member with same | old
    · simpa [same] using valid.1
    · exact valid.2 saved old
  | select present => exact ⟨valid.2 _ present, valid.2⟩

def responseConfig {S : Type} (config : KernelResponses.ReplyConfig S) :
    KernelResponses.ReplyConfig (ReplyHistoryState S) where
  generates state := config.generates state.current
  selectedRoute state := config.selectedRoute state.current
  outputRules state := config.outputRules state.current
  outputDefaultPolicy state := config.outputDefaultPolicy state.current
  interfaceName := config.interfaceName
  emit state header iface :=
    ⟨config.emit state.current header iface, state.current :: state.retained⟩

theorem all_historical_responses_preserve_safety {S A : Type}
    (network : Cslib.LTS S A) (config : KernelResponses.ReplyConfig S) (safe : S → Prop)
    (preserves : network.TrInv safe)
    (replyPreserves : ∀ source header iface,
      safe source → config.generates source → KernelResponses.ResponseProtocol header.protocol →
      config.selectedRoute source header iface →
      Filter.evaluate ((config.outputRules source iface).map PacketPolicy.PacketAclRule.toFilter)
        (config.outputDefaultPolicy source iface) (KernelResponses.outputPacket config header iface) = .allow →
      config.interfaceName iface ≠ "lo" → safe (config.emit source header iface))
    {before after : ReplyHistoryState S}
    {actions : List (KernelResponses.ReplyAction (ReplyHistoryAction A))}
    (run : (KernelResponses.lts (lts network) (responseConfig config)).MTr
      (.network before) actions (.network after))
    (initial : Safe safe before) : Safe safe after := by
  apply KernelResponses.copied_response_traces_remain_safe
    (lts network) (responseConfig config) (Safe safe)
    (network_preserves_retained_safety network safe preserves) _ run initial
  intro source header iface valid enabled protocol selected accepted external
  refine ⟨replyPreserves source.current header iface valid.1 enabled protocol selected accepted external, ?_⟩
  intro saved member
  rcases List.mem_cons.mp member with same | old
  · simpa [same] using valid.1
  · exact valid.2 saved old

theorem lift_network_trace {S A : Type} (network : Cslib.LTS S A)
    {before after : S} {actions : List A} (run : network.MTr before actions after)
    (retained : List S) :
    ∃ saved, (lts network).MTr ⟨before, retained⟩
      (actions.map ReplyHistoryAction.network) ⟨after, saved⟩ := by
  induction run generalizing retained with
  | refl => exact ⟨retained, .refl⟩
  | @stepL first action middle actions last step tail ih =>
    obtain ⟨saved, rest⟩ := ih (first :: retained)
    exact ⟨saved, .stepL (.network step) rest⟩

end TDN.HistoricalResponses
