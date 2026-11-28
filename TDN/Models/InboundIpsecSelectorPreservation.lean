import TDN.Models.IpEnclaveForwarding

namespace TDN.MultiProtocolForwarding
open DataPlaneForwarding (DataPlaneModel)

def AuthenticationMatches (tables : DataPlaneModel) (s : TunnelForwardingState) : Prop :=
  ∀ header, s.frame.body.visibleHeader = some header →
    ∀ id ∈ s.authenticatedInboundPolicies, ∃ policy ∈ tables.ingressPolicies s.ingressIface,
      policy.id = id ∧ policy.matches header = true

def ProcessingAuthenticationMatches (tables : DataPlaneModel) (s : TunnelForwardingState) : Prop :=
  match s.datapathStage with
  | .ingress | .routed | .filtered | .localInput | .delivered => AuthenticationMatches tables s
  | .localOutput | .outputRouted => s.authenticatedInboundPolicies = []
  | _ => True

lemma step_preserves_authentication_selectors (tables : DataPlaneModel) :
    (DeviceDatapath.lts (ipsecOnly tables)).TrInv (ProcessingAuthenticationMatches tables) := by
  intro s action t edge valid
  cases_datapath edge <;>
    simp_all [ProcessingAuthenticationMatches, AuthenticationMatches, ipsecOnly,
      TunnelForwardingModel.restoredFrame, TunnelForwardingModel.forwardedFrame,
      TunnelForwardingModel.visibleHeader, LayeredFrame.EncapStack.visibleHeader]
  case decryptIPsecDecision =>
    obtain ⟨configured, _, _, matched⟩ := ‹_ ∧ _ ∧ _ ∧ _›
    exact ⟨_, configured, rfl, matched⟩

theorem forwarding_preserves_authentication_selectors (tables : DataPlaneModel)
    {before after : TunnelForwardingState} {actions : List TunnelForwardingAction}
    (run : (DeviceDatapath.lts (ipsecOnly tables)).MTr before actions after)
    (initial : ProcessingAuthenticationMatches tables before) :
    ProcessingAuthenticationMatches tables after :=
  Cslib.LTS.mtrInv_of_trInv (step_preserves_authentication_selectors tables) _ _ _ run initial

end TDN.MultiProtocolForwarding
