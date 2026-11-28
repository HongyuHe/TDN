import TDN.Models.HeaderAwareEncapPreservation
import TDN.Requirements.IpsecForwardRuleGuards

namespace TDN.Requirements.Msc
open MultiProtocolForwarding LayeredFrame

def IPsecForwardHook (config : TunnelForwardingModel) (localHeader : Nat → PacketPolicy.Packet → Prop)
    (state : MultiProtocolForwarding.TunnelForwardingState) (header : PacketPolicy.Packet) : Prop :=
  PacketPolicy.AclAllows (config.ip.forwardRules state.iface) (config.ip.forwardDefaultPolicy state.iface)
    (policyHeader config state header) ∨
  (localHeader state.frame.originDomain header ∧
    PacketPolicy.AclAllows (config.ip.outputRules state.iface) (config.ip.outputDefaultPolicy state.iface)
      (policyHeader config state header))

def IPsecEncryptedOutput (config : TunnelForwardingModel) (state : MultiProtocolForwarding.TunnelForwardingState) : Prop :=
  ∃ iface policy association body route,
    policy ∈ config.ip.egressPolicies iface ∧ association ∈ config.ip.egressSAs iface ∧
    DataPlaneForwarding.saMatchesPolicy association policy ∧
    state.frame.body = .ipsec (policy.saTuple association) body ∧
    config.ip.owner iface = config.ip.owner state.iface ∧
    route ∈ config.ip.routes ∧ route.egress = state.iface ∧
    route.destPrefixLow ≤ association.receiver ∧ association.receiver ≤ route.destPrefixHigh

def IPsecOutputStageMetadata (config : TunnelForwardingModel) (localHeader : Nat → PacketPolicy.Packet → Prop)
    (state : MultiProtocolForwarding.TunnelForwardingState) : Prop :=
  match state.datapathStage with
  | .ingress => state.ingressIface = state.iface
  | .localOutput => ∃ header, state.frame.visibleHeader = some header ∧
      localHeader state.frame.originDomain header ∧ state.ingressIface = state.iface
  | .routed => ∃ header, state.frame.visibleHeader = some header ∧ Routed config state header
  | .outputRouted => ∃ header, state.frame.visibleHeader = some header ∧ Routed config state header ∧
      localHeader state.frame.originDomain header
  | .filtered => ∃ header, state.frame.visibleHeader = some header ∧ Routed config state header ∧
      IPsecForwardHook config localHeader state header
  | .encapsulated => ∃ policy association body,
      policy ∈ config.ip.egressPolicies state.iface ∧ association ∈ config.ip.egressSAs state.iface ∧
      DataPlaneForwarding.saMatchesPolicy association policy ∧ state.frame.body = .ipsec (policy.saTuple association) body
  | .egressReady => IPsecEncryptedOutput config state ∨
      ∃ header, state.frame.visibleHeader = some header ∧ Routed config state header ∧
        IPsecForwardHook config localHeader state header ∧
        DataPlaneForwarding.lookupSpdPolicies (config.ip.egressPolicies state.iface) header = []
  | _ => True

def IPsecForwardingMetadata (config : TunnelForwardingModel) (inner : Nat → Prop)
    (localHeader : Nat → PacketPolicy.Packet → Prop) (state : MultiProtocolForwarding.TunnelForwardingState) : Prop :=
  inner (config.ip.owner state.iface) → IPsecOutputStageMetadata config localHeader state

structure IpsecOutputMetadataChecks (config : TunnelForwardingModel) (inner : Nat → Prop) : Prop where
  noMACsec : config.macsecPorts = []
  noL2Tunnels : config.l2Tunnels = []
  routeOwners : ∀ route ∈ config.ip.routes, config.ip.owner route.egress = config.ip.owner route.ingress
  bridgeOutputs : ∀ first last, config.bridge first last → ¬ inner (config.ip.owner last)

lemma ipsec_step_preserves_output_metadata (config : TunnelForwardingModel) (inner : Nat → Prop)
    (localHeader : Nat → PacketPolicy.Packet → Prop) (checks : IpsecOutputMetadataChecks config inner)
    (processing : HeaderProcessing) (mode : config.headerProcessing = some processing)
    {before after : MultiProtocolForwarding.TunnelForwardingState} {operation : MultiProtocolForwarding.TunnelForwardingAction}
    (step : DeviceDatapath.Step config before operation after)
    (coherent : before.frame.HeadersWellFormed)
    (metadata : IPsecForwardingMetadata config inner localHeader before) :
    IPsecForwardingMetadata config inner localHeader after := by
  intro component
  cases_datapath step
  case receive _ stage visible tracking => rfl
  case routeDecision _ route stage visible permission =>
    obtain ⟨selected, entry⟩ := permission
    rename_i header
    have firstComponent : inner (config.ip.owner before.iface) := by
      simpa only [checks.routeOwners route selected.1, entry] using component
    have entered : before.ingressIface = before.iface := by
      simpa only [IPsecOutputStageMetadata, stage] using metadata firstComponent
    have shown := visible
    simp only [TunnelForwardingModel.visibleHeader, mode] at shown
    refine ⟨{ header with hopLimit := header.hopLimit - 1 }, ?_, route, ?_, ?_, rfl⟩
    · simpa only [TunnelForwardingModel.forwardedFrame, mode] using TunnelFrame.forwarded_visible shown
    · exact (selected_route_metadata _ _ header { header with hopLimit := header.hopLimit - 1 } rfl).mp selected
    · exact entry.trans entered.symm
  case routeLocalOutputDecision _ route stage visible permission =>
    obtain ⟨selected, entry⟩ := permission
    have firstComponent : inner (config.ip.owner before.iface) := by
      simpa only [checks.routeOwners route selected.1, entry] using component
    obtain ⟨oldHeader, shown, localSource, entered⟩ : ∃ header, before.frame.visibleHeader = some header ∧
        localHeader before.frame.originDomain header ∧ before.ingressIface = before.iface := by
      simpa only [IPsecOutputStageMetadata, stage] using metadata firstComponent
    have actual := visible
    simp only [TunnelForwardingModel.visibleHeader, mode] at actual
    have same := Option.some.inj (shown.symm.trans actual)
    subst oldHeader
    exact ⟨_, actual, ⟨route, selected, entry.trans entered.symm, rfl⟩, localSource⟩
  case forwardFilterDecision _ stage visible permission =>
    have accepted := permission
    obtain ⟨oldHeader, shown, route⟩ : ∃ header, before.frame.visibleHeader = some header ∧ Routed config before header := by
      simpa only [IPsecOutputStageMetadata, stage] using metadata component
    have actual := visible
    simp only [TunnelForwardingModel.visibleHeader, mode] at actual
    have same := Option.some.inj (shown.symm.trans actual)
    subst oldHeader
    exact ⟨_, actual, route, Or.inl accepted⟩
  case outputFilterDecision _ stage visible permission =>
    have accepted := permission
    obtain ⟨oldHeader, shown, route, localSource⟩ : ∃ header, before.frame.visibleHeader = some header ∧
        Routed config before header ∧ localHeader before.frame.originDomain header := by
      simpa only [IPsecOutputStageMetadata, stage] using metadata component
    have actual := visible
    simp only [TunnelForwardingModel.visibleHeader, mode] at actual
    have same := Option.some.inj (shown.symm.trans actual)
    subst oldHeader
    exact ⟨_, actual, route, Or.inr ⟨localSource, accepted⟩⟩
  case encryptIPsecDecision _ policy association stage visible permission =>
    obtain ⟨selected, installed, bound⟩ := permission
    exact ⟨policy, association, before.frame.body, (DataPlaneForwarding.matched_policy_is_configured selected).1,
      installed, bound, TunnelForwardingModel.ipsec_frame_body config before.iface before.frame (policy.saTuple association)⟩
  case routeOuterPacketDecision _ route stage visible permission =>
    obtain ⟨selected, entry⟩ := permission
    have firstComponent : inner (config.ip.owner before.iface) := by
      simpa only [checks.routeOwners route selected.1, entry] using component
    obtain ⟨policy, association, body, configured, installed, bound, encrypted⟩ :
        ∃ policy association body, policy ∈ config.ip.egressPolicies before.iface ∧
          association ∈ config.ip.egressSAs before.iface ∧ DataPlaneForwarding.saMatchesPolicy association policy ∧
          before.frame.body = .ipsec (policy.saTuple association) body := by
      simpa only [IPsecOutputStageMetadata, stage] using metadata firstComponent
    have actual := visible
    simp only [TunnelForwardingModel.visibleHeader, mode] at actual
    obtain ⟨nominal, nominalHeader, identity⟩ := before.frame.well_formed_visible coherent _ actual
    have nominalSame : nominal = mkOuterHeader association.sender association.receiver "esp" 0 0 := by
      simpa only [encrypted, EncapStack.visibleHeader, DataPlaneForwarding.IpsecPolicy.saTuple, Option.some.injEq] using nominalHeader.symm
    have destination := identity.destination
    rw [nominalSame] at destination
    exact Or.inl ⟨before.iface, policy, association, body, route, configured, installed, bound, encrypted,
      by rw [checks.routeOwners route selected.1, entry], selected.1, rfl,
      by simpa only [DataPlaneForwarding.FibRoute.matches, destination, mkOuterHeader] using selected.2.1⟩
  case forwardWithoutEncapDecision _ stage visible permission =>
    have noPolicy := permission
    obtain ⟨oldHeader, shown, route, hook⟩ : ∃ header, before.frame.visibleHeader = some header ∧
        Routed config before header ∧ IPsecForwardHook config localHeader before header := by
      simpa only [IPsecOutputStageMetadata, stage] using metadata component
    have actual := visible
    simp only [TunnelForwardingModel.visibleHeader, mode] at actual
    have same := Option.some.inj (shown.symm.trans actual)
    subst oldHeader
    exact Or.inr ⟨_, actual, route, hook, noPolicy⟩
  case decryptIPsecDecision => rfl
  case inputFilterDecision | deliver | deliverEthernet | linkTransmit | drop => trivial
  case bridge next stage connected | bridgeOutput next stage connected =>
    exact False.elim (checks.bridgeOutputs _ _ connected component)
  case encryptMACsec iface association configured _ _ _
  | unprotectedMACsec iface configured _ _ _ _
  | protectMACsec iface association configured _ _ _ _ _ _
  | decryptMACsec iface association transmitted body configured _ _ _ _ _
  | validateMACsec iface association transmitted encryptFrames confidentialityOffset body configured _ _ _ _ _
  | uncheckedMACsec iface configured _ _ _ => simp [checks.noMACsec] at configured
  case encapsulate iface configured _ _ | decapsulate iface body configured _ _ _ => simp [checks.noL2Tunnels] at configured

end TDN.Requirements.Msc
