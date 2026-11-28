import TDN.Requirements.DeviceInboundProtectionGuard

namespace TDN.Requirements.Msc
open Compliance MultiProtocolForwarding LayeredFrame

def ipsecPendingStages : List DataPlaneForwarding.DatapathStage :=
  [.received, .ingress, .routed, .localInput, .delivered, .dropped]

structure IpsecPendingGuard {S A : Type} (binding : DeviceExecutionBinding S A)
    (target : PayloadId → String → Option String) (pending : PendingInboundProtection)
    (state : MultiProtocolForwarding.TunnelForwardingState) : Prop where
  owner : binding.componentName (binding.configuration.ip.owner state.iface) = pending.component
  layers : binding.LayerIds state.frame.body = pending.layers
  unauthenticated : state.authenticatedInboundPolicies = []
  stage : state.datapathStage ∈ ipsecPendingStages
  received : state.datapathStage = .received →
    target ⟨state.frame.originDomain, state.frame.payload⟩ (binding.ifaceName state.iface) = some pending.component
  entered : (state.datapathStage = .ingress ∨ state.datapathStage = .routed ∨ state.datapathStage = .localInput) →
    target ⟨state.frame.originDomain, state.frame.payload⟩ (binding.ifaceName state.ingressIface) = some pending.component

structure IpsecIngressGuardChecks {S A : Type} (binding : DeviceExecutionBinding S A)
    (net : MscNetwork) (layer : EncryptionLayer) (target : PayloadId → String → Option String) : Prop where
  noMACsec : binding.configuration.macsecPorts = []
  noL2Tunnels : binding.configuration.l2Tunnels = []
  targetOwner : ∀ payload iface component, target payload (binding.ifaceName iface) = some component →
    binding.componentName (binding.configuration.ip.owner iface) = component
  sourceTargets : ∀ payload iface network, binding.ingressEnclave iface = some network →
    target payload (binding.ifaceName iface) = none
  routeOwners : ∀ route ∈ binding.configuration.ip.routes,
    binding.configuration.ip.owner route.egress = binding.configuration.ip.owner route.ingress
  bridgeIngress : ∀ payload first last, binding.configuration.bridge first last →
    target payload (binding.ifaceName first) = none
  authenticatedForward : ∀ state header component,
    binding.componentName (binding.configuration.ip.owner state.iface) = component →
    target ⟨state.frame.originDomain, state.frame.payload⟩ (binding.ifaceName state.ingressIface) = some component →
    state.authenticatedInboundPolicies = [] →
    ¬ PacketPolicy.AclAllows (binding.configuration.ip.forwardRules state.iface)
      (binding.configuration.ip.forwardDefaultPolicy state.iface) (policyHeader binding.configuration state header)
  decryption : ∀ payload iface component policy association,
    target payload (binding.ifaceName iface) = some component →
    policy ∈ binding.configuration.ip.ingressPolicies iface →
    association ∈ binding.configuration.ip.ingressSAs iface →
    DataPlaneForwarding.saMatchesPolicy association policy →
    ∃ tunnel ∈ net.tunnels, tunnel.id = binding.ipsecTunnel (policy.saTuple association) ∧
      tunnel.layer = layer ∧ tunnel.receiver = component

lemma nontransmit_operation_events_are_guard_neutral {S A : Type} (binding : DeviceExecutionBinding S A)
    (before after : S) (operation : MultiProtocolForwarding.TunnelForwardingAction) (other : operation ≠ .linkTransmit) :
    ∀ event ∈ binding.OperationEvents before operation after, InboundGuardNeutral event := by
  cases operation <;> simp_all only [DeviceExecutionBinding.OperationEvents]
  all_goals repeat' first
    | split
    | simp_all [InboundGuardNeutral]

lemma ipsec_source_events_preserve_pending {S A : Type} (binding : DeviceExecutionBinding S A)
    (net : MscNetwork) (layer : EncryptionLayer) (target : PayloadId → String → Option String)
    (sourceTargets : ∀ payload iface network, binding.ingressEnclave iface = some network →
      target payload (binding.ifaceName iface) = none) (before : S)
    (pending : Option PendingInboundProtection) :
    (inboundProtectionGuard net layer target
      ⟨(binding.state before).frame.originDomain, (binding.state before).frame.payload⟩).MTr
      pending (binding.SourceEvents before) pending := by
  dsimp only [DeviceExecutionBinding.SourceEvents]
  split
  next initial =>
    cases origin : binding.origin (binding.state before).frame.originDomain with
    | protectedNetwork network =>
      dsimp only
      split
      next checked =>
        exact .stepL (InboundProtectionGuardStep.neutral _ _ trivial)
          (.stepL (InboundProtectionGuardStep.receiveOther _ _ _ _ (sourceTargets _ _ _ checked.1)) .refl)
      next missing => exact .refl
    | management component => exact .refl
    | control component protocol => exact .refl
  next other => exact .refl

lemma ipsec_pending_cannot_transmit {S A : Type} (binding : DeviceExecutionBinding S A)
    (target : PayloadId → String → Option String) {pending : PendingInboundProtection}
    {before after : MultiProtocolForwarding.TunnelForwardingState}
    (guard : IpsecPendingGuard binding target pending before)
    (step : DeviceDatapath.Step binding.configuration before .linkTransmit after) : False := by
  cases_datapath step
  case linkTransmit next ready linked => simpa [ipsecPendingStages, ready] using guard.stage

lemma ipsec_pending_preserved_without_decryption {S A : Type} (binding : DeviceExecutionBinding S A)
    (net : MscNetwork) (layer : EncryptionLayer) (target : PayloadId → String → Option String)
    (checks : IpsecIngressGuardChecks binding net layer target) {pending : PendingInboundProtection}
    {before after : MultiProtocolForwarding.TunnelForwardingState} {operation : MultiProtocolForwarding.TunnelForwardingAction}
    (step : DeviceDatapath.Step binding.configuration before operation after)
    (other : operation ≠ .decryptIPsec) (guard : IpsecPendingGuard binding target pending before) :
    IpsecPendingGuard binding target pending after := by
  have pendingStage := guard.stage
  cases_datapath step
  case receive _ stage visible tracking =>
    exact ⟨guard.owner, guard.layers, rfl, by simp [ipsecPendingStages], by simp,
      fun _ => guard.received stage⟩
  case routeDecision _ route stage visible permission =>
    obtain ⟨selected, entry⟩ := permission
    refine ⟨?_, ?_, guard.unauthenticated, by simp [ipsecPendingStages], by simp, ?_⟩
    · rw [checks.routeOwners route selected.1, entry]
      exact guard.owner
    · simpa only [TunnelForwardingModel.forwarded_frame_body] using guard.layers
    · intro _
      have entered := guard.entered (Or.inl stage)
      cases mode : binding.configuration.headerProcessing
      · simpa [TunnelForwardingModel.forwardedFrame, mode] using entered
      · cases shown : before.frame.visibleHeader <;>
          simpa [TunnelForwardingModel.forwardedFrame, mode, TunnelFrame.forwarded, shown] using entered
  case forwardFilterDecision _ stage visible permission =>
    have accepted := permission
    exact False.elim (checks.authenticatedForward before _ pending.component guard.owner
      (guard.entered (Or.inr (Or.inl stage))) guard.unauthenticated accepted)
  case inputFilterDecision _ stage visible permission =>
    obtain ⟨addressed, accepted⟩ := permission
    exact ⟨guard.owner, guard.layers, guard.unauthenticated, by simp [ipsecPendingStages], by simp,
      fun _ => guard.entered (Or.inl stage)⟩
  case deliver _ stage plain recipient _ | deliverEthernet header domain stage plain recipient =>
    exact ⟨guard.owner, guard.layers, guard.unauthenticated, by simp [ipsecPendingStages], by simp, by simp⟩
  case drop =>
    exact ⟨guard.owner, guard.layers, guard.unauthenticated, by simp [ipsecPendingStages], by simp, by simp⟩
  case bridge next stage member =>
    have selected := guard.received stage
    rw [checks.bridgeIngress _ _ _ member] at selected
    cases selected
  case encryptMACsec iface association configured _ _ _
  | unprotectedMACsec iface configured _ _ _ _
  | protectMACsec iface association configured _ _ _ _ _ _
  | decryptMACsec iface association transmitted body configured _ _ _ _ _
  | validateMACsec iface association transmitted encryptFrames confidentialityOffset body configured _ _ _ _ _
  | uncheckedMACsec iface configured _ _ _ => simp [checks.noMACsec] at configured
  case encapsulate iface configured _ _ | decapsulate iface body configured _ _ _ => simp [checks.noL2Tunnels] at configured
  case decryptIPsecDecision => exact False.elim (other rfl)
  case routeLocalOutputDecision _ _ stage _ _
  | outputFilterDecision _ stage _ _
  | encryptIPsecDecision _ _ _ stage _ _
  | routeOuterPacketDecision _ _ stage _ _
  | forwardWithoutEncapDecision _ stage _ _
  | linkTransmit next stage linked
  | bridgeOutput next stage member =>
    simp [ipsecPendingStages, stage] at pendingStage

def ipsecIngressDeviceGuard {S A : Type} (binding : DeviceExecutionBinding S A)
    (net : MscNetwork) (layer : EncryptionLayer) (target : PayloadId → String → Option String)
    (checks : IpsecIngressGuardChecks binding net layer target) : DeviceInboundGuardChecks binding net layer target := by
  refine ⟨IpsecPendingGuard binding target, fun _ => True, fun _ _ => trivial, fun _ _ _ _ _ => trivial, ?_⟩
  intro before operation after step safe pending consistent
  let view := binding.withProjection (id : MultiProtocolForwarding.TunnelForwardingState → MultiProtocolForwarding.TunnelForwardingState)
    (fun action : MultiProtocolForwarding.TunnelForwardingAction => some action)
  have sourceRun := ipsec_source_events_preserve_pending view net layer target checks.sourceTargets before pending
  have names : ∀ body, view.LayerIds body = binding.LayerIds body := layer_ids_with_tunnel_names binding _ _
  have operationRun : ∃ next,
      (inboundProtectionGuard net layer target ⟨before.frame.originDomain, before.frame.payload⟩).MTr
        pending (view.OperationEvents before operation after) next ∧
      InboundGuardConsistent (IpsecPendingGuard binding target) next after := by
    cases pending with
    | none =>
      by_cases transmitting : operation = .linkTransmit
      · subst operation
        cases_datapath step
        case linkTransmit next ready linked =>
          dsimp only [DeviceExecutionBinding.OperationEvents, view, DeviceExecutionBinding.withProjection, id_eq]
          dsimp only [view, DeviceExecutionBinding.withProjection] at names
          simp only [names]
          cases selected : target ⟨before.frame.originDomain, before.frame.payload⟩ (binding.ifaceName next) with
          | none =>
            refine ⟨none, ?_, trivial⟩
            exact .stepL (InboundProtectionGuardStep.neutral _ _ trivial)
              (.stepL (InboundProtectionGuardStep.transmit _ _ _)
                (.stepL (InboundProtectionGuardStep.receiveOther _ _ _ _ selected)
                  (.stepL (InboundProtectionGuardStep.neutral _ _ trivial) .refl)))
          | some component =>
            refine ⟨some ⟨component, binding.LayerIds before.frame.body⟩, ?_, ?_⟩
            · exact .stepL (InboundProtectionGuardStep.neutral _ _ trivial)
                (.stepL (InboundProtectionGuardStep.transmit _ _ _)
                  (.stepL (InboundProtectionGuardStep.receiveProtected _ _ _ _ selected)
                    (.stepL (InboundProtectionGuardStep.neutral _ _ trivial) .refl)))
            · exact ⟨checks.targetOwner _ _ _ selected, rfl, rfl,
                by simp [ipsecPendingStages], fun _ => selected, by simp⟩
      · exact ⟨none, neutral_guard_events_preserve_pending none _
          (nontransmit_operation_events_are_guard_neutral view before after operation transmitting), trivial⟩
    | some received =>
      change IpsecPendingGuard binding target received before at consistent
      by_cases decrypted : operation = .decryptIPsec
      · subst operation
        cases_datapath step
        case decryptIPsecDecision policy association body header stage encrypted visible permission tracking =>
          obtain ⟨configured, installed, bound, selected⟩ := permission
          obtain ⟨tunnel, member, same, selectedLayer, receiver⟩ :=
            checks.decryption _ _ _ policy association (consistent.received stage) configured installed bound
          have present : binding.ipsecTunnel (policy.saTuple association) ∈ received.layers := by
            rw [← consistent.layers, encrypted]
            simp only [DeviceExecutionBinding.LayerIds, List.mem_cons, true_or]
          have matched : MatchingInboundDecryption net layer received (binding.ipsecTunnel (policy.saTuple association)) :=
            ⟨tunnel, member, same, selectedLayer, receiver, present⟩
          refine ⟨none, ?_, trivial⟩
          dsimp only [DeviceExecutionBinding.OperationEvents, view, DeviceExecutionBinding.withProjection, id_eq]
          rw [encrypted]
          exact .stepL (InboundProtectionGuardStep.neutral _ _ trivial)
            (.stepL (InboundProtectionGuardStep.decrypt received _ matched) .refl)
      · have retained := ipsec_pending_preserved_without_decryption binding net layer target checks step decrypted consistent
        have noTransmit : operation ≠ .linkTransmit := by
          intro same
          subst operation
          exact ipsec_pending_cannot_transmit binding target consistent step
        exact ⟨some received, neutral_guard_events_preserve_pending _ _
          (nontransmit_operation_events_are_guard_neutral view before after operation noTransmit), retained⟩
  obtain ⟨next, emitted, retained⟩ := operationRun
  exact ⟨next, (Cslib.LTS.MTr.append_iff _).mpr ⟨pending, sourceRun, emitted⟩, retained⟩

end TDN.Requirements.Msc
