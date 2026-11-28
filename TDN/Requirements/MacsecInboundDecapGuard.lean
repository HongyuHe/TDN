import TDN.Requirements.IpsecInboundDecapGuard
import TDN.Models.MacsecExternalOutputProtection

namespace TDN.Requirements.Msc
open Compliance MultiProtocolForwarding LayeredFrame

structure MacsecPendingGuard {S A : Type} (binding : DeviceExecutionBinding S A)
    (target : PayloadId → String → Option String) (pending : PendingInboundProtection)
    (state : MultiProtocolForwarding.TunnelForwardingState) : Prop where
  layers : binding.LayerIds state.frame.body = pending.layers
  stage : state.datapathStage = .received ∨ state.datapathStage = .dropped
  target : target ⟨state.frame.originDomain, state.frame.payload⟩ (binding.ifaceName state.iface) = some pending.component

structure MacsecIngressGuardChecks {S A : Type} (binding : DeviceExecutionBinding S A)
    (net : MscNetwork) (layer : EncryptionLayer) (target : PayloadId → String → Option String) : Prop where
  wire : MacsecWireChecks binding.configuration
  noBridges : ∀ first last, ¬ binding.configuration.bridge first last
  strict : ∀ iface ∈ binding.configuration.macsecPorts, iface.isStrictValidation = true
  sourceTargets : ∀ payload iface network, binding.ingressEnclave iface = some network →
    target payload (binding.ifaceName iface) = none
  physicalTargets : ∀ payload iface component, target payload (binding.ifaceName iface) = some component →
    ∃ mac ∈ binding.configuration.macsecPorts, iface = mac.commonPort
  initial : ∀ state, binding.SourceInitial net state →
    MACsecOutputProtected binding.configuration state ∧ PhysicalMACsecFrames binding.configuration state
  decryption : ∀ payload iface component sender transmitted receiver association,
    target payload (binding.ifaceName iface) = some component →
    sender ∈ binding.configuration.macsecPorts → sender.transmitAssociation = some transmitted →
    receiver ∈ binding.configuration.macsecPorts → iface = receiver.commonPort →
    association ∈ receiver.receiveAssociations → SameMACWireIdentity transmitted association →
    ∃ tunnel ∈ net.tunnels, tunnel.id = binding.macsecTunnel transmitted ∧
      tunnel.layer = layer ∧ tunnel.receiver = component

lemma macsec_pending_preserved_without_decryption {S A : Type} (binding : DeviceExecutionBinding S A)
    (net : MscNetwork) (layer : EncryptionLayer) (target : PayloadId → String → Option String)
    (checks : MacsecIngressGuardChecks binding net layer target) {pending : PendingInboundProtection}
    {before after : MultiProtocolForwarding.TunnelForwardingState} {operation : MultiProtocolForwarding.TunnelForwardingAction}
    (step : DeviceDatapath.Step binding.configuration before operation after)
    (framed : PhysicalMACsecFrames binding.configuration before)
    (other : operation ≠ .decryptMACsec) (guard : MacsecPendingGuard binding target pending before) :
    MacsecPendingGuard binding target pending after := by
  obtain ⟨receiver, configuredReceiver, physical⟩ := checks.physicalTargets _ _ _ guard.target
  obtain ⟨sender, configuredSender, transmitted, contents, installedSender, encryptedBody⟩ :=
    framed receiver configuredReceiver physical
  have pendingStage := guard.stage
  have invisible : binding.configuration.visibleHeader before.frame = none := by
    cases mode : binding.configuration.headerProcessing <;>
      simp [TunnelForwardingModel.visibleHeader, mode, TunnelFrame.visibleHeader, encryptedBody, EncapStack.visibleHeader]
  cases_datapath step
  case drop => exact ⟨guard.layers, Or.inr rfl, guard.target⟩
  case receive _ stage visible tracking => simp [invisible] at visible
  case routeDecision _ _ visible _ | routeLocalOutputDecision _ _ visible _
  | routeOuterPacketDecision _ _ visible _ | forwardFilterDecision _ visible _
  | outputFilterDecision _ visible _ | encryptIPsecDecision _ _ _ visible _
  | forwardWithoutEncapDecision _ _ visible _ | inputFilterDecision _ _ visible _ =>
    simp [invisible] at visible
  case decryptIPsecDecision _ _ _ _ _ encrypted _ _ _ =>
    rw [encryptedBody] at encrypted
    cases encrypted
  case deliver _ domain stage plain recipient | deliverEthernet header domain stage plain recipient =>
    rw [encryptedBody] at plain
    cases plain
  case bridge next stage connected | bridgeOutput next stage connected =>
    exact False.elim (checks.noBridges _ _ connected)
  case decryptMACsec => exact False.elim (other rfl)
  case validateMACsec iface association transmitted encryptFrames confidentialityOffset body configured stage physical framed _ _ =>
    rw [encryptedBody] at framed
    cases framed
  case uncheckedMACsec iface configured stage physical unchecked =>
    simp [checks.strict iface configured] at unchecked
  case encapsulate iface configured _ _ | decapsulate iface body configured _ _ _ =>
    simp [checks.wire.noL2Tunnels] at configured
  case encryptMACsec iface association configured stage logical emits => simp [stage] at pendingStage
  case unprotectedMACsec iface configured stage logical enabled unprotected => simp [stage] at pendingStage
  case protectMACsec iface association configured stage logical enabled protection installed limited => simp [stage] at pendingStage
  case linkTransmit next stage connected => simp [stage] at pendingStage

def macsecIngressDeviceGuard {S A : Type} (binding : DeviceExecutionBinding S A)
    (net : MscNetwork) (layer : EncryptionLayer) (target : PayloadId → String → Option String)
    (checks : MacsecIngressGuardChecks binding net layer target) : DeviceInboundGuardChecks binding net layer target := by
  refine ⟨MacsecPendingGuard binding target,
    fun state => MACsecOutputProtected binding.configuration state ∧ PhysicalMACsecFrames binding.configuration state,
    checks.initial, ?_, ?_⟩
  · intro before operation after step safe
    exact ⟨step_preserves_macsec_output_protection checks.wire.output step safe.1,
      step_preserves_physical_macsec_frames checks.wire step safe.1 safe.2⟩
  · intro before operation after step safe pending consistent
    let view := binding.withProjection (id : MultiProtocolForwarding.TunnelForwardingState → MultiProtocolForwarding.TunnelForwardingState)
      (fun action : MultiProtocolForwarding.TunnelForwardingAction => some action)
    have sourceRun := ipsec_source_events_preserve_pending view net layer target checks.sourceTargets before pending
    have names : ∀ body, view.LayerIds body = binding.LayerIds body := layer_ids_with_tunnel_names binding _ _
    have operationRun : ∃ next,
        (inboundProtectionGuard net layer target ⟨before.frame.originDomain, before.frame.payload⟩).MTr
          pending (view.OperationEvents before operation after) next ∧
        InboundGuardConsistent (MacsecPendingGuard binding target) next after := by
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
              · exact ⟨rfl, Or.inl rfl, selected⟩
        · exact ⟨none, neutral_guard_events_preserve_pending none _
            (nontransmit_operation_events_are_guard_neutral view before after operation transmitting), trivial⟩
      | some received =>
        change MacsecPendingGuard binding target received before at consistent
        by_cases decrypted : operation = .decryptMACsec
        · subst operation
          cases_datapath step
          case decryptMACsec receiver association transmitted body configured stage physical encrypted installed wire =>
            obtain ⟨sender, senderMember, actual, contents, senderInstalled, sameBody⟩ := safe.2 receiver configured physical
            have same : actual = transmitted := by
              exact (EncapStack.macsecEncrypted.inj (sameBody.symm.trans encrypted)).1
            subst actual
            obtain ⟨tunnel, member, same, selectedLayer, boundReceiver⟩ :=
              checks.decryption _ _ _ sender transmitted receiver association consistent.target senderMember senderInstalled
                configured physical installed wire
            have present : binding.macsecTunnel transmitted ∈ received.layers := by
              rw [← consistent.layers, encrypted]
              simp only [DeviceExecutionBinding.LayerIds, List.mem_cons, true_or]
            have matched : MatchingInboundDecryption net layer received (binding.macsecTunnel transmitted) :=
              ⟨tunnel, member, same, selectedLayer, boundReceiver, present⟩
            refine ⟨none, ?_, trivial⟩
            dsimp only [DeviceExecutionBinding.OperationEvents, view, DeviceExecutionBinding.withProjection, id_eq]
            rw [encrypted]
            exact .stepL (InboundProtectionGuardStep.neutral _ _ trivial)
              (.stepL (InboundProtectionGuardStep.decrypt received _ matched) .refl)
        · have retained := macsec_pending_preserved_without_decryption binding net layer target checks step safe.2 decrypted consistent
          have noTransmit : operation ≠ .linkTransmit := by
            intro same
            subst operation
            cases_datapath step
            case linkTransmit next ready linked => simpa [ready] using consistent.stage
          exact ⟨some received, neutral_guard_events_preserve_pending _ _
            (nontransmit_operation_events_are_guard_neutral view before after operation noTransmit), retained⟩
    obtain ⟨next, emitted, retained⟩ := operationRun
    exact ⟨next, (Cslib.LTS.MTr.append_iff _).mpr ⟨pending, sourceRun, emitted⟩, retained⟩

end TDN.Requirements.Msc
