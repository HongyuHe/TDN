import TDN.Deployments.NestedProtection_HybridIpsecMacsecTraceSteps
import TDN.Deployments.NestedProtection_HybridIpsecMacsecFrameChecks

namespace TDN.Deployments.NestedProtection_HybridIpsecMacsec
open Compliance Requirements Requirements.Msc MtuSizing_Records StandardDataPlaneBridge MultiProtocolForwarding LayeredFrame

set_option maxRecDepth 1000000

instance (material : IpsecKeyMaterial) : Decidable material.Valid := by
  unfold IpsecKeyMaterial.Valid
  cases material.transform.integrityAlgorithm <;> dsimp only <;> infer_instance

def ProtectionMove.MACsecKeyCheck (move : ProtectionMove) (before : MultiProtocolForwarding.TunnelForwardingState) : Prop :=
  move.operation = .decryptMACsec → match before.frame.body with
  | .macsecEncrypted transmitted contents =>
      move.macsecPort ∈ configuration.macsecPorts ∧ move.receiveAssociation ∈ move.macsecPort.receiveAssociations ∧
      before.iface = move.macsecPort.commonPort ∧ (move.after before).iface = move.macsecPort.controlledPort ∧
      (move.after before).frame.body = contents ∧ SameMACWireIdentity transmitted move.receiveAssociation ∧
      let key := (records.macsecMaterial transmitted).getD []
      (key.length = 16 ∨ key.length = 32) ∧
        records.macsecMaterial transmitted = some key ∧
        records.macsecMaterial move.receiveAssociation = some key
  | _ => False

def ProtectionMove.IPsecKeyCheck (move : ProtectionMove) (before : MultiProtocolForwarding.TunnelForwardingState) : Prop :=
  move.operation = .decryptIPsec → match before.frame.body with
  | .ipsec saTuple contents =>
      let source := move.sourceInstallation
      let receiver := move.installation
      source ∈ records.installations ∧ receiver ∈ records.installations ∧
      (move.after before).frame.body = contents ∧
      source.installation.direction = .outbound ∧
      source.installation.device = configuration.ip.owner source.localIface ∧
      source.installation.association ∈ configuration.ip.egressSAs source.localIface ∧
      (∃ policy ∈ configuration.ip.egressPolicies source.localIface,
        DataPlaneForwarding.saMatchesPolicy source.installation.association policy ∧
        policy.saTuple source.installation.association = saTuple) ∧
      receiver.installation.direction = .inbound ∧
      receiver.installation.device = configuration.ip.owner before.iface ∧
      receiver.installation.association ∈ configuration.ip.ingressSAs before.iface ∧
      (∃ policy ∈ configuration.ip.ingressPolicies before.iface,
        DataPlaneForwarding.saMatchesPolicy receiver.installation.association policy ∧
        policy.saTuple receiver.installation.association = saTuple) ∧
      let material := records.ipsecMaterial source.materialReference
      material.Valid ∧ deviceBinding.ipsecKeyMaterial source.installation = some material ∧
        deviceBinding.ipsecKeyMaterial receiver.installation = some material
  | _ => False

instance (move : ProtectionMove) (before : MultiProtocolForwarding.TunnelForwardingState) : Decidable (move.MACsecKeyCheck before) := by
  unfold ProtectionMove.MACsecKeyCheck
  cases before.frame.body <;> dsimp only <;> infer_instance

instance (move : ProtectionMove) (before : MultiProtocolForwarding.TunnelForwardingState) : Decidable (move.IPsecKeyCheck before) := by
  unfold ProtectionMove.IPsecKeyCheck
  cases before.frame.body <;> dsimp only <;> infer_instance

lemma ProtectionMove.accepted_step (move : ProtectionMove) (before : MultiProtocolForwarding.TunnelForwardingState)
    (stepChecked : move.Check before) (macKeys : move.MACsecKeyCheck before)
    (ipsecKeys : move.IPsecKeyCheck before) :
    deviceBinding.AcceptedStep before move.operation (move.after before) := by
  refine ⟨stepChecked.1, ?_, ?_, ?_⟩
  · intro operation
    have checked := macKeys operation
    cases shape : before.frame.body <;> simp only [shape] at checked
    next transmitted contents =>
      obtain ⟨configured, installed, physical, logical, restored, same, length, transmitKey, receiveKey⟩ := checked
      exact ⟨move.macsecPort, configured, move.receiveAssociation, installed, transmitted, contents,
        physical, logical, rfl, restored, same,
        (records.macsecMaterial transmitted).getD [], length, transmitKey, receiveKey⟩
  · intro operation
    have checked := ipsecKeys operation
    cases shape : before.frame.body <;> simp only [shape] at checked
    next saTuple contents =>
      obtain ⟨sourceListed, receiverListed, restored, sourceDirection, sourceOwner, sourceInstalled,
        sourcePolicy, receiverDirection, receiverOwner, receiverInstalled, receiverPolicy,
        materialValid, sourceMaterial, receiverMaterial⟩ := checked
      refine ⟨move.sourceInstallation.installation, List.mem_map.mpr ⟨_, sourceListed, rfl⟩,
        move.installation.installation, List.mem_map.mpr ⟨_, receiverListed, rfl⟩,
        saTuple, contents, rfl, restored, ?_, ?_,
        records.ipsecMaterial move.sourceInstallation.materialReference, materialValid, sourceMaterial, receiverMaterial⟩
      · refine ⟨sourceDirection, move.sourceInstallation.localIface, ?_, sourcePolicy⟩
        change _ ∧ match move.sourceInstallation.installation.direction with
          | .outbound => _
          | .inbound => _
        rw [sourceDirection]
        exact ⟨sourceOwner, sourceInstalled⟩
      · refine ⟨receiverDirection, ?_, receiverPolicy⟩
        change _ ∧ match move.installation.installation.direction with
          | .outbound => _
          | .inbound => _
        rw [receiverDirection]
        exact ⟨receiverOwner, receiverInstalled⟩
  · exact fun validate => False.elim (stepChecked.2 validate)

def ProtectionPathChecks (before : MultiProtocolForwarding.TunnelForwardingState) : List ProtectionMove → Prop
  | [] => True
  | move :: rest => move.Check before ∧ move.MACsecKeyCheck before ∧ move.IPsecKeyCheck before ∧
      ProtectionPathChecks (move.after before) rest

instance (before : MultiProtocolForwarding.TunnelForwardingState) (moves : List ProtectionMove) :
    Decidable (ProtectionPathChecks before moves) := by
  induction moves generalizing before with
  | nil => exact isTrue trivial
  | cons move rest ih =>
    change Decidable (_ ∧ _ ∧ _ ∧ ProtectionPathChecks (move.after before) rest)
    have := ih (move.after before)
    infer_instance

lemma protection_path_checks_supply_device_trace (before : MultiProtocolForwarding.TunnelForwardingState)
    (moves : List ProtectionMove) (checked : ProtectionPathChecks before moves) :
    (⟨deviceBinding.AcceptedStep⟩ : Cslib.LTS _ _).MTr before (moves.map ProtectionMove.operation)
      (moves.foldl (fun state move => move.after state) before) := by
  induction moves generalizing before with
  | nil => exact .refl
  | cons move rest ih =>
    obtain ⟨step, macKeys, ipsecKeys, remaining⟩ := checked
    exact .stepL (move.accepted_step before step macKeys ipsecKeys)
      (ih (move.after before) remaining)

lemma recorded_protection_paths_checked : ∀ path ∈ protectionPaths, ProtectionPathChecks path.start path.moves := by native_decide

lemma sample_path_0_device_trace :
    (⟨deviceBinding.AcceptedStep⟩ : Cslib.LTS _ _).MTr ((samplePath 0).state 0)
      ((samplePath 0).moves.map ProtectionMove.operation) ((samplePath 0).state 28) := by
  simpa only [ProtectionPath.state, List.take_zero, List.foldl_nil, show (samplePath 0).moves.take 28 = (samplePath 0).moves from rfl] using
    protection_path_checks_supply_device_trace (samplePath 0).start (samplePath 0).moves
      (recorded_protection_paths_checked _ List.mem_cons_self)

lemma sample_path_1_device_trace :
    (⟨deviceBinding.AcceptedStep⟩ : Cslib.LTS _ _).MTr ((samplePath 1).state 0)
      ((samplePath 1).moves.map ProtectionMove.operation) ((samplePath 1).state 28) := by
  simpa only [ProtectionPath.state, List.take_zero, List.foldl_nil, show (samplePath 1).moves.take 28 = (samplePath 1).moves from rfl] using
    protection_path_checks_supply_device_trace (samplePath 1).start (samplePath 1).moves
      (recorded_protection_paths_checked _ (List.mem_cons_of_mem _ List.mem_cons_self))

end TDN.Deployments.NestedProtection_HybridIpsecMacsec
