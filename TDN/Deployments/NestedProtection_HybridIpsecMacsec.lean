import TDN.Deployments.NestedProtection_HybridIpsecMacsecSources

namespace TDN.Deployments.NestedProtection_HybridIpsecMacsec
open Compliance Requirements Requirements.Msc MtuSizing_Records StandardDataPlaneBridge MultiProtocolForwarding LayeredFrame

set_option maxRecDepth 1000000

lemma source_mtu_minimum (iface : Nat) : 1280 ≤ records.sourceMtu iface := by
  have checked : ∀ interface ∈ records.interfaces, 1280 ≤ interface.mtu.getD 1500 := by native_decide
  cases found : records.interfaces.find? (fun interface => interface.id == records.ifaceName iface) with
  | none => simp [Records.sourceMtu, found]
  | some interface => simpa only [Records.sourceMtu, found, Option.bind_some] using checked interface (List.mem_of_find?_eq_some found)

lemma allowed_source_iface (request : PacketSource.Request)
    (allowed : (binding deviceBinding ifaces).SourceRequestAllowed deployment request) : request.iface ∈ ifaces := by
  have entry := allowed.2.2
  change ingressEnclave records.entries request.iface = some _ ∧ _ at entry
  obtain ⟨record, member, same, _⟩ := source_entry_is_recorded records.entries request.iface _ entry.1
  exact same ▸ (recorded_source_bindings.1 record member).1

lemma network_sources : ∀ network ∈ deployment.networks, ∃ request datagrams,
    (binding deviceBinding ifaces).SourceRequestAllowed deployment request ∧ request.application ≠ [] ∧
      deviceBinding.origin request.originDomain = .protectedNetwork network.id ∧
      deviceBinding.sourceProcessing.process request = .emitted datagrams := by
  have checked : ∀ network ∈ records.networks, ∃ flow ∈ records.sourceFlows,
      ingressEnclave records.entries flow.iface = some network.id ∧
      records.redNetwork flow.domain = network.id ∧
      EmittedOutcome (PacketSource.processSource (records.sourceMtu flow.iface) flow.request) := by native_decide
  intro network member
  obtain ⟨flow, listed, entry, origin, emits⟩ := checked network member
  cases outcome : PacketSource.processSource (records.sourceMtu flow.iface) flow.request with
  | error error => simp only [outcome, EmittedOutcome] at emits
  | emitted datagrams =>
    refine ⟨flow.request, datagrams, ?_, by simp [SourceFlow.request], ?_, outcome⟩
    · change _ ∧ _ ∧ ingressEnclave records.entries flow.iface = some (records.redNetwork flow.domain) ∧ _
      rw [origin]
      exact ⟨Or.inl ⟨_, rfl⟩, rfl, entry, network, member, by simpa only [SourceFlow.request] using origin.symm⟩
    · change PayloadOrigin.protectedNetwork (records.redNetwork flow.domain) = .protectedNetwork network.id
      rw [origin]

lemma link_encoding_complete (selected : HybridIpsecMacsecFlowEndpoints) (member : selected ∈ contexts)
    (state : MultiProtocolForwarding.TunnelForwardingState)
    (valid : FlowMixedBody deviceBinding selected.flow selected.RemoteHeader
      (· = selected.innerSaTuple) (· = selected.outerAssociation) state.frame.body)
    (framed : LinkPathMACsecFramed configuration state) : configuration.LinkEncodingComplete state := by
  intro path
  obtain ⟨association, contents, body⟩ := framed path
  have current : FlowMixedBody deviceBinding selected.flow selected.RemoteHeader
      (· = selected.innerSaTuple) (· = selected.outerAssociation) (.macsecEncrypted association contents) := by simpa only [body] using valid
  have selectedAssociation := current.1.1
  have checked : ∀ selected ∈ contexts,
      ∃ encoded ∈ records.macFrames, encoded.1 = selected.outerAssociation ∧
      (records.macFrames.find? (fun entry => entry.1 == selected.outerAssociation)).map Prod.snd = some encoded.2 ∧
      encoded.2.DescribesBody (.macsecEncrypted selected.outerAssociation contents) := by
    dsimp only [LinkAdmission.EthernetFrame.DescribesBody]
    native_decide
  obtain ⟨encoded, stored, same, found, describes⟩ := checked selected member
  refine ⟨encoded.2, ?_, ?_⟩
  · simpa only [Records.configuration, body, selectedAssociation] using found
  · simp only [LinkAdmission.EthernetFrame.Describes, TunnelFrame.visibleHeader, body, EncapStack.visibleHeader]
    exact ⟨by simpa only [selectedAssociation] using describes, by simp⟩

theorem deployment_covered : forwarding.AlignWith deployment := by
  apply static_bindings.covers_model (standard_model_faithful deviceBinding ifaces deployment {})
    (standard_model_covers_every_native_step deviceBinding ifaces deployment {} iface_conditions)
    (standard_generated_source_coverage deviceBinding ifaces deployment {} records.sourceMtu rfl
      source_mtu_minimum rfl allowed_source_iface network_sources) (by simp [forwarding, model, ObservedHistory.Valid])
  intro start actions state initialized run
  have invariant : forwarding.lts.TrInv ForwardingInvariant := by
    intro before action after step safe
    exact step_preserves_forwarding_invariant safe step
  have safe := Cslib.LTS.mtrInv_of_trInv invariant start actions state run (initial_selected_flow start initialized)
  exact ⟨safe.2.2.1.1.1, link_encoding_complete _ safe.1 state.deviceState safe.2.2.1.2.1 safe.2.2.2.2⟩

theorem snapshot_rg007_hybrid_ipsec_macsec_nested_layer_protection (independentKeys : String → String → Prop)
    (independent : IndependentLayerKeys independentKeys) :
    nested_layer_protection deployment.architecture forwarding flows (fun start _ _ payload => flowAt start payload) independentKeys :=
  nested_layer_protection_from_local_checks deployment forwarding flows flowAt RemoteDestination
    ForwardingInvariant independentKeys network_well_formed deployment_covered architecture_services
    (flows_valid independentKeys independent) nested_flow_checks

end TDN.Deployments.NestedProtection_HybridIpsecMacsec
