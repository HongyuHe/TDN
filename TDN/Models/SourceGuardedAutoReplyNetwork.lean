import TDN.Models.IngressToOutputReplyPairChecks
import TDN.Models.Datapath.IpReply

namespace TDN.GuardedResponseNetwork
open DataPlaneForwarding MultiProtocolForwarding

def ActivePhase (datapathStage : DatapathStage) : Prop :=
  datapathStage ∈ [.ingress, .routed, .filtered, .localInput, .delivered]

instance (datapathStage : DatapathStage) : Decidable (ActivePhase datapathStage) := by
  unfold ActivePhase
  infer_instance

structure Data where
  devices : List DeviceData
  ifaces : List IfaceData
  routes : List FibRoute
  links : List (Nat × Nat)
  switches : List (Nat × Nat)
  sourceGuards : List (Nat × List PacketPolicy.PacketAclRule)

def Data.config (data : Data) : DataPlaneForwarding.DataPlaneModel :=
  dataPlaneModelFromRecords data.devices data.ifaces data.routes data.links data.switches

def Data.expectedEncapStack (data : Data) : Nat → List Nat := expectedEncapStackFromRecords data.ifaces

def sourcePacket (data : Data) (state : TunnelForwardingState) (header : PacketPolicy.Packet) : PacketPolicy.Packet :=
  policyHeader (ipsecOnly data.config) { state with iface := state.ingressIface } header

def RequiresIpsecPolicyMatch (data : Data) (state : TunnelForwardingState) : Prop :=
  match state.frame.body.visibleHeader with
  | none => True
  | some header => ActivePhase state.datapathStage →
      ∀ guard ∈ data.sourceGuards, data.config.owner state.ingressIface = guard.1 →
        Filter.evaluate (guard.2.map PacketPolicy.PacketAclRule.toFilter) .allow (sourcePacket data state header) = .allow

instance (data : Data) (state : TunnelForwardingState) : Decidable (RequiresIpsecPolicyMatch data state) := by
  unfold RequiresIpsecPolicyMatch
  cases state.frame.body.visibleHeader <;> infer_instance

def network (data : Data) : Cslib.LTS MultiProtocolForwarding.TunnelForwardingState MultiProtocolForwarding.TunnelForwardingAction where
  Tr before action after := DeviceDatapath.Step (ipsecOnly data.config) before action after ∧ RequiresIpsecPolicyMatch data after

instance (data : Data) (s : TunnelForwardingState) (a : TunnelForwardingAction) (t : TunnelForwardingState) :
    Decidable ((network data).Tr s a t) := by
  change Decidable (DeviceDatapath.Step (ipsecOnly data.config) s a t ∧ RequiresIpsecPolicyMatch data t)
  infer_instance

def Safe (data : Data) (state : MultiProtocolForwarding.TunnelForwardingState) : Prop :=
  EncapStackConsistent (ipsecOnly data.config) data.expectedEncapStack state ∧
    ProcessingAuthenticationMatches data.config state ∧ RequiresIpsecPolicyMatch data state

def responseConfig (data : Data) : KernelResponses.ReplyConfig MultiProtocolForwarding.TunnelForwardingState where
  generates state := ∃ original, state.frame.body = .datagram original ∧ ActivePhase state.datapathStage ∧
    ∃ guard ∈ data.sourceGuards,
      (ifaceAt data.ifaces state.ingressIface).owner = guard.1 ∧
      ifaceAt data.ifaces state.ingressIface ∈ data.ifaces ∧
      (ifaceAt data.ifaces state.ingressIface).name ≠ "lo" ∧
      SourceResponseGuards.ValidSourceAddress original.source
  selectedRoute state reply output :=
    (∃ route, SelectedFibRoute data.routes route reply ∧
      route.ingress = state.iface ∧ route.egress = output) ∧
    ifaceAt data.ifaces output ∈ data.ifaces ∧ data.config.canBypassIpsec output reply ∧
    ∃ original, state.frame.body.visibleHeader = some original ∧ reply.destination = original.source
  outputRules _ output := data.config.outputRules output
  outputDefaultPolicy _ output := data.config.outputDefaultPolicy output
  interfaceName := data.config.interfaceName
  emit := TunnelForwardingState.clearReply

lemma processing_of_active (data : Data) {state : TunnelForwardingState} {header : PacketPolicy.Packet}
    (plain : state.frame.body = .datagram header) (active : ActivePhase state.datapathStage)
    (valid : EncapStackConsistent (ipsecOnly data.config) data.expectedEncapStack state) :
    Processing (ipsecOnly data.config) data.expectedEncapStack state := by
  obtain ⟨_, phase⟩ := valid
  cases stage : state.datapathStage <;> simp_all [ActivePhase]
  all_goals tauto

lemma selectors_of_active (data : Data) {state : MultiProtocolForwarding.TunnelForwardingState}
    (active : ActivePhase state.datapathStage)
    (valid : ProcessingAuthenticationMatches data.config state) :
    AuthenticationMatches data.config state := by
  cases datapathStage : state.datapathStage <;> simp_all [ActivePhase, ProcessingAuthenticationMatches]

lemma network_preserves_safe (data : Data)
    (conditions : PerHopEncapConditions data.config data.expectedEncapStack) :
    (network data).TrInv (Safe data) := by
  intro before action after step initial
  exact ⟨step_preserves_stack (ipsec_only_local_conditions conditions) step.1 initial.1,
    step_preserves_authentication_selectors data.config before action after step.1 initial.2.1, step.2⟩

lemma reply_emission_preserves_safe (data : Data)
    (conditions : PerHopEncapConditions data.config data.expectedEncapStack)
    (pairs : SourceResponseGuards.TableDrivenReplyChecks data.devices data.ifaces data.sourceGuards)
    (coverage : SourceResponseGuards.TableDrivenGuardCoverage data.ifaces data.sourceGuards)
    (defaults : ∀ guard ∈ data.sourceGuards,
      (deviceAt data.devices guard.1).outputDefaultPolicy = .deny)
    (source : MultiProtocolForwarding.TunnelForwardingState) (header : PacketPolicy.Packet) (output : Nat)
    (valid : Safe data source) (enabled : (responseConfig data).generates source)
    (protocol : KernelResponses.ResponseProtocol header.protocol)
    (selected : (responseConfig data).selectedRoute source header output)
    (accepted : Filter.evaluate
      (((responseConfig data).outputRules source output).map PacketPolicy.PacketAclRule.toFilter)
      ((responseConfig data).outputDefaultPolicy source output)
      (KernelResponses.outputPacket (responseConfig data) header output) = .allow)
    (external : (responseConfig data).interfaceName output ≠ "lo") :
    Safe data ((responseConfig data).emit source header output) := by
  obtain ⟨original, plain, active, guard, guardMember, entryOwner, entryMember, inputExternal, address⟩ := enabled
  obtain ⟨⟨route, selectedRoute, atSource, atOutput⟩, outputMember, _, headerAtSource, visible, returns⟩ := selected
  have seen : source.frame.body.visibleHeader = some original := by simp [plain, LayeredFrame.EncapStack.visibleHeader]
  have same := Option.some.inj (visible.symm.trans seen)
  subst headerAtSource
  have processing := processing_of_active data plain active valid.1
  have selectors := selectors_of_active data active valid.2.1
  have owner : (ifaceAt data.ifaces output).owner =
      (ifaceAt data.ifaces source.ingressIface).owner := by
    have same := conditions.routeOwner route selectedRoute.1
    rw [atSource, atOutput] at same
    exact same.trans processing.2.2
  have fallback : (responseConfig data).outputDefaultPolicy source output = .deny := by
    change (deviceAt data.devices (ifaceAt data.ifaces output).owner).outputDefaultPolicy = .deny
    rw [owner, entryOwner]
    exact defaults guard guardMember
  rw [fallback] at accepted
  have covered := SourceResponseGuards.table_driven_guard_coverage_excludes_fallback
    data.ifaces data.sourceGuards coverage guardMember entryMember entryOwner inputExternal
    (sourcePacket data source original) rfl address
  have authenticated := valid_authentication_in_finite_list data.devices data.ifaces data.routes
    data.links data.switches source.ingressIface source.authenticatedInboundPolicies processing.2.1
  have sameLayers := SourceResponseGuards.table_driven_reply_checks_preserve_layers
    data.devices data.ifaces data.sourceGuards pairs
    guardMember entryMember entryOwner inputExternal outputMember owner external authenticated
    (sourcePacket data source original) (KernelResponses.outputPacket (responseConfig data) header output)
    rfl rfl rfl
    (by intro id member
        obtain ⟨association, configured, same, matched⟩ := selectors original seen id member
        exact ⟨association, configured, same, matched⟩)
    covered (by
      have checked := valid.2.2
      simp only [RequiresIpsecPolicyMatch, seen] at checked
      exact checked active guard guardMember entryOwner) accepted returns protocol
  have layers := processing.1.trans sameLayers
  simp only [plain, LayeredFrame.EncapStack.protectionLayers] at layers
  exact ⟨⟨trivial, layers⟩, trivial, by simp [RequiresIpsecPolicyMatch, responseConfig,
    TunnelForwardingState.clearReply, ActivePhase, LayeredFrame.EncapStack.visibleHeader]⟩

theorem all_guarded_response_traces_preserve_stack (data : Data)
    (conditions : PerHopEncapConditions data.config data.expectedEncapStack)
    (pairs : SourceResponseGuards.TableDrivenReplyChecks data.devices data.ifaces data.sourceGuards)
    (coverage : SourceResponseGuards.TableDrivenGuardCoverage data.ifaces data.sourceGuards)
    (defaults : ∀ guard ∈ data.sourceGuards,
      (deviceAt data.devices guard.1).outputDefaultPolicy = .deny)
    {before after : MultiProtocolForwarding.TunnelForwardingState} {actions : List (KernelResponses.ReplyAction MultiProtocolForwarding.TunnelForwardingAction)}
    (run : (KernelResponses.lts (network data) (responseConfig data)).MTr
      (.network before) actions (.network after))
    (initial : Safe data before) : EncapStackConsistent (ipsecOnly data.config) data.expectedEncapStack after :=
  (KernelResponses.copied_response_traces_remain_safe
    (network data) (responseConfig data) (Safe data)
    (network_preserves_safe data conditions)
    (reply_emission_preserves_safe data conditions pairs coverage defaults) run initial).1

end TDN.GuardedResponseNetwork
