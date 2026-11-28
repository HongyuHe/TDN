import TDN.Models.SourceGuardedAutoReplyNetwork

namespace TDN.EncryptedResponseGuards
open DataPlaneForwarding MultiProtocolForwarding LayeredFrame

def LocallyEncrypted (c : DataPlaneForwarding.DataPlaneModel) (state : TunnelForwardingState) : Prop :=
  ∃ iface, c.owner state.iface = c.owner iface ∧
    ∃ association ∈ c.egressPolicies iface, ∃ sa previous,
      saMatchesPolicy sa association ∧ state.frame.body = .ipsec (association.saTuple sa) previous

def ExcludesWireSource (rule : PacketPolicy.PacketAclRule) (source : Nat) : Prop :=
  ∃ atom ∈ rule.matchConditions, match atom with
    | .destinationRange low high => source < low ∨ high < source
    | _ => False

instance (rule : PacketPolicy.PacketAclRule) (source : Nat) :
    Decidable (ExcludesWireSource rule source) := by
  unfold ExcludesWireSource
  letI (atom : PacketPolicy.MatchCondition) : Decidable (match atom with
    | .destinationRange low high => source < low ∨ high < source
    | _ => False) := by cases atom <;> infer_instance
  infer_instance

lemma matching_destination_not_excluded {rule : PacketPolicy.PacketAclRule}
    {packet : PacketPolicy.Packet} {source : Nat}
    (matched : rule.toFilter.accepts packet = true)
    (destination : packet.destination = source)
    (excludes : ExcludesWireSource rule source) : False := by
  obtain ⟨atom, member, disjoint⟩ := excludes
  have holds := PacketPolicy.matching_condition matched member
  cases atom <;> simp only at disjoint <;> try contradiction
  simp only [PacketPolicy.MatchCondition.matchesPacket] at holds
  omega

def LocalDeny (c : DataPlaneForwarding.DataPlaneModel) : Prop :=
  ∀ input output, c.owner input = c.owner output →
    ∀ association ∈ c.egressPolicies input,
      c.outputDefaultPolicy output = .deny ∧
      ∀ rule ∈ c.outputRules output, rule.verdict = .allow →
        KernelResponses.SafeResponseRule rule ∨ ExcludesWireSource rule association.sender

theorem encrypted_error_cannot_leave_component
    (c : DataPlaneForwarding.DataPlaneModel) (checked : LocalDeny c)
    (state : TunnelForwardingState) (reply : PacketPolicy.Packet) (output : Nat)
    (encrypted : LocallyEncrypted c state)
    (sameOwner : c.owner output = c.owner state.iface)
    (returns : ∃ header, state.frame.body.visibleHeader = some header ∧ reply.destination = header.source)
    (protocol : KernelResponses.ResponseProtocol reply.protocol)
    (external : reply.egress ≠ "lo")
    (accepted : Filter.evaluate ((c.outputRules output).map PacketPolicy.PacketAclRule.toFilter)
      (c.outputDefaultPolicy output) reply = .allow) : False := by
  obtain ⟨input, owner, association, member, sa, previous, bound, frame⟩ := encrypted
  obtain ⟨fallback, checks⟩ := checked input output (owner.symm.trans sameOwner.symm) association member
  rw [fallback] at accepted
  obtain ⟨rule, inRules, matched, allows⟩ := Filter.allowed_has_matching_allow _ _ accepted
  obtain ⟨original, inOriginal, rfl⟩ := List.mem_map.mp inRules
  rcases checks original inOriginal allows with safe | destination
  · rcases safe with loopback | ⟨atom, inAtoms, excludes⟩
    · exact external (PacketPolicy.matching_condition matched loopback)
    · have holds := PacketPolicy.matching_condition matched inAtoms
      cases atom <;> simp only at excludes <;> try contradiction
      case protocol name =>
        exact excludes (holds ▸ protocol)
  · apply matching_destination_not_excluded matched _ destination
    obtain ⟨header, visible, returns⟩ := returns
    simp only [frame, EncapStack.visibleHeader, Option.some.injEq] at visible
    rw [← visible] at returns
    exact returns.trans bound.2.1

def TableDrivenDeny (devices : List DeviceData) : Prop :=
  ∀ device ∈ ({} : DeviceData) :: devices, ∀ association ∈ device.egressPolicies,
    device.outputDefaultPolicy = .deny ∧ ∀ rule ∈ device.outputRules, rule.verdict = .allow →
      KernelResponses.SafeResponseRule rule ∨ ExcludesWireSource rule association.sender

instance (devices : List DeviceData) : Decidable (TableDrivenDeny devices) := by
  unfold TableDrivenDeny
  infer_instance

theorem table_driven_deny_sound (devices : List DeviceData) (ifaces : List IfaceData)
    (routes : List FibRoute) (links switches : List (Nat × Nat))
    (checked : TableDrivenDeny devices) :
    LocalDeny (dataPlaneModelFromRecords devices ifaces routes links switches) := by
  intro input output owner association member
  change (ifaceAt ifaces input).owner = (ifaceAt ifaces output).owner at owner
  have result := checked (deviceAt devices (ifaceAt ifaces input).owner)
    (device_at_member_or_default devices _) association member
  change (deviceAt devices (ifaceAt ifaces output).owner).outputDefaultPolicy = .deny ∧
    ∀ rule ∈ (deviceAt devices (ifaceAt ifaces output).owner).outputRules,
      rule.verdict = .allow → KernelResponses.SafeResponseRule rule ∨
        ExcludesWireSource rule association.sender
  rw [← owner]
  exact result

def combinedConfig (data : GuardedResponseNetwork.Data) : KernelResponses.ReplyConfig TunnelForwardingState :=
  { GuardedResponseNetwork.responseConfig data with
    generates := fun state =>
      (GuardedResponseNetwork.responseConfig data).generates state ∨
        LocallyEncrypted data.config state }

lemma combined_reply_preserves_safe (data : GuardedResponseNetwork.Data)
    (conditions : PerHopEncapConditions data.config data.expectedEncapStack)
    (pairs : SourceResponseGuards.TableDrivenReplyChecks data.devices data.ifaces data.sourceGuards)
    (coverage : SourceResponseGuards.TableDrivenGuardCoverage data.ifaces data.sourceGuards)
    (defaults : ∀ guard ∈ data.sourceGuards,
      (deviceAt data.devices guard.1).outputDefaultPolicy = .deny)
    (encryptedChecks : LocalDeny data.config)
    (source : TunnelForwardingState) (header : PacketPolicy.Packet) (output : Nat)
    (valid : GuardedResponseNetwork.Safe data source)
    (enabled : (combinedConfig data).generates source)
    (protocol : KernelResponses.ResponseProtocol header.protocol)
    (selected : (combinedConfig data).selectedRoute source header output)
    (accepted : Filter.evaluate
      (((combinedConfig data).outputRules source output).map PacketPolicy.PacketAclRule.toFilter)
      ((combinedConfig data).outputDefaultPolicy source output)
      (KernelResponses.outputPacket (combinedConfig data) header output) = .allow)
    (external : (combinedConfig data).interfaceName output ≠ "lo") :
    GuardedResponseNetwork.Safe data ((combinedConfig data).emit source header output) := by
  rcases enabled with original | encrypted
  · exact GuardedResponseNetwork.reply_emission_preserves_safe data conditions pairs coverage
      defaults source header output valid original protocol selected accepted external
  · obtain ⟨⟨route, chosen, atSource, atOutput⟩, outputMember, _, returns⟩ := selected
    have owner := conditions.routeOwner route chosen.1
    rw [atSource, atOutput] at owner
    exact False.elim (encrypted_error_cannot_leave_component data.config encryptedChecks source
      (KernelResponses.outputPacket (combinedConfig data) header output) output encrypted owner
      returns protocol external accepted)

theorem combined_traces_preserve_stack (data : GuardedResponseNetwork.Data)
    (conditions : PerHopEncapConditions data.config data.expectedEncapStack)
    (pairs : SourceResponseGuards.TableDrivenReplyChecks data.devices data.ifaces data.sourceGuards)
    (coverage : SourceResponseGuards.TableDrivenGuardCoverage data.ifaces data.sourceGuards)
    (defaults : ∀ guard ∈ data.sourceGuards,
      (deviceAt data.devices guard.1).outputDefaultPolicy = .deny)
    (encryptedChecks : LocalDeny data.config)
    {before after : TunnelForwardingState} {actions : List (KernelResponses.ReplyAction TunnelForwardingAction)}
    (run : (KernelResponses.lts (GuardedResponseNetwork.network data) (combinedConfig data)).MTr
      (.network before) actions (.network after))
    (initial : GuardedResponseNetwork.Safe data before) :
    EncapStackConsistent (ipsecOnly data.config) data.expectedEncapStack after :=
  (KernelResponses.copied_response_traces_remain_safe
    (GuardedResponseNetwork.network data) (combinedConfig data)
    (GuardedResponseNetwork.Safe data)
    (GuardedResponseNetwork.network_preserves_safe data conditions)
    (combined_reply_preserves_safe data conditions pairs coverage defaults encryptedChecks)
    run initial).1

lemma encryption_step_is_local {c : DataPlaneForwarding.DataPlaneModel} {before after : TunnelForwardingState}
    (step : DeviceDatapath.Step (ipsecOnly c) before .encryptIPsec after) : LocallyEncrypted c after := by
  cases_datapath step
  case encryptIPsecDecision header policy sa stage seen permission =>
    exact ⟨_, rfl, policy, (matched_policy_is_configured permission.1).1, sa, _, permission.2.2, rfl⟩

lemma network_trace_in_response_system {S A : Type} (network : Cslib.LTS S A)
    (config : KernelResponses.ReplyConfig S) {before after : S} {actions : List A}
    (run : network.MTr before actions after) :
    (KernelResponses.lts network config).MTr (.network before)
      (actions.map KernelResponses.ReplyAction.network) (.network after) := by
  induction run with
  | refl => exact .refl
  | stepL first tail ih => exact .stepL (.network first) ih

end TDN.EncryptedResponseGuards
