import TDN.Models.BlockRepliesToLocalCiphertext

namespace TDN.UniformResponseRegions
open DataPlaneForwarding MultiProtocolForwarding LayeredFrame

def Uniform (c : DataPlaneForwarding.DataPlaneModel) (expectedEncapStack : Nat → List Nat) (owner : Nat) : Prop :=
  (∀ input, c.owner input = owner → c.ingressPolicies input = []) ∧
  ∀ input output, c.owner input = owner → c.owner output = owner →
    expectedEncapStack input = expectedEncapStack output

lemma processing_stack_at_iface {c : DataPlaneForwarding.DataPlaneModel} {expectedEncapStack : Nat → List Nat}
    {state : TunnelForwardingState}
    (uniform : Uniform c expectedEncapStack (c.owner state.iface))
    (processing : Processing (ipsecOnly c) expectedEncapStack state) :
    state.frame.body.protectionLayers = expectedEncapStack state.iface := by
  have emptyInbound := uniform.1 state.ingressIface processing.2.2.symm
  have empty : state.authenticatedInboundPolicies = [] := by
    rcases processing.2.1 with empty | ⟨a, member, rest⟩
    · exact empty
    · change a ∈ c.ingressPolicies state.ingressIface at member
      rw [emptyInbound] at member
      contradiction
  have stack := processing.1
  simp only [encapStackAfterIngress, empty, ite_true] at stack
  exact stack.trans (uniform.2 state.ingressIface state.iface processing.2.2.symm rfl)

theorem clear_packet_on_uniform_device {c : DataPlaneModel} {stack : Nat → List Nat}
    {s : TunnelForwardingState} {header : PacketPolicy.Packet}
    (uniform : Uniform c stack (c.owner s.iface))
    (valid : EncapStackConsistent (ipsecOnly c) stack s) (active : s.datapathStage ≠ .dropped)
    (plain : s.frame.body = .datagram header) : stack s.iface = [] := by
  have clear : s.frame.body.protectionLayers = [] := by simp [plain, EncapStack.protectionLayers]
  have processing := fun h : Processing (ipsecOnly c) stack s => (processing_stack_at_iface uniform h).symm.trans clear
  obtain ⟨_, valid⟩ := valid
  cases stage : s.datapathStage <;> simp only [stage] at valid
  all_goals
    first
    | exact valid.symm.trans clear
    | exact valid.1.symm.trans clear
    | exact processing (valid.2 _ plain)
    | exact False.elim (active stage)
    | obtain ⟨_, _, h⟩ := valid
      first | exact processing h.1 | exact processing h

def TableDrivenUniform (devices : List DeviceData) (ifaces : List IfaceData) (owners : List Nat) : Prop :=
  ∀ entry ∈ ({} : IfaceData) :: ifaces, entry.owner ∈ owners →
    (deviceAt devices entry.owner).ingressPolicies = [] ∧
    ∀ output ∈ ({} : IfaceData) :: ifaces, output.owner = entry.owner → entry.stack = output.stack

instance (devices : List DeviceData) (ifaces : List IfaceData) (owners : List Nat) :
    Decidable (TableDrivenUniform devices ifaces owners) := by
  unfold TableDrivenUniform
  infer_instance

theorem table_driven_uniform_sound (devices : List DeviceData) (ifaces : List IfaceData)
    (routes : List FibRoute) (links switches : List (Nat × Nat)) (owners : List Nat)
    (checked : TableDrivenUniform devices ifaces owners) (owner : Nat) (member : owner ∈ owners) :
    Uniform (dataPlaneModelFromRecords devices ifaces routes links switches) (expectedEncapStackFromRecords ifaces) owner := by
  constructor
  · intro input same
    exact (checked (ifaceAt ifaces input) (iface_at_member_or_default ifaces input)
      (by change (ifaceAt ifaces input).owner = owner at same; rw [same]; exact member)).1
  · intro input output first second
    exact (checked (ifaceAt ifaces input) (iface_at_member_or_default ifaces input)
      (by change (ifaceAt ifaces input).owner = owner at first; rw [first]; exact member)).2 (ifaceAt ifaces output) (iface_at_member_or_default ifaces output)
        (second.trans first.symm)

def responseConfig (data : GuardedResponseNetwork.Data) (owners : List Nat) :
    KernelResponses.ReplyConfig TunnelForwardingState :=
  { EncryptedResponseGuards.combinedConfig data with
    generates := fun state =>
      (EncryptedResponseGuards.combinedConfig data).generates state ∨
        state.datapathStage ≠ .dropped ∧ data.config.owner state.iface ∈ owners ∧
        ∃ header, state.frame.body = .datagram header }

lemma reply_preserves_safe (data : GuardedResponseNetwork.Data) (owners : List Nat)
    (conditions : PerHopEncapConditions data.config data.expectedEncapStack)
    (pairs : SourceResponseGuards.TableDrivenReplyChecks data.devices data.ifaces data.sourceGuards)
    (coverage : SourceResponseGuards.TableDrivenGuardCoverage data.ifaces data.sourceGuards)
    (defaults : ∀ guard ∈ data.sourceGuards,
      (deviceAt data.devices guard.1).outputDefaultPolicy = .deny)
    (encryptedChecks : EncryptedResponseGuards.LocalDeny data.config)
    (uniformChecks : TableDrivenUniform data.devices data.ifaces owners)
    (source : TunnelForwardingState) (header : PacketPolicy.Packet) (output : Nat)
    (valid : GuardedResponseNetwork.Safe data source)
    (enabled : (responseConfig data owners).generates source)
    (protocol : KernelResponses.ResponseProtocol header.protocol)
    (selected : (responseConfig data owners).selectedRoute source header output)
    (accepted : Filter.evaluate
      (((responseConfig data owners).outputRules source output).map PacketPolicy.PacketAclRule.toFilter)
      ((responseConfig data owners).outputDefaultPolicy source output)
      (KernelResponses.outputPacket (responseConfig data owners) header output) = .allow)
    (external : (responseConfig data owners).interfaceName output ≠ "lo") :
    GuardedResponseNetwork.Safe data ((responseConfig data owners).emit source header output) := by
  rcases enabled with prior | ⟨active, member, original, plain⟩
  · exact EncryptedResponseGuards.combined_reply_preserves_safe data conditions pairs coverage
      defaults encryptedChecks source header output valid prior protocol selected accepted external
  · obtain ⟨⟨route, chosen, atSource, atOutput⟩, outputMember, _, returns⟩ := selected
    have uniform := table_driven_uniform_sound data.devices data.ifaces data.routes data.links data.switches
      owners uniformChecks (data.config.owner source.iface) member
    have owner := conditions.routeOwner route chosen.1
    rw [atSource, atOutput] at owner
    have stack := clear_packet_on_uniform_device uniform valid.1 active plain
    have outputClear := (uniform.2 source.iface output rfl owner).symm.trans stack
    exact ⟨⟨trivial, outputClear.symm⟩, trivial, by simp [GuardedResponseNetwork.RequiresIpsecPolicyMatch,
      responseConfig, EncryptedResponseGuards.combinedConfig, GuardedResponseNetwork.responseConfig,
      TunnelForwardingState.clearReply, GuardedResponseNetwork.ActivePhase, EncapStack.visibleHeader]⟩

theorem all_component_response_traces_preserve_stack
    (data : GuardedResponseNetwork.Data) (owners : List Nat)
    (conditions : PerHopEncapConditions data.config data.expectedEncapStack)
    (pairs : SourceResponseGuards.TableDrivenReplyChecks data.devices data.ifaces data.sourceGuards)
    (coverage : SourceResponseGuards.TableDrivenGuardCoverage data.ifaces data.sourceGuards)
    (defaults : ∀ guard ∈ data.sourceGuards,
      (deviceAt data.devices guard.1).outputDefaultPolicy = .deny)
    (encryptedChecks : EncryptedResponseGuards.LocalDeny data.config)
    (uniformChecks : TableDrivenUniform data.devices data.ifaces owners)
    {before after : TunnelForwardingState} {actions : List (KernelResponses.ReplyAction TunnelForwardingAction)}
    (run : (KernelResponses.lts (GuardedResponseNetwork.network data)
      (responseConfig data owners)).MTr (.network before) actions (.network after))
    (initial : GuardedResponseNetwork.Safe data before) :
    EncapStackConsistent (ipsecOnly data.config) data.expectedEncapStack after :=
  (KernelResponses.copied_response_traces_remain_safe
    (GuardedResponseNetwork.network data) (responseConfig data owners)
    (GuardedResponseNetwork.Safe data)
    (GuardedResponseNetwork.network_preserves_safe data conditions)
    (reply_preserves_safe data owners conditions pairs coverage defaults encryptedChecks uniformChecks)
    run initial).1

end TDN.UniformResponseRegions
