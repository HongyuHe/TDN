import TDN.Models.UniformStackDeviceReplies
import TDN.Models.IpEnclaveForwarding

namespace TDN.UniformDomainResponses
open DataPlaneForwarding MultiProtocolForwarding LayeredFrame

def Uniform (c : DataPlaneForwarding.DataPlaneModel) (expectedEncapStack : Nat → List Nat)
    (allowed : Nat → Prop) (owner : Nat) : Prop :=
  UniformResponseRegions.Uniform c expectedEncapStack owner ∧
    ∀ input output, c.owner input = owner → c.owner output = owner →
      allowed input → allowed output

lemma processing_at_iface {c : DataPlaneForwarding.DataPlaneModel} {expectedEncapStack : Nat → List Nat}
    {allowed : Nat → Prop} {state : TunnelForwardingState}
    (uniform : Uniform c expectedEncapStack allowed (c.owner state.iface))
    (processing : EnclaveProcessing c expectedEncapStack allowed state) :
    state.frame.body.protectionLayers = expectedEncapStack state.iface ∧ allowed state.iface :=
  ⟨UniformResponseRegions.processing_stack_at_iface uniform.1 processing.1,
    uniform.2 state.ingressIface state.iface processing.1.2.2.symm rfl processing.2⟩

lemma clear_domain_at_iface {c : DataPlaneModel} {stack : Nat → List Nat} {allowed : Nat → Prop}
    {s : TunnelForwardingState} {header : PacketPolicy.Packet}
    (uniform : Uniform c stack allowed (c.owner s.iface))
    (valid : EnclaveInvariant c stack allowed s) (active : s.datapathStage ≠ .dropped)
    (plain : s.frame.body = .datagram header) : stack s.iface = [] ∧ allowed s.iface := by
  have clear : s.frame.body.protectionLayers = [] := by simp [plain, EncapStack.protectionLayers]
  have result := fun h : s.frame.body.protectionLayers = stack s.iface ∧ allowed s.iface =>
    And.intro (h.1.symm.trans clear) h.2
  have processing := fun h : EnclaveProcessing c stack allowed s => result (processing_at_iface uniform h)
  cases stage : s.datapathStage <;> simp only [EnclaveInvariant, stage] at valid
  all_goals
    first
    | exact result valid
    | exact result valid.1
    | exact processing valid.1
    | exact processing valid
    | exact processing ((valid.2 _ plain).1)
    | exact False.elim (active stage)

def responseConfig (c : DataPlaneForwarding.DataPlaneModel) (strict uniformOwners : List Nat) :
    KernelResponses.ReplyConfig TunnelForwardingState where
  generates state := state.datapathStage ≠ .dropped ∧
    (c.owner state.iface ∈ strict ∨ c.owner state.iface ∈ uniformOwners)
  selectedRoute state header iface :=
    (∃ route, SelectedFibRoute c.routes route header ∧ route.ingress = state.iface ∧ route.egress = iface) ∧
    c.canBypassIpsec iface header ∧ ∃ trigger, state.frame.body = .datagram trigger
  outputRules state _ := c.outputRules state.iface
  outputDefaultPolicy state _ := c.outputDefaultPolicy state.iface
  interfaceName := c.interfaceName
  emit := TunnelForwardingState.clearReply

lemma reply_preserves_domain (c : DataPlaneForwarding.DataPlaneModel) (expectedEncapStack : Nat → List Nat)
    (allowed : Nat → Prop) (strict uniformOwners : List Nat)
    (conditions : LocalDomainConditions c expectedEncapStack allowed)
    (guards : ∀ iface, c.owner iface ∈ strict →
      c.outputDefaultPolicy iface = .deny ∧ ∀ rule ∈ c.outputRules iface,
        rule.verdict = .allow → KernelResponses.SafeResponseRule rule)
    (uniform : ∀ owner ∈ uniformOwners, Uniform c expectedEncapStack allowed owner)
    (source : TunnelForwardingState) (header : PacketPolicy.Packet) (output : Nat)
    (valid : EnclaveInvariant c expectedEncapStack allowed source)
    (enabled : (responseConfig c strict uniformOwners).generates source)
    (protocol : KernelResponses.ResponseProtocol header.protocol)
    (selected : (responseConfig c strict uniformOwners).selectedRoute source header output)
    (accepted : Filter.evaluate
      (((responseConfig c strict uniformOwners).outputRules source output).map PacketPolicy.PacketAclRule.toFilter)
      ((responseConfig c strict uniformOwners).outputDefaultPolicy source output)
      (KernelResponses.outputPacket (responseConfig c strict uniformOwners) header output) = .allow)
    (external : (responseConfig c strict uniformOwners).interfaceName output ≠ "lo") :
    EnclaveInvariant c expectedEncapStack allowed ((responseConfig c strict uniformOwners).emit source header output) := by
  rcases enabled with ⟨active, strictMember | uniformMember⟩
  · obtain ⟨fallback, rules⟩ := guards source.iface strictMember
    change Filter.evaluate _ (c.outputDefaultPolicy source.iface) _ = .allow at accepted
    rw [fallback] at accepted
    exact False.elim (external (KernelResponses.accepted_response_is_loopback
      (c.outputRules source.iface) rules
      (KernelResponses.outputPacket (responseConfig c strict uniformOwners) header output)
      protocol accepted))
  · obtain ⟨⟨route, chosen, atSource, atOutput⟩, _, original, plain⟩ := selected
    have sameOwner := conditions.routeOwner route chosen.1
    rw [atSource, atOutput] at sameOwner
    have localUniform := uniform (c.owner source.iface) uniformMember
    have atIface := clear_domain_at_iface localUniform valid active plain
    exact ⟨atIface.1.symm.trans (localUniform.1.2 source.iface output rfl sameOwner),
      localUniform.2 source.iface output rfl sameOwner atIface.2⟩

def TableDrivenUniform (devices : List DeviceData) (ifaces : List IfaceData)
    (allowed : IfaceData → Bool) (owners : List Nat) : Prop :=
  UniformResponseRegions.TableDrivenUniform devices ifaces owners ∧
    ∀ input ∈ ({} : IfaceData) :: ifaces, input.owner ∈ owners →
      ∀ output ∈ ({} : IfaceData) :: ifaces, input.owner = output.owner →
        allowed input = true → allowed output = true

instance (devices : List DeviceData) (ifaces : List IfaceData)
    (allowed : IfaceData → Bool) (owners : List Nat) :
    Decidable (TableDrivenUniform devices ifaces allowed owners) := by
  unfold TableDrivenUniform
  infer_instance

theorem table_driven_uniform_sound (devices : List DeviceData) (ifaces : List IfaceData)
    (routes : List FibRoute) (links switches : List (Nat × Nat))
    (allowed : IfaceData → Bool) (owners : List Nat)
    (checked : TableDrivenUniform devices ifaces allowed owners) (owner : Nat) (member : owner ∈ owners) :
    Uniform (dataPlaneModelFromRecords devices ifaces routes links switches) (expectedEncapStackFromRecords ifaces)
      (fun iface => allowed (ifaceAt ifaces iface) = true) owner := by
  refine ⟨UniformResponseRegions.table_driven_uniform_sound devices ifaces routes links switches
    owners checked.1 owner member, ?_⟩
  intro input output atInput atOutput permitted
  apply checked.2 (ifaceAt ifaces input) (iface_at_member_or_default ifaces input)
    (by change (ifaceAt ifaces input).owner = owner at atInput; rw [atInput]; exact member)
    (ifaceAt ifaces output) (iface_at_member_or_default ifaces output)
    (atInput.trans atOutput.symm) permitted

end TDN.UniformDomainResponses
