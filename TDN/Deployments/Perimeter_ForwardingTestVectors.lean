import TDN.Deployments.Perimeter_EncapsulationTestVectors

namespace TDN.Deployments.Perimeter_ForwardingTestVectors
open Compliance Requirements Requirements.Msc MultiProtocolForwarding OuterToGray_DeviceModel Perimeter_EncapsulationTestVectors

def ForwardHookChecks (sample : ForwardCase) (records : Records)
    (net : MscNetwork) (direction : Direction) : Prop :=
  sample.interface ∈ records.interfaces ∧ sample.interface.HookApplies .forward direction ∧
    sample.route.ingress = sample.entryIface ∧
    DataPlaneForwarding.SelectedFibRoute records.routes sample.route sample.header ∧
    1 < sample.header.hopLimit ∧ sample.header.hopLimit ≤ 255 ∧
    net.ContextLocation records.inventory sample.interface direction (sample.context records) ∧
    (sample.context records).raw.PreHookValid (sample.packet records) .forward

instance (sample : ForwardCase) (records : Records) (net : MscNetwork) (direction : Direction) :
    Decidable (ForwardHookChecks sample records net direction) := by
  cases direction <;>
    unfold ForwardHookChecks Interface.HookApplies HookDirection MscNetwork.ContextLocation <;>
    dsimp only [ForwardCase.context] <;> infer_instance

theorem checked_forward_context_is_supported (sample : ForwardCase) (records : Records)
    (net : MscNetwork) (present : net.processing = records.inventory)
    (interfaces : net.interfaces = records.interfaces) (direction : Direction)
    (checks : ForwardHookChecks sample records net direction) :
    net.SupportedAt sample.interface direction (sample.context records)
      (net.Observe (sample.packet records)) := by
  obtain ⟨member, applies, entry, selected, ttl, bounded, location, raw⟩ := checks
  have received : DeviceDatapath.Step records.configuration sample.entry .receive sample.entered :=
    .receive (DeviceDatapath.mem_receive rfl rfl "new" (List.Mem.head _))
  have routed : DeviceDatapath.Step records.configuration sample.entered .route (sample.routed records) :=
    .routing (IpRouting.mem_transit sample.route rfl rfl ⟨selected, entry⟩ ttl)
  refine ⟨records.inventory, present, interfaces.symm ▸ member, applies, ?_, location, raw, rfl,
    fresh_observed_packet_is_supported net _ rfl⟩
  refine ⟨rfl, sample.entered, sample.route, Or.inl received, ?_, routed, rfl, rfl, ?_, entry, rfl⟩
  · intro incoming visible
    have same : incoming = sample.header := Option.some.inj visible.symm
    subst incoming
    exact ttl
  · exact (selected_route_depends_on_destination records.routes sample.route sample.header
      (sample.context records).header rfl).mp selected

theorem checked_forward_context_is_accepted (sample : ForwardCase) (records : Records)
    (net : MscNetwork) (present : net.processing = records.inventory)
    (interfaces : net.interfaces = records.interfaces) (policies : net.policies = records.projectedPolicies)
    (unique : InterfaceIDsUnique records.interfaces) (direction : Direction)
    (checks : ForwardHookChecks sample records net direction)
    (permits : ∀ policy ∈ net.policies, policy.interface = sample.interface.id →
      policy.direction = direction → policy.hook = .forward →
        policy.PermitsTraffic (net.Observe (sample.packet records))) :
    net.PermitsAtHook sample.interface.id direction .forward (net.Observe (sample.packet records)) := by
  have supported := checked_forward_context_is_supported sample records net present interfaces direction checks
  refine ⟨fresh_observed_packet_is_supported net _ rfl,
    eligible_routed_packet_has_hook_context net sample.interface direction _ _ supported, ?_⟩
  have registered := hook_context_registers_interface net
    (eligible_routed_packet_has_hook_context net _ _ _ _ supported)
  rw [present] at registered
  obtain ⟨policy, member, name, policyDirection, hook, only⟩ :=
    device_policies_cover_hooks records.inventory records.interfaces records.ifaceIndex unique
      sample.interface checks.1 registered direction .forward checks.2.1
  rw [policies]
  rw [policies] at permits
  exact ⟨policy, member, name, policyDirection, hook, only,
    permits policy member name policyDirection hook⟩

theorem checked_forward_hook_is_denied (net : MscNetwork) (interface : String)
    (direction : Direction) (traffic : Traffic)
    (denied : ∀ policy ∈ net.policies, policy.interface = interface →
      policy.direction = direction → policy.hook = .forward →
        Filter.evaluate (policy.rules.map PacketPolicy.PacketAclRule.toFilter)
          policy.defaultVerdict traffic.packet = .deny) :
    ¬ net.PermitsAtHook interface direction .forward traffic := by
  rintro ⟨_, _, policy, member, name, policyDirection, hook, _, accepted⟩
  change Filter.evaluate (policy.rules.map PacketPolicy.PacketAclRule.toFilter)
    policy.defaultVerdict traffic.packet = .allow at accepted
  rw [denied policy member name policyDirection hook] at accepted
  cases accepted

end TDN.Deployments.Perimeter_ForwardingTestVectors
