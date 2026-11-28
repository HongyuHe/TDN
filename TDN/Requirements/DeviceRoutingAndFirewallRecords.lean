import TDN.Requirements.BuildDevicePipelineInventory

namespace TDN.Requirements
open Compliance

def InterfaceIDsUnique (interfaces : List Interface) : Prop :=
  ∀ first ∈ interfaces, ∀ second ∈ interfaces, first.id = second.id → first = second

instance (interfaces : List Interface) : Decidable (InterfaceIDsUnique interfaces) := by
  unfold InterfaceIDsUnique
  infer_instance

lemma device_policy_has_interface (inventory : PacketProcessing.Inventory) (interface : Interface)
    (iface : Nat) (policy : InterfacePolicy) (member : policy ∈ nativePoliciesAt inventory interface iface) :
    policy.interface = interface.id := by
  unfold nativePoliciesAt at member
  split at member
  · simp only [List.mem_cons, List.not_mem_nil, or_false] at member
    rcases member with rfl | rfl | rfl | rfl <;> rfl
  · simp at member

lemma device_policy_keys_unique (inventory : PacketProcessing.Inventory) (interface : Interface)
    (iface : Nat) (first second : InterfacePolicy)
    (firstMember : first ∈ nativePoliciesAt inventory interface iface)
    (secondMember : second ∈ nativePoliciesAt inventory interface iface)
    (direction : first.direction = second.direction) (hook : first.hook = second.hook) :
    first = second := by
  by_cases registered : interface.address.isSome = true ∧ iface ∈ inventory.ifaces ∧
      inventory.ifaceName iface = interface.id
  · simp only [nativePoliciesAt, if_pos registered, List.mem_cons, List.not_mem_nil, or_false]
      at firstMember secondMember
    rcases firstMember with rfl | rfl | rfl | rfl <;>
      rcases secondMember with rfl | rfl | rfl | rfl <;> simp_all
  · simp [nativePoliciesAt, registered] at firstMember

lemma device_policies_cover_hooks (inventory : PacketProcessing.Inventory)
    (interfaces : List Interface) (ifaceOf : Interface → Nat)
    (unique : InterfaceIDsUnique interfaces) (interface : Interface) (member : interface ∈ interfaces)
    (registered : ifaceOf interface ∈ inventory.ifaces ∧ inventory.ifaceName (ifaceOf interface) = interface.id)
    (direction : Direction) (hook : PacketProcessing.Hook)
    (applies : interface.HookApplies hook direction) :
    ∃ policy ∈ nativePolicies inventory interfaces ifaceOf,
      policy.interface = interface.id ∧ policy.direction = direction ∧ policy.hook = hook ∧
        ∀ other ∈ nativePolicies inventory interfaces ifaceOf, other.interface = interface.id →
          other.direction = direction → other.hook = hook → other = policy := by
  have selectedPolicy : ∃ policy ∈ nativePoliciesAt inventory interface (ifaceOf interface),
      policy.direction = direction ∧ policy.hook = hook := by
    obtain ⟨allowed, notLink, addressed⟩ := applies
    obtain ⟨present, name⟩ := registered
    cases hook <;> cases direction <;>
      simp_all [HookDirection, nativePoliciesAt]
  obtain ⟨policy, policyMember, policyDirection, policyHook⟩ := selectedPolicy
  refine ⟨policy, List.mem_flatMap.mpr ⟨interface, member, policyMember⟩,
    device_policy_has_interface inventory interface _ policy policyMember, policyDirection, policyHook, ?_⟩
  intro other otherMember name directionEq hookEq
  obtain ⟨owner, ownerMember, ownerPolicy⟩ := List.mem_flatMap.mp otherMember
  have ownerName := device_policy_has_interface inventory owner _ other ownerPolicy
  have ownerEq := unique owner ownerMember interface member (ownerName.symm.trans name)
  subst owner
  exact device_policy_keys_unique inventory interface _ other policy ownerPolicy policyMember
    (directionEq.trans policyDirection.symm) (hookEq.trans policyHook.symm)

lemma hook_context_registers_interface (net : MscNetwork) {name direction hook packet}
    (context : net.HookContext name direction hook packet) :
    net.processing.ifaceIndex name ∈ net.processing.ifaces ∧
      net.processing.ifaceName (net.processing.ifaceIndex name) = name := by
  obtain ⟨inv, rfl, i, member, bound, _⟩ := context
  exact net.processing.ifaceIndex_valid name ⟨i, member, bound⟩

theorem device_policies_have_checked_indices (net : MscNetwork)
    (unique : InterfaceIDsUnique net.interfaces) (coherent : net.snapshot.ProcessingWellFormed) : policyIndicesChecked net = true := by
  apply decide_eq_true
  intro interface member direction _ hook _ applies
  exact device_policies_cover_hooks net.processing net.interfaces (fun i => net.processing.ifaceIndex i.id)
    unique interface member (net.processing.ifaceIndex_valid interface.id (by
      obtain ⟨i, hi, name, _⟩ := coherent.ifaceIndices interface.inventory (net.interface_mem_snapshot member)
      exact ⟨i, hi, name⟩)) direction hook applies

def PolicyNativeProjection (inventory : PacketProcessing.Inventory)
    (policy : InterfacePolicy) (iface : Nat) : Prop :=
  match policy.hook with
  | .input =>
      policy.rules = inventory.configuration.ip.inputRules iface ∧
      policy.defaultVerdict = inventory.configuration.ip.inputDefaultPolicy iface
  | .output =>
      policy.rules = inventory.configuration.ip.outputRules iface ∧
      policy.defaultVerdict = inventory.configuration.ip.outputDefaultPolicy iface
  | .forward =>
      policy.rules = inventory.configuration.ip.forwardRules iface ∧
      policy.defaultVerdict = inventory.configuration.ip.forwardDefaultPolicy iface
  | .link => False

lemma device_policy_projects_raw_program (inventory : PacketProcessing.Inventory) (interface : Interface)
    (iface : Nat) (policy : InterfacePolicy) (member : policy ∈ nativePoliciesAt inventory interface iface) :
    interface.HookApplies policy.hook policy.direction ∧ PolicyNativeProjection inventory policy iface := by
  unfold nativePoliciesAt at member
  split at member
  next addressed =>
    simp only [List.mem_cons, List.not_mem_nil, or_false] at member
    rcases member with rfl | rfl | rfl | rfl <;>
      simp [Interface.HookApplies, HookDirection, PolicyNativeProjection, addressed.1]
  next => simp_all

def ProcessingStructuralChecks (net : MscNetwork) (inventory : PacketProcessing.Inventory) : Prop :=
  (∀ endpoint ∈ inventory.mkaPeers,
    endpoint.sourceIface ∈ inventory.ifaces ∧ endpoint.destinationIface ∈ inventory.ifaces ∧
    (∃ mac ∈ inventory.configuration.macsecPorts, mac.commonPort = endpoint.sourceIface) ∧
    (∃ mac ∈ inventory.configuration.macsecPorts, mac.commonPort = endpoint.destinationIface) ∧
    ∃ interface ∈ net.interfaces, interface.id = inventory.ifaceName endpoint.sourceIface ∧
      interface.macAddress = some (endpoint.actorSCI / 65536)) ∧
  (∀ tunnel ∈ net.tunnels, tunnel.protocol = .macsec →
    ∃ endpoint ∈ inventory.mkaPeers, endpoint.tunnel = tunnel.id ∧
      inventory.componentName (inventory.configuration.ip.owner endpoint.sourceIface) = tunnel.sender ∧
      inventory.componentName (inventory.configuration.ip.owner endpoint.destinationIface) = tunnel.receiver) ∧
  (∀ iface ∈ inventory.ifaces, ∃ interface ∈ net.interfaces,
    interface.id = inventory.ifaceName iface ∧
    interface.device = inventory.componentName (inventory.configuration.ip.owner iface)) ∧
  (∀ interface ∈ net.interfaces, ∃ iface ∈ inventory.ifaces,
    inventory.ifaceName iface = interface.id ∧
    inventory.componentName (inventory.configuration.ip.owner iface) = interface.device) ∧
  (∀ first ∈ inventory.ifaces, ∀ second ∈ inventory.ifaces,
    inventory.ifaceName first = inventory.ifaceName second → first = second) ∧
  (∀ interface ∈ net.interfaces, InterfaceMtuCheck interface) ∧
  (∀ iface ∈ inventory.ifaces, ∀ policy ∈ inventory.configuration.ip.egressPolicies iface,
    ∃ size ∈ inventory.ipsecSizes, size.iface = iface ∧ size.policy = policy) ∧
  (∀ size ∈ inventory.ipsecSizes, size.Valid ∧ size.iface ∈ inventory.ifaces ∧
    size.policy ∈ inventory.configuration.ip.egressPolicies size.iface) ∧
  (∀ route ∈ inventory.configuration.ip.routes,
    route.ingress ∈ inventory.ifaces ∧ route.egress ∈ inventory.ifaces ∧
    inventory.configuration.ip.owner route.ingress = inventory.configuration.ip.owner route.egress)

instance (net : MscNetwork) (inventory : PacketProcessing.Inventory) :
    Decidable (ProcessingStructuralChecks net inventory) := by
  unfold ProcessingStructuralChecks
  infer_instance

theorem device_policy_inventory_checks_from_structure (net : MscNetwork)
    (inventory : PacketProcessing.Inventory)
    (structureChecked : ProcessingStructuralChecks net inventory)
    (ifaces : ∀ interface ∈ net.interfaces, inventory.ifaceIndex interface.id ∈ inventory.ifaces ∧
      inventory.ifaceName (inventory.ifaceIndex interface.id) = interface.id)
    (matchConditions : ∀ iface ∈ inventory.ifaces, DeviceProgramAtoms inventory iface)
    (programs : ∀ first second,
      inventory.configuration.ip.owner first = inventory.configuration.ip.owner second →
      inventory.configuration.ip.forwardRules first = inventory.configuration.ip.forwardRules second ∧
      inventory.configuration.ip.forwardDefaultPolicy first = inventory.configuration.ip.forwardDefaultPolicy second) :
    processingInventoryChecked net inventory = true := by
  apply decide_eq_true
  obtain ⟨mka, macsec, ifaceBindings, interfaceBindings, names, mtus, sizesCover, sizes, routes⟩ := structureChecked
  exact ⟨mka, macsec, ifaceBindings, interfaceBindings, names, mtus, sizesCover, sizes, routes,
    fun first _ second _ owner => programs first second owner,
    fun interface member _ => matchConditions _ (ifaces interface member).1⟩

end TDN.Requirements
