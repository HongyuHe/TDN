import TDN.Models.PerHopForwardingChecks
import TDN.Models.Datapath.InterfaceTables

namespace TDN.DataPlaneForwarding

def expectedEncapStackFromRecords (ifaces : List IfaceData) (p : Nat) : List Nat :=
  (ifaceAt ifaces p).stack

lemma iface_at_member_or_default (ifaces : List IfaceData) (n : Nat) :
    ifaceAt ifaces n ∈ ({} : IfaceData) :: ifaces := by
  unfold ifaceAt
  cases h : ifaces[n]? with
  | none => simp
  | some p =>
    simp only [Option.getD_some, List.mem_cons]
    exact Or.inr (List.mem_of_getElem? h)

def possibleAuthentications (device : DeviceData) (iface : IfaceData) : List (List Nat) :=
  [] :: (device.ingressPolicies.filter fun a => iface.stack.head? == some a.tag).map (fun a => [a.id])

lemma valid_authentication_in_finite_list (devices : List DeviceData) (ifaces : List IfaceData)
    (routes : List FibRoute) (links switches : List (Nat × Nat)) (entry : Nat)
    (authenticated : List Nat)
    (valid : LocalAuthentication (dataPlaneModelFromRecords devices ifaces routes links switches)
      (expectedEncapStackFromRecords ifaces) entry authenticated) :
    authenticated ∈ possibleAuthentications (deviceAt devices (ifaceAt ifaces entry).owner)
      (ifaceAt ifaces entry) := by
  rcases valid with empty | ⟨association, member, same, rest, shape⟩
  · simp [possibleAuthentications, empty]
  · apply List.mem_cons_of_mem
    apply List.mem_map.mpr
    refine ⟨association, List.mem_filter.mpr ⟨member, ?_⟩, same.symm⟩
    change (ifaceAt ifaces entry).stack = association.tag :: rest at shape
    simp [shape]

def RecordRuleCheck (entry output : IfaceData) (device : DeviceData)
    (authenticated : List Nat) (rule : PacketPolicy.PacketAclRule) : Prop :=
  ¬ IfaceCompatible rule entry.name output.name ∨
  ImpossibleAuthentication rule authenticated ∨
  ((HasOutboundGuard rule ∨
      (if authenticated = [] then entry.stack else entry.stack.tail) = output.stack) ∧
    ∀ association ∈ device.egressPolicies, ExcludesSelector rule association ∨
      association.tag :: (if authenticated = [] then entry.stack else entry.stack.tail) = output.stack)

instance (i o : IfaceData) (d : DeviceData) (a : List Nat) (r : PacketPolicy.PacketAclRule) :
    Decidable (RecordRuleCheck i o d a r) := by unfold RecordRuleCheck; infer_instance

def TableDrivenForwardChecks (devices : List DeviceData) (ifaces : List IfaceData) : Prop :=
  ∀ entry ∈ ({} : IfaceData) :: ifaces, ∀ output ∈ ({} : IfaceData) :: ifaces,
    output.owner = entry.owner →
    ∀ auth ∈ possibleAuthentications (deviceAt devices entry.owner) entry,
    ∀ rule ∈ (deviceAt devices output.owner).forwardRules, rule.verdict = .allow →
      RecordRuleCheck entry output (deviceAt devices output.owner) auth rule

instance (devices : List DeviceData) (ifaces : List IfaceData) :
    Decidable (TableDrivenForwardChecks devices ifaces) := by unfold TableDrivenForwardChecks; infer_instance

theorem table_driven_forward_checks_sound (devices : List DeviceData) (ifaces : List IfaceData)
    (routes : List FibRoute) (links switches : List (Nat × Nat))
    (checked : TableDrivenForwardChecks devices ifaces)
    (denying : ∀ p, (dataPlaneModelFromRecords devices ifaces routes links switches).forwardDefaultPolicy p = .deny)
    (iface : Nat) (frame : IngressPacket) (authenticated : List Nat)
    (ingress : frame.packet.ingress =
      (dataPlaneModelFromRecords devices ifaces routes links switches).interfaceName frame.ingressIface)
    (valid : LocalAuthentication (dataPlaneModelFromRecords devices ifaces routes links switches)
      (expectedEncapStackFromRecords ifaces) frame.ingressIface authenticated)
    (owner : (dataPlaneModelFromRecords devices ifaces routes links switches).owner iface =
      (dataPlaneModelFromRecords devices ifaces routes links switches).owner frame.ingressIface)
    (accepted : TDN.PacketPolicy.AclAllows
      ((dataPlaneModelFromRecords devices ifaces routes links switches).forwardRules iface)
      ((dataPlaneModelFromRecords devices ifaces routes links switches).forwardDefaultPolicy iface)
      (policyPacket (dataPlaneModelFromRecords devices ifaces routes links switches) iface frame authenticated)) :
    (lookupSpdPolicies ((dataPlaneModelFromRecords devices ifaces routes links switches).egressPolicies iface)
      frame.packet = [] →
      encapStackAfterIngress (expectedEncapStackFromRecords ifaces) frame.ingressIface authenticated = expectedEncapStackFromRecords ifaces iface) ∧
    (∀ association ∈ lookupSpdPolicies
      ((dataPlaneModelFromRecords devices ifaces routes links switches).egressPolicies iface) frame.packet,
      association.tag :: encapStackAfterIngress (expectedEncapStackFromRecords ifaces) frame.ingressIface authenticated =
        expectedEncapStackFromRecords ifaces iface) := by
  rw [denying] at accepted
  apply checked_hook_stack_effect _ _ _ _ _ _ ingress _ accepted
  intro rule member allow
  exact checked (ifaceAt ifaces frame.ingressIface)
    (iface_at_member_or_default ifaces frame.ingressIface) (ifaceAt ifaces iface)
    (iface_at_member_or_default ifaces iface) owner authenticated
    (valid_authentication_in_finite_list devices ifaces routes links switches
      frame.ingressIface authenticated valid) rule member allow

def TableDrivenOutputChecks (devices : List DeviceData) (ifaces : List IfaceData) : Prop :=
  ∀ entry ∈ ({} : IfaceData) :: ifaces, ∀ output ∈ ({} : IfaceData) :: ifaces,
    entry.canOriginateTraffic = true → output.owner = entry.owner →
    entry.stack = output.stack ∧ (deviceAt devices output.owner).egressPolicies = []

instance (devices : List DeviceData) (ifaces : List IfaceData) :
    Decidable (TableDrivenOutputChecks devices ifaces) := by unfold TableDrivenOutputChecks; infer_instance

theorem table_driven_output_checks_sound (devices : List DeviceData) (ifaces : List IfaceData)
    (routes : List FibRoute) (links switches : List (Nat × Nat))
    (checked : TableDrivenOutputChecks devices ifaces)
    (iface : Nat) (frame : IngressPacket)
    (origin : (dataPlaneModelFromRecords devices ifaces routes links switches).canOriginateTraffic frame.ingressIface)
    (owner : (dataPlaneModelFromRecords devices ifaces routes links switches).owner iface =
      (dataPlaneModelFromRecords devices ifaces routes links switches).owner frame.ingressIface) :
    (lookupSpdPolicies ((dataPlaneModelFromRecords devices ifaces routes links switches).egressPolicies iface)
      frame.packet = [] →
      encapStackAfterIngress (expectedEncapStackFromRecords ifaces) frame.ingressIface [] = expectedEncapStackFromRecords ifaces iface) ∧
    (∀ association ∈ lookupSpdPolicies
      ((dataPlaneModelFromRecords devices ifaces routes links switches).egressPolicies iface) frame.packet,
      association.tag :: encapStackAfterIngress (expectedEncapStackFromRecords ifaces) frame.ingressIface [] =
        expectedEncapStackFromRecords ifaces iface) := by
  obtain ⟨same, empty⟩ := checked (ifaceAt ifaces frame.ingressIface)
    (iface_at_member_or_default ifaces frame.ingressIface) (ifaceAt ifaces iface)
    (iface_at_member_or_default ifaces iface) origin owner
  constructor
  · intro _
    exact same
  · intro association selected
    have configured := (matched_policy_is_configured selected).1
    change association ∈ (deviceAt devices (ifaceAt ifaces iface).owner).egressPolicies at configured
    simp [empty] at configured

def TableDrivenOuterRoutes (devices : List DeviceData) (ifaces : List IfaceData)
    (routes : List FibRoute) : Prop :=
  ∀ route ∈ routes, ∀ association ∈ (deviceAt devices (ifaceAt ifaces route.ingress).owner).egressPolicies,
    (ifaceAt ifaces route.ingress).stack.head? = some association.tag →
    route.destPrefixLow ≤ association.receiver → association.receiver ≤ route.destPrefixHigh →
      (ifaceAt ifaces route.ingress).stack = (ifaceAt ifaces route.egress).stack

instance (devices : List DeviceData) (ifaces : List IfaceData) (routes : List FibRoute) :
    Decidable (TableDrivenOuterRoutes devices ifaces routes) := by unfold TableDrivenOuterRoutes; infer_instance

theorem table_driven_outer_routes_sound (devices : List DeviceData) (ifaces : List IfaceData)
    (routes : List FibRoute) (links switches : List (Nat × Nat))
    (checked : TableDrivenOuterRoutes devices ifaces routes)
    (iface : Nat) (association : IpsecPolicy)
    (member : association ∈ (dataPlaneModelFromRecords devices ifaces routes links switches).egressPolicies iface)
    (head : (expectedEncapStackFromRecords ifaces iface).head? = some association.tag)
    (header : PacketPolicy.Packet) (destination : header.destination = association.receiver) (route : FibRoute)
    (chosen : SelectedFibRoute routes route header)
    (atIface : route.ingress = iface) :
    expectedEncapStackFromRecords ifaces iface = expectedEncapStackFromRecords ifaces route.egress := by
  have matching : route.destPrefixLow ≤ association.receiver ∧ association.receiver ≤ route.destPrefixHigh := destination ▸ chosen.2.1
  have localCheck := checked route chosen.1
  rw [atIface] at localCheck
  exact localCheck association member head matching.1 matching.2

lemma device_at_member_or_default (devices : List DeviceData) (n : Nat) :
    deviceAt devices n ∈ ({} : DeviceData) :: devices := by
  unfold deviceAt
  cases h : devices[n]? with
  | none => simp
  | some d =>
    simp only [Option.getD_some, List.mem_cons]
    exact Or.inr (List.mem_of_getElem? h)

theorem local_stack_conditions_of_finite_checks
    (devices : List DeviceData) (ifaces : List IfaceData)
    (routes : List FibRoute) (links switches : List (Nat × Nat))
    (routeOwner : ∀ r ∈ routes, (ifaceAt ifaces r.egress).owner = (ifaceAt ifaces r.ingress).owner)
    (linkStack : ∀ edge ∈ links, (ifaceAt ifaces edge.1).stack = (ifaceAt ifaces edge.2).stack)
    (switchStack : ∀ edge ∈ switches,
      (ifaceAt ifaces edge.1).stack = (ifaceAt ifaces edge.2).stack ∧
      (deviceAt devices (ifaceAt ifaces edge.1).owner).ingressPolicies = [])
    (forwardDefaults : ∀ device ∈ ({} : DeviceData) :: devices, device.forwardDefaultPolicy = .deny)
    (forward : TableDrivenForwardChecks devices ifaces)
    (output : TableDrivenOutputChecks devices ifaces)
    (outerRoutes : TableDrivenOuterRoutes devices ifaces routes) :
    PerHopEncapConditions (dataPlaneModelFromRecords devices ifaces routes links switches) (expectedEncapStackFromRecords ifaces) := by
  have defaults : ∀ p,
      (dataPlaneModelFromRecords devices ifaces routes links switches).forwardDefaultPolicy p = .deny :=
    fun p => forwardDefaults _ (device_at_member_or_default devices (ifaceAt ifaces p).owner)
  refine { routeOwner := routeOwner, link := ?_, bridge := ?_,
           forward := ?_, output := ?_, routeOuterPacket := ?_ }
  · intro iface frame authenticated routed
    exact table_driven_forward_checks_sound devices ifaces routes links switches forward defaults iface frame authenticated
  · intro iface frame routed origin ingress owner accepted
    exact table_driven_output_checks_sound devices ifaces routes links switches output iface frame origin owner
  · exact table_driven_outer_routes_sound devices ifaces routes links switches outerRoutes
  · intro a b linked
    exact linkStack (a, b) linked
  · intro a b authenticated switched valid
    obtain ⟨same, empty⟩ := switchStack (a, b) switched
    have noAuth : authenticated = [] := by
      rcases valid with none | ⟨association, member, _, _⟩
      · exact none
      · change association ∈ (deviceAt devices (ifaceAt ifaces a).owner).ingressPolicies at member
        simp [empty] at member
    simpa [encapStackAfterIngress, noAuth, expectedEncapStackFromRecords] using same

end TDN.DataPlaneForwarding
