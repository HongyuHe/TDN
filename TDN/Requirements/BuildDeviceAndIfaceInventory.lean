import TDN.Requirements.MscComplianceSchema

namespace TDN.Requirements
open Compliance

def AddressRecordChecks (net : MscNetwork) : Prop :=
  (∀ exchange ∈ net.managementExchanges, exchange.Valid net) ∧
  (∀ first ∈ net.managementExchanges, ∀ second ∈ net.managementExchanges,
    first.id = second.id → first = second) ∧
  (∀ first ∈ net.managementHistory, ∀ second ∈ net.managementHistory,
    first.observer = second.observer → first.order = second.order → first = second) ∧
  (∀ first ∈ net.interfaces, ∀ second ∈ net.interfaces,
    first.macAddress.isSome = true → first.macAddress = second.macAddress →
      first.device = second.device) ∧
  (∀ first ∈ net.interfaces, ∀ second ∈ net.interfaces,
    first.address.isSome = true → first.address = second.address → first.device = second.device) ∧
  (∀ service ∈ net.services, ∃ device ∈ net.devices, device.id = service.device) ∧
  (∀ first ∈ net.services, ∀ second ∈ net.services,
    first.device = second.device → first.protocol = second.protocol →
      first.port = second.port → first.kind = second.kind)

deriving instance DecidableEq for ManagementExchange
deriving instance DecidableEq for ManagementPacketObservation

instance (net : MscNetwork) : Decidable (AddressRecordChecks net) := by
  unfold AddressRecordChecks
  infer_instance

def addressRecordsChecked (net : MscNetwork) : Bool := decide (AddressRecordChecks net)

theorem address_inventory_from_checked_records (net : MscNetwork)
    (checked : addressRecordsChecked net = true) :
    net.AddressInventoryWellFormed := by
  obtain ⟨exchanges, exchangeIds, historyIds, linkOwners, ipOwners, services, serviceKinds⟩ :
    AddressRecordChecks net := of_decide_eq_true checked
  refine ⟨⟨exchanges, exchangeIds, historyIds⟩, ?_, ?_, services, serviceKinds⟩
  · intro first memberFirst second memberSecond address firstAddress secondAddress
    apply linkOwners first memberFirst second memberSecond
    · simp [firstAddress]
    · exact firstAddress.trans secondAddress.symm
  · intro first memberFirst second memberSecond address firstAddress secondAddress
    apply ipOwners first memberFirst second memberSecond
    · simp [firstAddress]
    · exact firstAddress.trans secondAddress.symm

lemma packet_owner_of_interface (net : MscNetwork) (packet : PacketPolicy.Packet)
    (interface : Interface) (member : interface ∈ net.interfaces)
    (address : Nat) (assigned : interface.PacketAddress packet = some address)
    (owners : ∀ first ∈ net.interfaces, ∀ second ∈ net.interfaces,
      first.PacketAddress packet = some address → second.PacketAddress packet = some address →
      first.device = second.device) :
    net.PacketOwner packet address = some interface.device := by
  unfold MscNetwork.PacketOwner
  generalize found : net.interfaces.find?
    (fun entry => entry.PacketAddress packet == some address) = result
  cases result with
  | none =>
    have absent := List.find?_eq_none.mp found interface member
    have matchesEntry : (interface.PacketAddress packet == some address) = true := by
      simp [assigned]
    exact False.elim (absent matchesEntry)
  | some actual =>
    have actualMember := List.mem_of_find?_eq_some found
    have actualMatches := List.find?_some found
    have actualAddress : actual.PacketAddress packet = some address := by
      simpa using actualMatches
    simp only [Option.map_some]
    congr 1
    exact owners actual actualMember interface member actualAddress assigned

end TDN.Requirements

namespace TDN.Requirements
open Compliance

deriving instance DecidableEq for InterfacePolicy

instance (interface : Interface) (hook : PacketProcessing.Hook) (direction : Direction) :
    Decidable (interface.HookApplies hook direction) := by
  unfold Interface.HookApplies HookDirection
  infer_instance

def PolicyIndexChecks (net : MscNetwork) : Prop :=
  ∀ interface ∈ net.interfaces, ∀ direction ∈ [Direction.inbound, .outbound],
    ∀ hook ∈ [PacketProcessing.Hook.input, .output, .forward, .link],
      interface.HookApplies hook direction → ∃ policy ∈ net.policies,
        policy.interface = interface.id ∧ policy.direction = direction ∧ policy.hook = hook ∧
        ∀ other ∈ net.policies, other.interface = interface.id → other.direction = direction →
          other.hook = hook → other = policy

instance (net : MscNetwork) : Decidable (PolicyIndexChecks net) := by
  unfold PolicyIndexChecks
  infer_instance

def policyIndicesChecked (net : MscNetwork) : Bool := decide (PolicyIndexChecks net)

lemma policy_coverage_from_checked_indices (net : MscNetwork)
    (checked : policyIndicesChecked net = true) (interface : Interface)
    (member : interface ∈ net.interfaces) : net.PolicyCoverage interface := by
  have checks : PolicyIndexChecks net := of_decide_eq_true checked
  intro direction hook applicable
  exact checks interface member direction (by cases direction <;> simp)
    hook (by cases hook <;> simp) applicable

lemma accepted_traffic_supported (net : MscNetwork) (interface : String) (direction : Direction)
    (traffic : Traffic) (accepted : net.PermitsOnInterface interface direction traffic) :
    net.Supported traffic := by
  obtain ⟨_, supported, _⟩ := accepted
  exact supported

lemma packet_owner_has_interface (net : MscNetwork) (packet : PacketPolicy.Packet)
    (address : Nat) (component : String) (owned : net.PacketOwner packet address = some component) :
    ∃ interface ∈ net.interfaces, interface.device = component ∧
      interface.PacketAddress packet = some address := by
  unfold MscNetwork.PacketOwner at owned
  cases found : net.interfaces.find?
      (fun entry => entry.PacketAddress packet == some address) with
  | none => simp [found] at owned
  | some actual =>
    have owner : actual.device = component := by simpa [found] using owned
    exact ⟨actual, List.mem_of_find?_eq_some found, owner,
      by simpa using List.find?_some found⟩

end TDN.Requirements
