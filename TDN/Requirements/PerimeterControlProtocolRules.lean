import TDN.Requirements.DerivePerimeterContext

namespace TDN.Requirements.Msc
open Compliance

structure BoundaryControlFlow where
  device : String
  interface : String
  nativeName : String
  direction : Direction
  hook : PacketProcessing.Hook
  source : Nat
  destination : Nat
  protocol : String
  deriving DecidableEq

def BoundaryControlFlow.Matches (record : BoundaryControlFlow)
    (device : String) (packet : PacketPolicy.Packet) : Prop :=
  record.device = device ∧ packet.protocol = record.protocol ∧ packet.source = record.source ∧
    packet.destination = record.destination ∧ PacketAtHook record.nativeName record.direction record.hook packet

instance (record : BoundaryControlFlow) (device : String) (packet : PacketPolicy.Packet) :
    Decidable (record.Matches device packet) := by
  unfold BoundaryControlFlow.Matches
  cases hook : record.hook <;> simp only [hook, PacketAtHook, HookDirection] <;> infer_instance

def BoundaryControlApproval (records : List BoundaryControlFlow) (device : String)
    (traffic : Traffic) : Prop :=
  ∃ record ∈ records, record.Matches device traffic.packet

instance (records : List BoundaryControlFlow) (device : String) (traffic : Traffic) :
    Decidable (BoundaryControlApproval records device traffic) := by
  unfold BoundaryControlApproval
  infer_instance

def BoundaryControlRule (records : List BoundaryControlFlow)
    (device name : String) (direction : Direction) (hook : PacketProcessing.Hook)
    (rule : PacketPolicy.PacketAclRule) : Prop :=
  ∃ record ∈ records, record.device = device ∧ record.nativeName = name ∧
    record.direction = direction ∧ record.hook = hook ∧
    .protocol record.protocol ∈ rule.matchConditions ∧
    .sourceRange record.source record.source ∈ rule.matchConditions ∧
    .destinationRange record.destination record.destination ∈ rule.matchConditions

instance (records : List BoundaryControlFlow) (device name : String) (direction : Direction)
    (hook : PacketProcessing.Hook) (rule : PacketPolicy.PacketAclRule) :
    Decidable (BoundaryControlRule records device name direction hook rule) := by
  unfold BoundaryControlRule
  infer_instance

def BoundaryControlObservationChecks (net : MscNetwork) (records : List BoundaryControlFlow) : Prop :=
  (∀ record ∈ records, record.protocol = "ospf") ∧
    (∀ service ∈ net.services, service.protocol ≠ "ospf") ∧
    (∀ device ∈ net.devices, device.kind ≠ .revocationService)

instance (net : MscNetwork) (records : List BoundaryControlFlow) :
    Decidable (BoundaryControlObservationChecks net records) := by
  unfold BoundaryControlObservationChecks
  infer_instance

lemma ospf_packet_class (packet : PacketPolicy.Packet) (protocol : packet.protocol = "ospf") :
    PacketClass packet = .control := by
  simp [PacketClass, PacketService, PacketPortService, PacketIKE, PacketUDPESP, PacketMKA,
    PacketARP, PacketIsEthernet, protocol]

lemma ospf_observation_is_control (net : MscNetwork) (packet : PacketPolicy.Packet)
    (protocol : packet.protocol = "ospf")
    (packetClass : PacketClass packet = .control)
    (services : ∀ service ∈ net.services, service.protocol ≠ "ospf")
    (devices : ∀ device ∈ net.devices, device.kind ≠ .revocationService) :
    (net.Observe packet).trafficClass = .control := by
  have noService : net.RegisteredService packet = none := by
    unfold MscNetwork.RegisteredService
    have absent : net.services.find? (fun service =>
        service.protocol == packet.protocol &&
          ((net.PacketOwner packet packet.destination == some service.device &&
            packet.destinationPort == service.port) ||
          (net.PacketOwner packet packet.source == some service.device &&
            packet.sourcePort == service.port))) = none := by
      apply List.find?_eq_none.mpr
      intro service member
      simp [protocol, services service member]
    rw [absent]
    rfl
  have noRevocation : net.RevocationEndpoint packet = false := by
    unfold MscNetwork.RevocationEndpoint
    apply Bool.eq_false_iff.mpr
    intro hit
    obtain ⟨device, member, matched⟩ := List.any_eq_true.mp hit
    simp only [Bool.and_eq_true, beq_iff_eq] at matched
    exact devices device member matched.1.2
  have notIKE : ¬ PacketIKE packet := by simp [PacketIKE, protocol]
  have notUDPESP : ¬ PacketUDPESP packet := by simp [PacketUDPESP, protocol]
  simp only [MscNetwork.Observe, noRevocation, Bool.false_eq_true, ↓reduceIte]
  simp only [MscNetwork.ObservedClass, notIKE, notUDPESP, ↓reduceIte]
  split
  · rfl
  · simp [noService, packetClass]

lemma matching_boundary_control_rule_is_approved (net : MscNetwork)
    (records : List BoundaryControlFlow)
    (approval : net.policyApproved = BoundaryControlApproval records)
    (checks : BoundaryControlObservationChecks net records)
    (device name : String) (direction : Direction) (hook : PacketProcessing.Hook)
    (traffic : Traffic) (supported : net.Supported traffic)
    (context : PacketAtHook name direction hook traffic.packet)
    (rule : PacketPolicy.PacketAclRule)
    (guard : BoundaryControlRule records device name direction hook rule)
    (matched : rule.toFilter.accepts traffic.packet = true) :
    ApprovedControl net device traffic := by
  obtain ⟨record, member, owner, sameName, sameDirection, sameHook, protocolAtom, sourceAtom, destinationAtom⟩ := guard
  have protocol : traffic.packet.protocol = record.protocol := PacketPolicy.matching_condition matched protocolAtom
  have source : traffic.packet.source = record.source := by
    have interval := PacketPolicy.matching_condition matched sourceAtom
    change record.source ≤ traffic.packet.source ∧ traffic.packet.source ≤ record.source at interval
    omega
  have destination : traffic.packet.destination = record.destination := by
    have interval := PacketPolicy.matching_condition matched destinationAtom
    change record.destination ≤ traffic.packet.destination ∧ traffic.packet.destination ≤ record.destination at interval
    omega
  have ospf := protocol.trans (checks.1 record member)
  have control := ospf_observation_is_control net traffic.packet ospf
    (ospf_packet_class traffic.packet ospf) checks.2.1 checks.2.2
  refine ⟨(congrArg Traffic.trafficClass supported.1).trans control, ?_⟩
  rw [approval]
  exact ⟨record, member, owner, protocol, source, destination,
    by simpa only [sameName, sameDirection, sameHook] using context⟩

end TDN.Requirements.Msc
