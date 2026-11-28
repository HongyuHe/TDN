import TDN.Deployments.DeviceForwardingEligibility
import TDN.Deployments.GrayFirewall_IptablesChecks

namespace TDN.Deployments.GrayFirewall_TestVectorChecks
open Compliance Requirements Requirements.Msc OuterToGray_DeviceModel DeviceForwardingEligibility Perimeter_ForwardingTestVectors

def PositiveChecks (sample : ForwardCase) (records : Records) (net : MscNetwork) : Prop :=
  ForwardEligibilityChecks sample records net .inbound ∧
  net.ForwardIngressSourceAllowed sample.interface.device (sample.packet records) ∧
  ∀ policy ∈ net.policies, policy.interface = sample.interface.id →
    policy.direction = .inbound → policy.hook = .forward →
      policy.PermitsTraffic (net.Observe (sample.packet records))

set_option synthInstance.maxSize 8192 in
instance (sample : ForwardCase) (records : Records) (net : MscNetwork)
    [∀ name, DecidablePred (net.reachableSource name)] :
    Decidable (PositiveChecks sample records net) := by
  unfold PositiveChecks InterfacePolicy.PermitsTraffic
  infer_instance

theorem checked_positive_case (sample : ForwardCase) (records : Records) (net : MscNetwork)
    (present : net.processing = records.inventory) (interfaces : net.interfaces = records.interfaces)
    (policies : net.policies = records.projectedPolicies)
    (unique : InterfaceIDsUnique records.interfaces) (checks : PositiveChecks sample records net) :
    net.PacketEligibleAt sample.interface .inbound .forward (net.Observe (sample.packet records)) ∧
      net.GrayForwardPermission sample.interface .forward (net.Observe (sample.packet records)) ∧
      net.PermitsAtHook sample.interface.id .inbound .forward (net.Observe (sample.packet records)) := by
  refine ⟨checked_forward_context_is_eligible sample records net present interfaces .inbound checks.1,
    fun _ => checks.2.1, ?_⟩
  exact checked_forward_context_is_accepted sample records net present interfaces policies unique .inbound
    checks.1.1 checks.2.2

end TDN.Deployments.GrayFirewall_TestVectorChecks

namespace TDN.Deployments.GrayFirewall_TestVectorChecks
open Compliance Requirements Requirements.Msc

def ClassificationPairChecks (net : MscNetwork) (traffic : Traffic)
    (source destination : Device) : Prop :=
  source ∈ net.devices ∧ destination ∈ net.devices ∧
  source.kind = .vpn ∧ destination.kind = .vpn ∧
  source.layer = some .inner ∧ destination.layer = some .inner ∧
  source.level.classification ≠ destination.level.classification ∧
  traffic.sourceDevice = some source.id ∧ traffic.destinationDevice = some destination.id ∧
  (∃ interface ∈ net.interfaces, interface.device = source.id ∧ interface.zone = .gray ∧
    interface.PacketAddress traffic.packet = some traffic.packet.source) ∧
  ∃ interface ∈ net.interfaces, interface.device = destination.id ∧ interface.zone = .gray ∧
    interface.PacketAddress traffic.packet = some traffic.packet.destination

instance (net : MscNetwork) (traffic : Traffic) (source destination : Device) :
    Decidable (ClassificationPairChecks net traffic source destination) := by
  unfold ClassificationPairChecks
  infer_instance

lemma checked_classification_pair (net : MscNetwork) (traffic : Traffic)
    (source destination : Device) (checks : ClassificationPairChecks net traffic source destination) :
    DifferentClassificationVPNs net traffic := by
  obtain ⟨sourceMember, destinationMember, sourceKind, destinationKind, sourceLayer,
    destinationLayer, different, sourceMetadata, destinationMetadata, sourceInterface,
    destinationInterface⟩ := checks
  exact ⟨source, sourceMember, destination, destinationMember, sourceKind, destinationKind,
    sourceLayer, destinationLayer, different,
    Or.inl ⟨sourceMetadata, destinationMetadata, sourceInterface, destinationInterface⟩⟩

end TDN.Deployments.GrayFirewall_TestVectorChecks
