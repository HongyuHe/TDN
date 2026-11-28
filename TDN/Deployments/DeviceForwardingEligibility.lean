import TDN.Deployments.Perimeter_ForwardingTestVectors

namespace TDN.Deployments.DeviceForwardingEligibility
open Compliance Requirements Requirements.Msc OuterToGray_DeviceModel Perimeter_ForwardingTestVectors

def ForwardEligibilityChecks (sample : ForwardCase) (records : Records)
    (net : MscNetwork) (direction : Direction) : Prop :=
  ForwardHookChecks sample records net direction ∧
    DeviceIngressAttachment records.inventory sample.entryIface ∧
    ¬ net.InboundIPsecRequired records.inventory sample.entryIface (sample.context records).header ∧
    (sample.packet records).l3PacketBytes = some sample.bytes ∧
    (∃ interface ∈ records.interfaces, interface.id = records.ifaceName sample.entryIface ∧
      interface.mtu = some sample.entryMtu) ∧ sample.bytes ≤ sample.entryMtu ∧
    (∃ interface ∈ records.interfaces, interface.id = records.ifaceName sample.route.egress ∧
      interface.mtu = some sample.exitMtu) ∧ sample.bytes ≤ sample.exitMtu ∧
    ∀ policy ∈ DataPlaneForwarding.lookupSpdPolicies
        (records.configuration.ip.egressPolicies sample.route.egress) (sample.context records).header,
      ∃ size ∈ records.ipsecSizes, size.Valid ∧ size.iface = sample.route.egress ∧
        size.policy = policy ∧ size.EncodedSize sample.bytes ≤ sample.exitMtu

instance (sample : ForwardCase) (records : Records) (net : MscNetwork) (direction : Direction) :
    Decidable (ForwardEligibilityChecks sample records net direction) := by
  unfold ForwardEligibilityChecks MscNetwork.InboundIPsecRequired
  infer_instance

theorem checked_forward_context_is_eligible (sample : ForwardCase) (records : Records)
    (net : MscNetwork) (present : net.processing = records.inventory)
    (interfaces : net.interfaces = records.interfaces) (direction : Direction)
    (checks : ForwardEligibilityChecks sample records net direction) :
    net.PacketEligibleAt sample.interface direction .forward (net.Observe (sample.packet records)) := by
  obtain ⟨hook, attachment, noRequired, bytes, receiveMtu, receiveBound, sendMtu, sendBound, sizes⟩ := checks
  have supported := checked_forward_context_is_supported sample records net present interfaces direction hook
  refine Or.inl ⟨sample.context records, rfl, supported, ?_, ?_⟩
  · refine ⟨records.inventory, present, sample.bytes, bytes, ?_, ?_⟩
    · intro _
      refine ⟨sample.entryMtu, ?_, receiveBound⟩
      change net.IfaceMtu records.inventory sample.entryIface sample.entryMtu
      change ∃ interface ∈ net.interfaces, interface.id = records.ifaceName sample.entryIface ∧
        interface.mtu = some sample.entryMtu
      rw [interfaces]
      exact receiveMtu
    · intro _
      refine ⟨sample.exitMtu, ?_, sendBound, sizes⟩
      change net.IfaceMtu records.inventory sample.route.egress sample.exitMtu
      change ∃ interface ∈ net.interfaces, interface.id = records.ifaceName sample.route.egress ∧
        interface.mtu = some sample.exitMtu
      rw [interfaces]
      exact sendMtu
  · refine ⟨records.inventory, present, ?_, fun _ => Or.inl attachment, ?_⟩
    · exact ⟨⟨rfl, hook.2.2.2.2.2.1⟩, rfl⟩
    · intro _ required
      exact False.elim (noRequired required)

end TDN.Deployments.DeviceForwardingEligibility
