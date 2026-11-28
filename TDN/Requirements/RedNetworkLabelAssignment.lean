import TDN.Requirements.MscRequirements

namespace TDN.Requirements.Msc
open Compliance

structure RedLabelAssignment where
  network : String
  innerDevice : String
  level : SecurityLevel

def labeledNetwork (assigned : List RedLabelAssignment) (network : RedNetworkIdentity) : RedNetworkIdentity :=
  { network with level := ((assigned.find? (fun row => row.network == network.id)).map
      RedLabelAssignment.level).getD network.level }

def labeledComponent (assigned : List RedLabelAssignment) (device : Device) : Device :=
  { device with level := ((assigned.find? (fun row => row.innerDevice == device.id)).map
      RedLabelAssignment.level).getD device.level }

def deploymentWithRedLabels (net : MscNetwork) (assigned : List RedLabelAssignment) : MscNetwork :=
  { net with architecture := { net.architecture with
      networks := net.networks.map (labeledNetwork assigned)
      deviceLabels := ⟨net.devices.map (labeledComponent assigned), by
        rw [List.map_map, ← net.architecture.deviceLabels.property]
        rfl⟩ } }

private lemma exists_mapped_record {α β : Type} (f : α → β) (xs : List α) (p : β → Prop) :
    (∃ y ∈ xs.map f, p y) ↔ ∃ x ∈ xs, p (f x) := by
  constructor
  · rintro ⟨y, member, ok⟩
    obtain ⟨x, hx, rfl⟩ := List.mem_map.mp member
    exact ⟨x, hx, ok⟩
  · rintro ⟨x, member, ok⟩
    exact ⟨f x, List.mem_map.mpr ⟨x, member, rfl⟩, ok⟩

lemma red_label_assignment_preserves_well_formed (net : MscNetwork) (assigned : List RedLabelAssignment)
    (wellFormed : net.WellFormed) : (deploymentWithRedLabels net assigned).WellFormed := by
  obtain ⟨⟨innerRefs, tunnelRefs⟩, deviceIDs, interfaceIDs, tunnelIDs⟩ := wellFormed
  refine ⟨⟨?_, tunnelRefs⟩, ?_, interfaceIDs, tunnelIDs⟩
  · intro network member
    obtain ⟨original, present, rfl⟩ := List.mem_map.mp member
    exact innerRefs original present
  · intro first firstMember last lastMember same
    obtain ⟨a, ha, rfl⟩ := List.mem_map.mp firstMember
    obtain ⟨b, hb, rfl⟩ := List.mem_map.mp lastMember
    exact congrArg (labeledComponent assigned) (deviceIDs a ha b hb same)

theorem red_label_assignment_preserves_coverage {S A : Type} (model : ForwardingModel S A)
    (net : MscNetwork) (assigned : List RedLabelAssignment)
    (redName : Nat → String) (red : ∀ domain, model.deviceDataPlane.origin domain = .protectedNetwork (redName domain))
    (covered : model.AlignWith net) :
    model.AlignWith (deploymentWithRedLabels net assigned) := by
  have sources : model.SourceCoverage (deploymentWithRedLabels net assigned) := by
    simpa only [ForwardingModel.SourceCoverage, ForwardingModel.CoversSources, MscNetwork.sourceScope,
      DeviceExecutionBinding.SourceInitial, DeviceExecutionBinding.SourceDatagram,
      DeviceExecutionBinding.SourceRequestAllowed, red, deploymentWithRedLabels, MscNetwork.networks,
      List.forall_mem_map, exists_mapped_record, labeledNetwork] using covered.sources
  refine ⟨{ covered.snapshot with sourceCoverage := sources },
    ⟨covered.alignment.mkaPeers, covered.alignment.l2TunnelEndpoints, ?_, covered.alignment.peers, ?_,
      covered.alignment.macsecTunnels, covered.alignment.ipsecTunnels⟩⟩
  · simpa only [deploymentWithRedLabels, MscNetwork.networks, ne_eq, List.map_eq_nil_iff] using covered.alignment.redNetworks
  · intro iface name
    simpa only [deploymentWithRedLabels, MscNetwork.networks, exists_mapped_record, labeledNetwork] using
      covered.alignment.sourceEntries iface name

end TDN.Requirements.Msc
