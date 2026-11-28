import TDN.Deployments.DeviceCheckDefaults
import TDN.Deployments.DevicePipelineInventoryChecks
import TDN.Requirements.MscRequirements

namespace TDN.Tests.SnapshotArchitecture
open Compliance Deployments

private def iface (zone : Zone) : Interface :=
  { id := "eth0", device := "gateway", zone, address := some 10,
    isPhysical := true, isManagementNetwork := false, mtu := some 1500 }

private def network (zone : Zone) : MscNetwork :=
  MscNetwork.ofRecords [] [iface zone] emptyDeploymentForChecks.snapshot.toSnapshotObservations
    emptyDeploymentForChecks.architecture.toMscPolicy

example : (network .red).snapshot = (network .gray).snapshot := rfl

example : ((network .red).interfaces.head?).map Interface.zone = some .red ∧
    ((network .gray).interfaces.head?).map Interface.zone = some .gray := ⟨rfl, rfl⟩

example : ((network .gray).architecture.ifaceById? "eth0").map Interface.zone = some .gray ∧
    ((network .gray).architecture.ifaceById? "missing").isNone := by decide

private def sparseInventory : PacketProcessing.Inventory :=
  { emptyInventoryForChecks with ifaces := [2, 8], ifaceName := fun n => if n == 2 then "eth0" else "eth8" }

example : sparseInventory.ifaceIndex "eth0" = 2 := rfl

example : (Requirements.nativePoliciesAt sparseInventory { iface .gray with id := "missing" } 2).isEmpty := by
  decide

private def wired : NetworkSnapshot :=
  { (network .gray).snapshot with processing := { sparseInventory with
      configuration.ip.links := [(2, 8)] } }

example : wired.physicalLink "eth0" "eth8" := ⟨(2, 8), by decide, rfl, rfl⟩

example : ¬ wired.physicalLink "eth8" "eth0" := by
  rintro ⟨⟨a, b⟩, link, name, _⟩
  change (a, b) ∈ [(2, 8)] at link
  cases List.mem_singleton.mp link
  contradiction

example :
    let original := DevicePipelineInventoryChecks.inventory emptyInventoryForChecks
    let inv := { original with configuration.ip.inputRules := fun _ => [⟨[.outboundPolicy 1], .allow⟩] }
    let net := MscNetwork.ofRecords [] DevicePipelineInventoryChecks.interfaces
      { emptyDeploymentForChecks.snapshot.toSnapshotObservations with processing := inv }
      emptyDeploymentForChecks.architecture.toMscPolicy
    Requirements.processingInventoryChecked net inv = false := by
  rfl

private def tunnel : Tunnel :=
  ⟨"A-to-B", .outer, .ipsec, "A", "B", "pair", true, true⟩

example : ArchitectureReferences ["A", "B"] [] [tunnel] := by decide
example : ¬ ArchitectureReferences ["A"] [] [tunnel] := by decide

private def enclave : RedNetworkIdentity :=
  ⟨"classified", "site", ⟨"secret", ∅, ∅, ∅⟩, {"A"}⟩

example : ArchitectureReferences ["A"] [enclave] [] := by decide
example : ¬ ArchitectureReferences ["B"] [enclave] [] := by decide

private def missingEndpoint : MscNetwork :=
  { emptyDeploymentForChecks with architecture.tunnels := [tunnel] }

private def conflictingInterfaces : MscNetwork :=
  MscNetwork.ofRecords [] [iface .red, iface .gray] emptyDeploymentForChecks.snapshot.toSnapshotObservations
    emptyDeploymentForChecks.architecture.toMscPolicy

private def workstationNetwork (zone : Zone) (management : Bool) : MscNetwork :=
  MscNetwork.ofRecords [⟨"gateway", "site", .workstation, none, ⟨"secret", ∅, ∅, ∅⟩, true⟩]
    [{ iface zone with isManagementNetwork := management }]
    emptyDeploymentForChecks.snapshot.toSnapshotObservations emptyDeploymentForChecks.architecture.toMscPolicy

example : (workstationNetwork .gray true).grayWorkstation "gateway" ∧
    ¬ (workstationNetwork .red true).grayWorkstation "gateway" ∧
    ¬ (workstationNetwork .gray false).grayWorkstation "gateway" := by
  simp [MscNetwork.grayWorkstation, MscNetwork.IsDevice, workstationNetwork, iface]

example : (workstationNetwork .gray true).deviceLevel? "unlisted" = none := rfl

example {S A : Type} (context : Requirements.Msc.ComplianceContext S A) (component : String) :
    context.RequirementGroupSpec (.deviceComponent component) (37 : Fin 76) ↔
      Requirements.Msc.ip_header_and_multicast_filtering context.deployment.architecture (some component) :=
  Iff.rfl

example {S A : Type} (context : Requirements.Msc.ComplianceContext S A) :
    context.RequirementGroupSpec (.entireSolution context.solution) (33 : Fin 76) ↔
      Requirements.graph_outer_firewall_placement context.untrustedBlack context.publicInternet
        context.grayFirewallRequired context.edge context.grayConnection
        (fun id => context.deployment.IsLayer id .outer) (fun id => context.deployment.IsDevice id .outerFirewall)
        context.black (fun id => context.deployment.IsDevice id .grayFirewall)
        (fun id => context.deployment.IsLayer id .inner)
        context.insideAttachment context.outsideAttachment context.externalBlackConnection := Iff.rfl

example (component other : String) : InDeviceScope (some component) other ↔ component = other := by
  simp [InDeviceScope]

private def twoInnerGateways : MscNetwork :=
  let gateway (id : String) : Device := ⟨id, "site", .vpn, some .inner, enclave.level, true⟩
  MscNetwork.ofRecords [gateway "A", gateway "B"] []
    emptyDeploymentForChecks.snapshot.toSnapshotObservations emptyDeploymentForChecks.architecture.toMscPolicy

example :
    let configs : List Requirements.EncryptionComponentConfiguration := [⟨"A", .ipsec, true, true, false, false⟩]
    Requirements.Msc.ComponentConfigurationCoverage twoInnerGateways .inner configs (some "A") ∧
      ¬ Requirements.Msc.ComponentConfigurationCoverage twoInnerGateways .inner configs := by
  simp [Requirements.Msc.ComponentConfigurationCoverage, InDeviceScope, twoInnerGateways]

example {snap : NetworkSnapshot} (arch : SecurityArchitecture snap) :
    Requirements.Msc.ip_header_and_multicast_filtering arch ↔
      Requirements.Msc.ip_header_and_multicast_filtering arch none := Iff.rfl

example : emptyDeploymentForChecks.WellFormed := by decide
example : ¬ conflictingInterfaces.WellFormed := by decide
private lemma missing_endpoint_is_invalid : ¬ missingEndpoint.WellFormed := by decide

example (required : Bool) : ¬ Requirements.Msc.gray_firewall_allowlist missingEndpoint.architecture required :=
  fun claim => missing_endpoint_is_invalid claim.1

example (required : Bool) (internal : String → Bool) (outer : String → String) :
    ¬ Requirements.Msc.boundary_interface_filtering missingEndpoint.architecture required internal outer :=
  fun claim => missing_endpoint_is_invalid claim.1

example {S A : Type} (model : ForwardingModel S A) (flows : List Requirements.Msc.Flow)
    (flowOf : S → List A → S → PayloadId → Requirements.Msc.Flow) (independentKeys : String → String → Prop) :
    ¬ Requirements.Msc.nested_layer_protection missingEndpoint.architecture model flows flowOf independentKeys :=
  fun claim => missing_endpoint_is_invalid claim.1

example {S A : Type} (net : MscNetwork) (model : ForwardingModel S A)
    (snapshot : model.CoversSnapshot net.snapshot (net.sourceScope model.deviceDataPlane))
    (alignment : net.architecture.AlignedWith model) : model.AlignWith net :=
  ⟨snapshot, alignment⟩

section
variable {S A Entry : Type} (model : ForwardingModel S A) (sources : SourceScope Entry)
variable {snap : NetworkSnapshot}

example (iface : InterfaceInventory) (listed : iface ∈ snap.interfaces)
    (invalid : iface.mtu = none ∨ iface.mtu = some 0) : ¬ model.CoversSnapshot snap sources := by
  intro covered
  obtain ⟨mtu, value, positive⟩ := covered.processingWellFormed.interfaceMtus iface listed
  rcases invalid with missing | zero
  · simp [missing] at value
  · rw [zero] at value
    cases value
    exact (Nat.lt_irrefl 0) positive

example (route : DataPlaneForwarding.FibRoute) (listed : route ∈ snap.processing.configuration.ip.routes)
    (crossDevice : snap.processing.configuration.ip.owner route.ingress ≠
      snap.processing.configuration.ip.owner route.egress) : ¬ model.CoversSnapshot snap sources :=
  fun covered => crossDevice (covered.processingWellFormed.routeOwners route listed).2.2

example (iface : Nat) (listed : iface ∈ snap.processing.ifaces) (policy : DataPlaneForwarding.IpsecPolicy)
    (outbound : policy ∈ snap.processing.configuration.ip.egressPolicies iface)
    (missing : ¬ ∃ size ∈ snap.processing.ipsecSizes, size.iface = iface ∧ size.policy = policy) :
    ¬ model.CoversSnapshot snap sources :=
  fun covered => missing (covered.processingWellFormed.egressSizeCoverage iface listed policy outbound)

example (size : PacketProcessing.IpsecSizeBinding) (listed : size ∈ snap.processing.ipsecSizes)
    (invalid : ¬ size.Valid) : ¬ model.CoversSnapshot snap sources :=
  fun covered => invalid (covered.processingWellFormed.ipsecSizeRecords size listed).1

example (l2Tunnel : PacketProcessing.L2TunnelBinding) (listed : l2Tunnel ∈ snap.l2TunnelBindings)
    (invalid : ¬ l2Tunnel.encoding.Valid) : ¬ model.CoversSnapshot snap sources :=
  fun covered => invalid (covered.l2TunnelRecords l2Tunnel listed).1

end

private def unobservedMacsecTunnel : MscNetwork :=
  { DevicePipelineInventoryChecks.deployment emptyDeploymentForChecks emptyInventoryForChecks with
    architecture.tunnels := [{ tunnel with protocol := .macsec }] }

example {S A : Type} (model : ForwardingModel S A) :
    unobservedMacsecTunnel.snapshot.ProcessingWellFormed ∧ ¬ unobservedMacsecTunnel.architecture.AlignedWith model := by
  refine ⟨(DevicePipelineInventoryChecks.configured_processing_is_coherent _ _).1, ?_⟩
  intro alignment
  obtain ⟨peer, listed, _⟩ :=
    alignment.mkaPeers { tunnel with protocol := .macsec } (List.mem_cons_self ..) rfl
  change peer ∈ [] at listed
  cases listed

end TDN.Tests.SnapshotArchitecture
