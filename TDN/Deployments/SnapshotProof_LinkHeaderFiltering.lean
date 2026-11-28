import TDN.Deployments.DeviceCheckDefaults
import TDN.Import.CompiledDecide
import TDN.Requirements.EthernetAndVlanHeaderFiltering
import TDN.Import.SnapshotLoader

set_option synthInstance.maxSize 16384

namespace TDN.Deployments.SnapshotProof_LinkHeaderFiltering
open Compliance Requirements Requirements.Msc

set_option maxRecDepth 4096

load_network_records programs : List LinkAdmission.Program from "../../data/evidence/proof010-link-header/CapturedProgramsAndFrames.json" ["programs"]
load_network_records mka : LinkAdmission.EthernetFrame from "../../data/evidence/proof010-link-header/CapturedProgramsAndFrames.json" ["mka"]
load_network_records dataFrame : LinkAdmission.EthernetFrame from "../../data/evidence/proof010-link-header/CapturedProgramsAndFrames.json" ["data"]
load_network_records groupData : LinkAdmission.EthernetFrame from "../../data/evidence/proof010-link-header/CapturedProgramsAndFrames.json" ["groupData"]
load_network_records wrongActor : LinkAdmission.EthernetFrame from "../../data/evidence/proof010-link-header/CapturedProgramsAndFrames.json" ["wrongActor"]
load_network_records wrongLength : LinkAdmission.EthernetFrame from "../../data/evidence/proof010-link-header/CapturedProgramsAndFrames.json" ["wrongLength"]
load_network_records taggedMKA : LinkAdmission.EthernetFrame from "../../data/evidence/proof010-link-header/CapturedProgramsAndFrames.json" ["taggedMKA"]
load_network_records taggedData : LinkAdmission.EthernetFrame from "../../data/evidence/proof010-link-header/CapturedProgramsAndFrames.json" ["taggedData"]

def program (index : Nat) : LinkAdmission.Program := programs[index]?.getD ⟨[], .deny⟩

def level : SecurityLevel := ⟨"secret", ∅, ∅, ∅⟩

def component (owner : Nat) : String := if owner = 0 then "A" else "B"

def ifaceName (iface : Nat) : String :=
  if iface = 0 then "A/wire" else if iface = 1 then "B/wire"
  else if iface = 2 then "A/macsec" else "B/macsec"

def devices : List Device :=
  [⟨"A", "siteA", .macsec, some .outer, level, true⟩,
   ⟨"B", "siteB", .macsec, some .outer, level, true⟩]

def interfaces : List Interface :=
  [{ id := "A/wire", device := "A", zone := .black, address := none,
     macAddress := some 2199026466817, isPhysical := false, isManagementNetwork := false, mtu := some 1500 },
   { id := "B/wire", device := "B", zone := .black, address := none,
     macAddress := some 2199026466818, isPhysical := false, isManagementNetwork := false, mtu := some 1500 },
   { id := "A/macsec", device := "A", zone := .gray, address := none,
     isPhysical := false, isManagementNetwork := false, mtu := some 1468 },
   { id := "B/macsec", device := "B", zone := .gray, address := none,
     isPhysical := false, isManagementNetwork := false, mtu := some 1468 }]

def tunnels : List Tunnel :=
  [⟨"AB", .outer, .macsec, "A", "B", "capturedSAK", false, false⟩,
   ⟨"BA", .outer, .macsec, "B", "A", "capturedSAK", false, false⟩]

def peers : List PacketProcessing.MKAEndpoint :=
  [⟨0, 1, 144115398529318913, "AB"⟩, ⟨1, 0, 144115398529384449, "BA"⟩]

def macsecPort (physical logical : Nat) : MultiProtocolForwarding.MacsecSecY :=
  ⟨logical, physical, ⟨true, true, true, 0⟩, none, [], true⟩

def inventory (base : PacketProcessing.Inventory) : PacketProcessing.Inventory :=
  { base with
    ifaces := [0, 1, 2, 3], ifaceName := ifaceName, componentName := component,
    mkaPeers := peers, ipsecSizes := [],
    configuration := { base.configuration with
      ip := { base.configuration.ip with
        bridges := [],
        owner := fun iface => iface % 2, interfaceName := ifaceName,
        routes := [], egressPolicies := fun _ => [], ingressPolicies := fun _ => [],
        decideLocalAddress := fun _ _ => inferInstance,
        localAddress := fun _ _ => False,
        forwardRules := fun _ => [], forwardDefaultPolicy := fun _ => .deny },
      macsecPorts := [macsecPort 0 2, macsecPort 1 3], l2Tunnels := [],
      linkPolicies := [(0, ⟨program 0, program 1⟩), (1, ⟨program 2, program 3⟩)],
      l3PacketBytes := fun body _ => body.visibleHeader.bind PacketPolicy.Packet.l3PacketBytes } }

def deployment (base : MscNetwork) (processing : PacketProcessing.Inventory) : MscNetwork :=
  (MscNetwork.ofRecords devices interfaces
    { base.snapshot.toSnapshotObservations with
      services := [],
      managementExchanges := [],
      managementHistory := [],
      udpBindings := [],
      dropIPv4Options := fun _ => false,
      processing := (inventory processing) }
    { base.architecture.toMscPolicy with
      tunnels := tunnels,
      intendedPeer := fun source destination => (source, destination) ∈ [("A", "B"), ("B", "A")],
      policyApproved := fun _ traffic => traffic.trafficClass = .control })

instance (base : MscNetwork) (processing : PacketProcessing.Inventory) :
    DecidableRel (deployment base processing).intendedPeer := by
  intro source destination
  unfold deployment
  infer_instance

lemma link_header_records_checked (base : MscNetwork) (processing : PacketProcessing.Inventory) :
    LinkHeaderPolicyChecks (deployment base processing) (inventory processing) := by
  close_check_with emptyDeploymentForChecks; close_check_with emptyInventoryForChecks; native_decide

theorem captured_link_program_model_rg038 (base : MscNetwork) (processing : PacketProcessing.Inventory)
    (wellFormed : (deployment base processing).WellFormed) :
    ip_header_and_multicast_filtering (deployment base processing).architecture := by
  apply ip_and_link_header_filtering_from_inventory_and_rule_atoms
    (deployment base processing) wellFormed (inventory processing)
  · rfl
  · rfl
  · rfl
  · rfl
  · funext iface address
    simp [deployment, inventory, nativeLocalAddress, interfaces, Interface.HasLocalAddress, InterfaceInventory.HasLocalAddress, Interface.inventory]
  · rfl
  · rfl
  · unfold LinkPolicyRecordChecks MscNetwork.LinkPath PacketProcessing.Inventory.LinkPath
    dsimp [inventory, macsecPort, MultiProtocolForwarding.TunnelForwardingModel.bridge]
    native_decide
  · exact link_header_records_checked base processing
  · intro interface member endpoint endpointMember name packet framing destination
    change ((deployment base processing).Observe packet).trafficClass = .control
    have records : MKAObservationRecords (deployment base processing) endpoint.actorSCI := by
      simp [MKAObservationRecords, deployment, devices]
    exact mka_observation_class _ packet endpoint.actorSCI records framing destination

lemma captured_positive_mka_and_data :
    (program 1).PermitsPacket (mka.Packet "" "A/wire") ∧
    (program 2).PermitsPacket (mka.Packet "B/wire" "") ∧
    (program 1).PermitsPacket (dataFrame.Packet "" "A/wire") ∧
    (program 2).PermitsPacket (dataFrame.Packet "B/wire" "") := by native_decide

lemma captured_negative_group_actor_length_and_vlan :
    ∀ policy ∈ programs, ∀ frame ∈ [groupData, wrongActor, wrongLength, taggedMKA, taggedData],
      ¬ policy.PermitsPacket (frame.Packet "wire" "wire") := by native_decide

end TDN.Deployments.SnapshotProof_LinkHeaderFiltering

namespace TDN.Deployments.SnapshotProof_LinkHeaderFiltering
open Compliance Requirements Requirements.Msc

lemma captured_bootstrap_mka_is_fully_admitted
    (base : MscNetwork) (processing : PacketProcessing.Inventory) :
    (deployment base processing).PermitsOnInterface "A/wire" .outbound
      ((deployment base processing).Observe (mka.Packet "" "A/wire")) ∧
    (deployment base processing).PermitsOnInterface "B/wire" .inbound
      ((deployment base processing).Observe (mka.Packet "B/wire" "")) := by
  have framing : ∀ ingress egress,
      PacketMKA (mka.Packet ingress egress) := by
    intro ingress egress
    exact (show PacketMKA (mka.Packet "" "") from by native_decide)
  have supported : ∀ ingress egress,
      (deployment base processing).Supported
        ((deployment base processing).Observe (mka.Packet ingress egress)) := by
    intro ingress egress
    refine ⟨rfl, ?_⟩
    change (deployment base processing).ManagementMetadataBound (mka.Packet ingress egress)
    unfold MscNetwork.ManagementMetadataBound
    have control : PacketClass (mka.Packet ingress egress) = .control := by
      exact (show PacketClass (mka.Packet "" "") = .control from by native_decide)
    simp [control]
  constructor
  · refine ⟨.link, supported "" "A/wire", ?_, ?_⟩
    · refine ⟨inventory processing, rfl, 0, by simp [inventory], rfl,
        interfaces[0], by simp [deployment, interfaces], rfl, rfl, ?_⟩
      simp [PacketAtHook, HookDirection, inventory, ifaceName,
        LinkAdmission.EthernetFrame.Packet, MscNetwork.Observe]
    · refine ⟨⟨inventory processing, rfl, 0, by simp [inventory], rfl, Or.inr (Or.inl ?_)⟩,
        inventory processing, rfl, 0, by simp [inventory], rfl,
        ⟨program 0, program 1⟩, rfl, ?_⟩
      · refine ⟨framing "" "A/wire", ⟨0, 1, 144115398529318913, "AB"⟩,
          by simp [inventory, peers], rfl, mka.payload, rfl, ?_, ?_, ?_⟩
        all_goals unfold_check_parameters; native_decide
      · exact captured_positive_mka_and_data.1
  · refine ⟨.link, supported "B/wire" "", ?_, ?_⟩
    · refine ⟨inventory processing, rfl, 1, by simp [inventory], rfl,
        interfaces[1], by simp [deployment, interfaces], rfl, rfl, ?_⟩
      simp [PacketAtHook, HookDirection, inventory, ifaceName,
        LinkAdmission.EthernetFrame.Packet, MscNetwork.Observe]
    · refine ⟨⟨inventory processing, rfl, 1, by simp [inventory], rfl, Or.inr (Or.inl ?_)⟩,
        inventory processing, rfl, 1, by simp [inventory], rfl,
        ⟨program 2, program 3⟩, rfl, ?_⟩
      · refine ⟨framing "B/wire" "", ⟨0, 1, 144115398529318913, "AB"⟩,
          by simp [inventory, peers], rfl, mka.payload, rfl, ?_, ?_, ?_⟩
        all_goals unfold_check_parameters; native_decide
      · exact captured_positive_mka_and_data.2.1

end TDN.Deployments.SnapshotProof_LinkHeaderFiltering

namespace TDN.Deployments.SnapshotProof_LinkHeaderFiltering
open Compliance Requirements Requirements.Msc

load_network_records txA : LayeredFrame.MacsecAssociation from "../../data/evidence/proof010-link-header/InstalledAssociations-v2.json" ["ATx"]
load_network_records rxA : LayeredFrame.MacsecAssociation from "../../data/evidence/proof010-link-header/InstalledAssociations-v2.json" ["ARx"]
load_network_records txB : LayeredFrame.MacsecAssociation from "../../data/evidence/proof010-link-header/InstalledAssociations-v2.json" ["BTx"]
load_network_records rxB : LayeredFrame.MacsecAssociation from "../../data/evidence/proof010-link-header/InstalledAssociations-v2.json" ["BRx"]

def installedInventory (base : PacketProcessing.Inventory) : PacketProcessing.Inventory :=
  { inventory base with
    macsecTunnel := fun association => if association.sci = txA.sci then "AB" else "BA",
    configuration := { (inventory base).configuration with
      macsecPorts := [
        { macsecPort 0 2 with transmitAssociation := some txA, receiveAssociations := [rxA] },
        { macsecPort 1 3 with transmitAssociation := some txB, receiveAssociations := [rxB] }] } }

def installedDeployment (base : MscNetwork) (processing : PacketProcessing.Inventory) : MscNetwork :=
  (MscNetwork.ofRecords ((deployment base processing).devices) ((deployment base processing).interfaces)
    { (deployment base processing).snapshot.toSnapshotObservations with
      processing := (installedInventory processing) }
    (deployment base processing).architecture.toMscPolicy)

instance (base : MscNetwork) (processing : PacketProcessing.Inventory) :
    DecidableRel (installedDeployment base processing).intendedPeer := by
  intro source destination
  change Decidable ((source, destination) ∈ [("A", "B"), ("B", "A")])
  infer_instance

theorem captured_installed_program_model_rg038
    (base : MscNetwork) (processing : PacketProcessing.Inventory)
    (wellFormed : (installedDeployment base processing).WellFormed) :
    ip_header_and_multicast_filtering (installedDeployment base processing).architecture := by
  apply ip_and_link_header_filtering_from_inventory_and_rule_atoms
    (installedDeployment base processing) wellFormed (installedInventory processing)
  · rfl
  · rfl
  · rfl
  · rfl
  · funext iface address
    simp [installedDeployment, installedInventory, deployment, inventory, nativeLocalAddress, interfaces, Interface.HasLocalAddress, InterfaceInventory.HasLocalAddress, Interface.inventory]
  · rfl
  · rfl
  · unfold LinkPolicyRecordChecks MscNetwork.LinkPath PacketProcessing.Inventory.LinkPath
    dsimp [installedInventory, inventory, macsecPort]
    native_decide
  · close_check_with emptyDeploymentForChecks; close_check_with emptyInventoryForChecks; native_decide
  · intro interface member endpoint endpointMember name packet framing destination
    change ((installedDeployment base processing).Observe packet).trafficClass = .control
    have records : MKAObservationRecords (installedDeployment base processing) endpoint.actorSCI := by
      simp [MKAObservationRecords, installedDeployment, deployment, devices]
    exact mka_observation_class _ packet endpoint.actorSCI records framing destination

lemma captured_installed_data_is_fully_admitted
    (base : MscNetwork) (processing : PacketProcessing.Inventory) :
    (installedDeployment base processing).PermitsOnInterface "A/wire" .outbound
      ((installedDeployment base processing).Observe (dataFrame.Packet "" "A/wire")) ∧
    (installedDeployment base processing).PermitsOnInterface "B/wire" .inbound
      ((installedDeployment base processing).Observe (dataFrame.Packet "B/wire" "")) := by
  have macsec : ∀ ingress egress, PacketMACsec (dataFrame.Packet ingress egress) := by
    intro ingress egress
    exact (show PacketMACsec (dataFrame.Packet "" "") from by native_decide)
  have supported : ∀ ingress egress,
      (installedDeployment base processing).Supported
        ((installedDeployment base processing).Observe (dataFrame.Packet ingress egress)) := by
    intro ingress egress
    refine ⟨rfl, ?_⟩
    change (installedDeployment base processing).ManagementMetadataBound (dataFrame.Packet ingress egress)
    unfold MscNetwork.ManagementMetadataBound
    have dataClass : PacketClass (dataFrame.Packet ingress egress) = .protectedData := by
      exact (show PacketClass (dataFrame.Packet "" "") = .protectedData from by native_decide)
    simp [dataClass]
  constructor
  · refine ⟨.link, supported "" "A/wire", ?_, ?_⟩
    · refine ⟨installedInventory processing, rfl, 0, by simp [installedInventory, inventory], rfl,
        interfaces[0], by simp [installedDeployment, installedInventory, deployment, interfaces], rfl, rfl, ?_⟩
      simp [PacketAtHook, HookDirection, installedDeployment, installedInventory, inventory, ifaceName,
        LinkAdmission.EthernetFrame.Packet, MscNetwork.Observe]
    · refine ⟨⟨installedInventory processing, rfl, 0, by simp [installedInventory, inventory], rfl,
        Or.inr (Or.inr ?_)⟩,
        installedInventory processing, rfl, 0, by simp [installedInventory, inventory], rfl,
        ⟨program 0, program 1⟩, rfl, ?_⟩
      · refine ⟨macsec "" "A/wire",
          { macsecPort 0 2 with transmitAssociation := some txA, receiveAssociations := [rxA] },
          by simp [installedInventory], rfl, txA, dataFrame.payload, rfl, ?_, ?_, ?_⟩
        all_goals unfold_check_parameters; native_decide
      · exact captured_positive_mka_and_data.2.2.1
  · refine ⟨.link, supported "B/wire" "", ?_, ?_⟩
    · refine ⟨installedInventory processing, rfl, 1, by simp [installedInventory, inventory], rfl,
        interfaces[1], by simp [installedDeployment, installedInventory, deployment, interfaces], rfl, rfl, ?_⟩
      simp [PacketAtHook, HookDirection, installedDeployment, installedInventory, inventory, ifaceName,
        LinkAdmission.EthernetFrame.Packet, MscNetwork.Observe]
    · refine ⟨⟨installedInventory processing, rfl, 1, by simp [installedInventory, inventory], rfl,
        Or.inr (Or.inr ?_)⟩,
        installedInventory processing, rfl, 1, by simp [installedInventory, inventory], rfl,
        ⟨program 2, program 3⟩, rfl, ?_⟩
      · refine ⟨macsec "B/wire" "",
          { macsecPort 1 3 with transmitAssociation := some txB, receiveAssociations := [rxB] },
          by simp [installedInventory], rfl, rxB, dataFrame.payload, rfl, ?_, ?_, ?_⟩
        all_goals unfold_check_parameters; native_decide
      · exact captured_positive_mka_and_data.2.2.2

lemma local_association_indices_are_distinct :
    txA.keyGeneration ≠ rxB.keyGeneration ∧ txB.keyGeneration ≠ rxA.keyGeneration := by native_decide

end TDN.Deployments.SnapshotProof_LinkHeaderFiltering
