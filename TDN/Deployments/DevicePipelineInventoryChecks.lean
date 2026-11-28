import TDN.Requirements.BuildDevicePipelineInventory

namespace TDN.Deployments.DevicePipelineInventoryChecks
open Compliance Requirements

def interfaces : List Interface :=
  [{ id := "in", device := "router", zone := .gray, address := some 10,
      isPhysical := true, isManagementNetwork := false, mtu := some 1400 },
   { id := "out", device := "router", zone := .black, address := some 20,
      isPhysical := true, isManagementNetwork := false, mtu := some 1500 }]

def name (iface : Nat) : String := if iface = 0 then "in" else "out"

def rules : List PacketPolicy.PacketAclRule :=
  [⟨[.protocol "esp", .sourceRange 0 100, .destinationRange 0 100], .allow⟩]

def inventory (base : PacketProcessing.Inventory) : PacketProcessing.Inventory :=
  { base with
    ifaces := [0, 1], ifaceName := name, componentName := fun _ => "router",
    mkaPeers := [], ipsecSizes := [],
    configuration := { base.configuration with
      ip := { base.configuration.ip with
        bridges := [],
        routes := [⟨0, 1, 0, 100, 0, 0, 0⟩],
        owner := fun _ => 0, interfaceName := name,
        decideLocalAddress := fun _ _ => inferInstance,
        localAddress := fun _ address =>
          ∃ interface ∈ interfaces, interface.address = some address,
        forwardRules := fun _ => rules, inputRules := fun _ => rules,
        outputRules := fun _ => rules, forwardDefaultPolicy := fun _ => .deny,
        inputDefaultPolicy := fun _ => .deny, outputDefaultPolicy := fun _ => .deny,
        egressPolicies := fun _ => [], ingressPolicies := fun _ => [] },
      macsecPorts := [], l2Tunnels := [], linkPolicies := [],
      l3PacketBytes := fun body _ => body.visibleHeader.bind PacketPolicy.Packet.l3PacketBytes } }

def deployment (base : MscNetwork) (processing : PacketProcessing.Inventory) : MscNetwork :=
  (MscNetwork.ofRecords base.devices interfaces
    { base.snapshot.toSnapshotObservations with
      processing := (inventory processing),
      udpBindings := [] }
    { base.architecture.toMscPolicy with
      tunnels := [] })

lemma record_checks (base : MscNetwork) (processing : PacketProcessing.Inventory) :
    processingInventoryChecked (deployment base processing) (inventory processing) = true := by
  rfl

theorem configured_processing_is_coherent (base : MscNetwork)
    (processing : PacketProcessing.Inventory) :
    (deployment base processing).ProcessingWellFormed := by
  apply processing_coherence_from_record_checks
    (deployment base processing) (inventory processing) rfl (record_checks base processing)
  · rfl
  · funext iface address
    simp [inventory, nativeLocalAddress, deployment, interfaces, Interface.HasLocalAddress, InterfaceInventory.HasLocalAddress, Interface.inventory]

lemma missing_mtu_is_rejected (base : MscNetwork) (processing : PacketProcessing.Inventory) :
    processingInventoryChecked
      (MscNetwork.ofRecords ((deployment base processing).devices) (interfaces.map fun interface => { interface with mtu := none })
    (deployment base processing).snapshot.toSnapshotObservations
    (deployment base processing).architecture.toMscPolicy)
      (inventory processing) = false := by
  rfl

lemma wrong_owner_is_rejected (base : MscNetwork) (processing : PacketProcessing.Inventory) :
    processingInventoryChecked (deployment base processing)
      { inventory processing with componentName := fun _ => "unbound-owner" } = false := by
  rfl

lemma missing_policy_iface_is_rejected (base : MscNetwork)
    (processing : PacketProcessing.Inventory) :
    processingInventoryChecked (deployment base processing)
      { inventory processing with ifaces := [0] } = false := by
  rfl

lemma input_table_edit_changes_projected_rules (base : MscNetwork)
    (processing : PacketProcessing.Inventory) :
    let original := inventory processing
    let changed := { original with configuration.ip.inputRules := fun _ => [] }
    let network := MscNetwork.ofRecords base.devices interfaces
      { base.snapshot.toSnapshotObservations with processing := changed } base.architecture.toMscPolicy
    (network.policies.head?).map InterfacePolicy.rules = some [] ∧
      ((deployment base processing).policies.head?).map InterfacePolicy.rules = some rules := by
  exact ⟨rfl, rfl⟩

lemma nonempty_route_and_interfaces (processing : PacketProcessing.Inventory) :
    (inventory processing).configuration.ip.routes ≠ [] ∧ interfaces ≠ [] := by
  simp [inventory, interfaces]

end TDN.Deployments.DevicePipelineInventoryChecks
