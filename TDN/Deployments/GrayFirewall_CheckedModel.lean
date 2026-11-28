import TDN.Import.CompiledDecide
import TDN.Deployments.GrayFirewall_IptablesChecks
import TDN.Requirements.OuterToGrayDevicePolicyBridge

set_option synthInstance.maxSize 16384

namespace TDN.Deployments.GrayFirewall_CheckedModel
open Compliance Requirements Requirements.Msc OuterToGray_DeviceModel Perimeter_DeviceModel GrayFirewall_IptablesChecks

lemma registered_model_from_finite_gray_checks (records : Records)
    (services : List ServiceRegistration) (endpoints : List RedServiceEndpoint)
    (controls : List BoundaryControlFlow) (base : MscNetwork)
    (wellFormed : (registeredDeployment records services endpoints base controls).WellFormed)
    (address : addressRecordsChecked (registeredDeployment records services endpoints base controls) = true)
    (structureChecked : ProcessingStructuralChecks (records.deployment base) records.inventory)
    (interfaceSelection : ∀ interface ∈ records.interfaces,
      records.ifaceIndex interface ∈ records.inventory.ifaces ∧
      records.inventory.ifaceName (records.ifaceIndex interface) = interface.id)
    (matchConditions : ∀ iface ∈ records.inventory.ifaces, DeviceProgramAtoms records.inventory iface)
    (ids : InterfaceIDsUnique records.interfaces)
    (core : GrayCoreChecks (registeredDeployment records services endpoints base controls)
      records.inventory records.pairs controls)
    (interfaces : ∀ interface ∈ records.interfaces,
      GrayInterfaceChecks (registeredDeployment records services endpoints base controls)
        records.inventory records.pairs interface)
    (permits : ∀ interface ∈ records.interfaces,
      GrayPermitChecks (registeredDeployment records services endpoints base controls)
        records.inventory records.pairs interface) (required : Bool) :
    gray_firewall_allowlist
      (registeredDeployment records services endpoints base controls).architecture required := by
  let net := registeredDeployment records services endpoints base controls
  obtain ⟨bindings, identifiers, observations, revocation, mechanisms, coverage, unique, ipv4, disjoint⟩ := core
  have coherent : net.ProcessingWellFormed :=
    records.processing_coherent_from_structure base structureChecked interfaceSelection matchConditions
  have udp : net.UDPBindingsWellFormed := by
    simp [MscNetwork.UDPBindingsWellFormed, NetworkSnapshot.UDPBindingsWellFormed, net, registeredDeployment, Records.deployment]
  have indices := device_policies_have_checked_indices net ids coherent.1
  apply gray_firewall_allowlist_from_native_ipsec_checks net wellFormed records.inventory rfl
    ⟨fun _ => 64, fun _ => 64⟩ rfl
    (by intro iface; exact ⟨by change 64 ≤ 255; native_decide, by change 64 ≤ 255; native_decide⟩)
    records.pairs address coherent udp indices bindings identifiers observations revocation
    rfl rfl mechanisms coverage unique ipv4
  · intro interface member role
    exact (interfaces interface member role).1
  · intro interface member role traffic
    exact declared_control_inventory_has_no_gray_firewall_approval net controls rfl disjoint interface member role traffic
  · intro interface member role traffic
    change ¬ False
    exact id
  · intro interface member role
    exact (interfaces interface member role).2.1
  · intro interface member role
    exact (interfaces interface member role).2.2.1
  · intro interface member role
    exact (interfaces interface member role).2.2.2.1
  · intro interface member role
    exact (interfaces interface member role).2.2.2.2.2
  · intro interface member role
    exact (interfaces interface member role).2.2.2.2.1
  · intro interface member role direction
    exact permits interface member role direction (by cases direction <;> simp)

end TDN.Deployments.GrayFirewall_CheckedModel
