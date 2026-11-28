import TDN.Deployments.GrayFirewall_BaselineChecks
import TDN.Deployments.GrayFirewall_CheckedModel

namespace TDN.Deployments.Perimeter_Baseline
open Compliance Requirements Requirements.Msc GrayFirewall_CheckedModel

theorem complete_native_gray_firewall_allowlist (base : MscNetwork)
    (wellFormed : (deployment base).WellFormed) :
    gray_firewall_allowlist (deployment base).architecture true := by
  exact registered_model_from_finite_gray_checks records services redEndpoints controls base wellFormed
    (address_inventory_checked base) (device_structure_checked base)
    interface_iface_selection_checked device_program_atoms_checked interface_ids_unique
    (gray_core_checked base) (gray_interfaces_checked base) (gray_permissions_checked base) true

end TDN.Deployments.Perimeter_Baseline
