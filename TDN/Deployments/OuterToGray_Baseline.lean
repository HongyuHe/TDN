import TDN.Import.CompiledDecide
import TDN.Deployments.OuterToGray_BaselineChecks
import TDN.Deployments.OuterToGray_BaselineBlockedTrafficTests

set_option synthInstance.maxSize 16384

namespace TDN.Deployments.OuterToGray_Baseline
open Compliance Requirements Requirements.Msc OuterToGray_DeviceModel

theorem complete_outer_gray_policy (base : MscNetwork)
    (wellFormed : (records.deployment base).WellFormed) :
    outer_gray_interface_policy (records.deployment base).architecture false := by
  have coherence := records.processing_coherent_from_structure base (device_structure_checked base)
    interface_iface_selection_checked device_program_atoms_checked
  have udpCoherence : (records.deployment base).UDPBindingsWellFormed := by unfold_check_parameters; native_decide
  exact outer_gray_ipsec_policy_from_native_checks (records.deployment base) wellFormed records.inventory rfl
    ⟨fun _ => 64, fun _ => 64⟩ rfl (by intro iface; exact ⟨by change 64 ≤ 255; native_decide, by change 64 ≤ 255; native_decide⟩) records.pairs
    (address_inventory_checked base) coherence udpCoherence
    (device_policies_have_checked_indices (records.deployment base) interface_ids_unique coherence.1)
    (inner_pair_bindings_checked base) ⟨rfl, no_workstations⟩ rfl rfl all_inner_tunnels_ipsec
    (inner_address_coverage_checked base) (fun _ _ impossible => impossible)
    (fun _ _ impossible => impossible) (local_endpoints_separate base) inner_endpoints_ipv4
    (outer_vpn_options_checked base) (outer_gray_ifaces_routed base) (outer_gray_allow_rules_checked base)
    (outer_gray_mtu_checked base)
    (fun interface member outer gray direction => outer_gray_forward_coverage_checked base interface member outer gray
      direction (by cases direction <;> simp))


theorem useful_framed_reply_is_eligible_and_accepted (base : MscNetwork) :
    (records.deployment base).PacketEligibleAt replyCase.interface .inbound .forward
        ((records.deployment base).Observe (replyCase.packet records)) ∧
      (records.deployment base).PermitsAtHook replyCase.interface.id .inbound .forward
        ((records.deployment base).Observe (replyCase.packet records)) :=
  framed_reply_is_eligible_and_accepted base interface_ids_unique

theorem useful_ike_with_radius_port_is_eligible_and_accepted (base : MscNetwork) :
    (records.deployment base).PacketEligibleAt collisionCase.interface .inbound .forward
        ((records.deployment base).Observe (collisionCase.packet records)) ∧
      (records.deployment base).PermitsAtHook collisionCase.interface.id .inbound .forward
        ((records.deployment base).Observe (collisionCase.packet records)) :=
  framed_ike_with_radius_port_is_eligible_and_accepted base interface_ids_unique

end TDN.Deployments.OuterToGray_Baseline
