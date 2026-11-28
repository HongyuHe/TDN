import TDN

#check TDN.Requirements.Msc.nested_layer_protection_from_local_checks
#check TDN.Deployments.NestedProtection_Baseline.snapshot_rg007_ipsec_nested_layer_protection

#check TDN.Requirements.Msc.security_level_connectivity_from_forwarding
#check TDN.Deployments.SecurityLevelConnectivity_Baseline.snapshot_rg008_baseline_security_level_connectivity

#check TDN.Requirements.Msc.gray_firewall_path_coverage_from_edge_inventory_and_rule_atoms
#check TDN.Deployments.SnapshotProof_GrayFirewall.complete_model_rg013

#check TDN.Requirements.Msc.inner_tunnel_no_bypass_from_outbound_and_inbound_checks
#check TDN.Deployments.InnerTunnelNoBypass_Ipsec.snapshot_rg029_ipsec_inner_tunnel_no_bypass

#check TDN.Requirements.Msc.outer_tunnel_no_bypass_from_local_checks
#check TDN.Deployments.OuterTunnelNoBypass_Baseline.snapshot_rg030_baseline_outer_tunnel_no_bypass

#check TDN.Requirements.outer_firewall_placement_from_local_checks
#check TDN.Deployments.SnapshotProof_TopologyWaypointing.Baseline.configured_graph_rg034

#check TDN.Requirements.Msc.device_boundary_interface_filtering_from_checks
#check TDN.Deployments.Perimeter_Baseline.complete_native_boundary_policy

#check TDN.Requirements.Msc.ip_and_link_header_filtering_from_inventory_and_rule_atoms
#check TDN.Deployments.SnapshotProof_HeaderFiltering.routed_ipv4_rg038

#check TDN.Requirements.Msc.outer_gray_ipsec_policy_from_native_checks
#check TDN.Deployments.OuterToGray_Baseline.complete_outer_gray_policy

#check TDN.Requirements.Msc.gray_firewall_allowlist_from_native_ipsec_checks
#check TDN.Deployments.Perimeter_Baseline.complete_native_gray_firewall_allowlist

namespace TDN.Tests.RecordedArchitecture
open Compliance Deployments Requirements.Msc Perimeter_DeviceModel

private def baseline : MscNetwork :=
  { emptyDeploymentForChecks with architecture.networks := MtuSizing_Baseline.networks }

private def shared : MscNetwork :=
  { emptyDeploymentForChecks with architecture.networks := MtuSizing_Shared.networks }

private lemma baseline_well_formed : (Perimeter_Baseline.deployment baseline).WellFormed := by native_decide
private lemma shared_well_formed : (Perimeter_Shared.deployment shared).WellFormed := by native_decide

example : boundary_interface_filtering (Perimeter_Baseline.deployment baseline).architecture true
    (fun name => Perimeter_Baseline.firewallInternal.contains name) (localOuter Perimeter_Baseline.firewalls) :=
  Perimeter_Baseline.complete_native_boundary_policy baseline baseline_well_formed

example : boundary_interface_filtering (Perimeter_Shared.deployment shared).architecture true
    (fun name => Perimeter_Shared.firewallInternal.contains name) (localOuter Perimeter_Shared.firewalls) :=
  Perimeter_Shared.complete_native_boundary_policy shared shared_well_formed

example : gray_firewall_allowlist (Perimeter_Baseline.deployment baseline).architecture true :=
  Perimeter_Baseline.complete_native_gray_firewall_allowlist baseline baseline_well_formed

example : gray_firewall_allowlist (GrayFirewall_Shared.deployment shared).architecture true :=
  GrayFirewall_Shared.complete_native_gray_firewall_allowlist shared shared_well_formed

example : outer_gray_interface_policy (OuterToGray_Baseline.records.deployment baseline).architecture false :=
  OuterToGray_Baseline.complete_outer_gray_policy baseline (by native_decide)

example : outer_gray_interface_policy (OuterToGray_Shared.records.deployment shared).architecture false :=
  OuterToGray_Shared.complete_outer_gray_policy shared (by native_decide)

end TDN.Tests.RecordedArchitecture
