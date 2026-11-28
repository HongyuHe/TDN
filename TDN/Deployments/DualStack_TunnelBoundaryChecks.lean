import TDN.Requirements.EncryptionComponentNoBypassSpec

import TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4_SampleTrace

import TDN.Deployments.DualStack_RedV4_GrayV4_BlackV6_SampleTrace

import TDN.Deployments.DualStack_RedV4_GrayV6_BlackV4_SampleTrace

import TDN.Deployments.DualStack_RedV4_GrayV6_BlackV6_SampleTrace

import TDN.Deployments.DualStack_RedV6_GrayV4_BlackV4_SampleTrace

import TDN.Deployments.DualStack_RedV6_GrayV4_BlackV6_SampleTrace

import TDN.Deployments.DualStack_RedV6_GrayV6_BlackV4_SampleTrace

import TDN.Deployments.DualStack_RedV6_GrayV6_BlackV6_SampleTrace

namespace TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4

open DataPlaneForwarding

set_option maxRecDepth 1000000


def boundaryIA := Requirements.mixedTunnelBoundary forwardingModel expectedEncapStack [12] [10] 1 5

lemma boundary_ia_inbound_tags : ∀ iface, config.owner iface = 5 →
    ∀ a ∈ config.ingressPolicies iface, a.tag = 1 := by
  have checked : ∀ a ∈ (deviceAt devices 5).ingressPolicies, a.tag = 1 := by native_decide
  intro iface owner a member
  change (ifaceAt ifaces iface).owner = 5 at owner
  change a ∈ (deviceAt devices (ifaceAt ifaces iface).owner).ingressPolicies at member
  rw [owner] at member
  exact checked a member

theorem boundary_ia_no_bypass : Requirements.BoundaryNoBypass boundaryIA :=
  Requirements.tunnel_boundary_from_local_stack_checks config expectedEncapStack [12] [10] 1 5
    local_stack_conditions boundary_ia_inbound_tags (by native_decide) (by native_decide)

lemma boundary_ia_recorded_outbound_gaps :
    rejectedRecordedSteps.filter (fun i => 4 ≤ i && i < 9) = [5] := by native_decide

def boundaryIB := Requirements.mixedTunnelBoundary forwardingModel expectedEncapStack [15] [13] 1 6

lemma boundary_ib_inbound_tags : ∀ iface, config.owner iface = 6 →
    ∀ a ∈ config.ingressPolicies iface, a.tag = 1 := by
  have checked : ∀ a ∈ (deviceAt devices 6).ingressPolicies, a.tag = 1 := by native_decide
  intro iface owner a member
  change (ifaceAt ifaces iface).owner = 6 at owner
  change a ∈ (deviceAt devices (ifaceAt ifaces iface).owner).ingressPolicies at member
  rw [owner] at member
  exact checked a member

theorem boundary_ib_no_bypass : Requirements.BoundaryNoBypass boundaryIB :=
  Requirements.tunnel_boundary_from_local_stack_checks config expectedEncapStack [15] [13] 1 6
    local_stack_conditions boundary_ib_inbound_tags (by native_decide) (by native_decide)

lemma boundary_ib_recorded_inbound_gaps :
    rejectedRecordedSteps.filter (fun i => 31 ≤ i && i < 35) = [32] := by native_decide

def boundaryOA := Requirements.mixedTunnelBoundary forwardingModel expectedEncapStack [17] [16] 2 7

lemma boundary_oa_inbound_tags : ∀ iface, config.owner iface = 7 →
    ∀ a ∈ config.ingressPolicies iface, a.tag = 2 := by
  have checked : ∀ a ∈ (deviceAt devices 7).ingressPolicies, a.tag = 2 := by native_decide
  intro iface owner a member
  change (ifaceAt ifaces iface).owner = 7 at owner
  change a ∈ (deviceAt devices (ifaceAt ifaces iface).owner).ingressPolicies at member
  rw [owner] at member
  exact checked a member

theorem boundary_oa_no_bypass : Requirements.BoundaryNoBypass boundaryOA :=
  Requirements.tunnel_boundary_from_local_stack_checks config expectedEncapStack [17] [16] 2 7
    local_stack_conditions boundary_oa_inbound_tags (by native_decide) (by native_decide)

lemma boundary_oa_recorded_outbound_gaps :
    rejectedRecordedSteps.filter (fun i => 10 ≤ i && i < 15) = [11] := by native_decide

def boundaryOB := Requirements.mixedTunnelBoundary forwardingModel expectedEncapStack [20] [19] 2 8

lemma boundary_ob_inbound_tags : ∀ iface, config.owner iface = 8 →
    ∀ a ∈ config.ingressPolicies iface, a.tag = 2 := by
  have checked : ∀ a ∈ (deviceAt devices 8).ingressPolicies, a.tag = 2 := by native_decide
  intro iface owner a member
  change (ifaceAt ifaces iface).owner = 8 at owner
  change a ∈ (deviceAt devices (ifaceAt ifaces iface).owner).ingressPolicies at member
  rw [owner] at member
  exact checked a member

theorem boundary_ob_no_bypass : Requirements.BoundaryNoBypass boundaryOB :=
  Requirements.tunnel_boundary_from_local_stack_checks config expectedEncapStack [20] [19] 2 8
    local_stack_conditions boundary_ob_inbound_tags (by native_decide) (by native_decide)

lemma boundary_ob_recorded_inbound_gaps :
    rejectedRecordedSteps.filter (fun i => 26 ≤ i && i < 30) = [27] := by native_decide

end TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4

namespace TDN.Deployments.DualStack_RedV4_GrayV4_BlackV6

open DataPlaneForwarding

set_option maxRecDepth 1000000


def boundaryIA := Requirements.mixedTunnelBoundary forwardingModel expectedEncapStack [12] [10] 1 5

lemma boundary_ia_inbound_tags : ∀ iface, config.owner iface = 5 →
    ∀ a ∈ config.ingressPolicies iface, a.tag = 1 := by
  have checked : ∀ a ∈ (deviceAt devices 5).ingressPolicies, a.tag = 1 := by native_decide
  intro iface owner a member
  change (ifaceAt ifaces iface).owner = 5 at owner
  change a ∈ (deviceAt devices (ifaceAt ifaces iface).owner).ingressPolicies at member
  rw [owner] at member
  exact checked a member

theorem boundary_ia_no_bypass : Requirements.BoundaryNoBypass boundaryIA :=
  Requirements.tunnel_boundary_from_local_stack_checks config expectedEncapStack [12] [10] 1 5
    local_stack_conditions boundary_ia_inbound_tags (by native_decide) (by native_decide)

lemma boundary_ia_recorded_outbound_gaps :
    rejectedRecordedSteps.filter (fun i => 4 ≤ i && i < 9) = [5] := by native_decide

def boundaryIB := Requirements.mixedTunnelBoundary forwardingModel expectedEncapStack [15] [13] 1 6

lemma boundary_ib_inbound_tags : ∀ iface, config.owner iface = 6 →
    ∀ a ∈ config.ingressPolicies iface, a.tag = 1 := by
  have checked : ∀ a ∈ (deviceAt devices 6).ingressPolicies, a.tag = 1 := by native_decide
  intro iface owner a member
  change (ifaceAt ifaces iface).owner = 6 at owner
  change a ∈ (deviceAt devices (ifaceAt ifaces iface).owner).ingressPolicies at member
  rw [owner] at member
  exact checked a member

theorem boundary_ib_no_bypass : Requirements.BoundaryNoBypass boundaryIB :=
  Requirements.tunnel_boundary_from_local_stack_checks config expectedEncapStack [15] [13] 1 6
    local_stack_conditions boundary_ib_inbound_tags (by native_decide) (by native_decide)

lemma boundary_ib_recorded_inbound_gaps :
    rejectedRecordedSteps.filter (fun i => 31 ≤ i && i < 35) = [32] := by native_decide

def boundaryOA := Requirements.mixedTunnelBoundary forwardingModel expectedEncapStack [17] [16] 2 7

lemma boundary_oa_inbound_tags : ∀ iface, config.owner iface = 7 →
    ∀ a ∈ config.ingressPolicies iface, a.tag = 2 := by
  have checked : ∀ a ∈ (deviceAt devices 7).ingressPolicies, a.tag = 2 := by native_decide
  intro iface owner a member
  change (ifaceAt ifaces iface).owner = 7 at owner
  change a ∈ (deviceAt devices (ifaceAt ifaces iface).owner).ingressPolicies at member
  rw [owner] at member
  exact checked a member

theorem boundary_oa_no_bypass : Requirements.BoundaryNoBypass boundaryOA :=
  Requirements.tunnel_boundary_from_local_stack_checks config expectedEncapStack [17] [16] 2 7
    local_stack_conditions boundary_oa_inbound_tags (by native_decide) (by native_decide)

lemma boundary_oa_recorded_outbound_gaps :
    rejectedRecordedSteps.filter (fun i => 10 ≤ i && i < 15) = [11] := by native_decide

def boundaryOB := Requirements.mixedTunnelBoundary forwardingModel expectedEncapStack [20] [19] 2 8

lemma boundary_ob_inbound_tags : ∀ iface, config.owner iface = 8 →
    ∀ a ∈ config.ingressPolicies iface, a.tag = 2 := by
  have checked : ∀ a ∈ (deviceAt devices 8).ingressPolicies, a.tag = 2 := by native_decide
  intro iface owner a member
  change (ifaceAt ifaces iface).owner = 8 at owner
  change a ∈ (deviceAt devices (ifaceAt ifaces iface).owner).ingressPolicies at member
  rw [owner] at member
  exact checked a member

theorem boundary_ob_no_bypass : Requirements.BoundaryNoBypass boundaryOB :=
  Requirements.tunnel_boundary_from_local_stack_checks config expectedEncapStack [20] [19] 2 8
    local_stack_conditions boundary_ob_inbound_tags (by native_decide) (by native_decide)

lemma boundary_ob_recorded_inbound_gaps :
    rejectedRecordedSteps.filter (fun i => 26 ≤ i && i < 30) = [27] := by native_decide

end TDN.Deployments.DualStack_RedV4_GrayV4_BlackV6

namespace TDN.Deployments.DualStack_RedV4_GrayV6_BlackV4

open DataPlaneForwarding

set_option maxRecDepth 1000000


def boundaryIA := Requirements.mixedTunnelBoundary forwardingModel expectedEncapStack [12] [10] 1 5

lemma boundary_ia_inbound_tags : ∀ iface, config.owner iface = 5 →
    ∀ a ∈ config.ingressPolicies iface, a.tag = 1 := by
  have checked : ∀ a ∈ (deviceAt devices 5).ingressPolicies, a.tag = 1 := by native_decide
  intro iface owner a member
  change (ifaceAt ifaces iface).owner = 5 at owner
  change a ∈ (deviceAt devices (ifaceAt ifaces iface).owner).ingressPolicies at member
  rw [owner] at member
  exact checked a member

theorem boundary_ia_no_bypass : Requirements.BoundaryNoBypass boundaryIA :=
  Requirements.tunnel_boundary_from_local_stack_checks config expectedEncapStack [12] [10] 1 5
    local_stack_conditions boundary_ia_inbound_tags (by native_decide) (by native_decide)

lemma boundary_ia_recorded_outbound_gaps :
    rejectedRecordedSteps.filter (fun i => 4 ≤ i && i < 9) = [5] := by native_decide

def boundaryIB := Requirements.mixedTunnelBoundary forwardingModel expectedEncapStack [15] [13] 1 6

lemma boundary_ib_inbound_tags : ∀ iface, config.owner iface = 6 →
    ∀ a ∈ config.ingressPolicies iface, a.tag = 1 := by
  have checked : ∀ a ∈ (deviceAt devices 6).ingressPolicies, a.tag = 1 := by native_decide
  intro iface owner a member
  change (ifaceAt ifaces iface).owner = 6 at owner
  change a ∈ (deviceAt devices (ifaceAt ifaces iface).owner).ingressPolicies at member
  rw [owner] at member
  exact checked a member

theorem boundary_ib_no_bypass : Requirements.BoundaryNoBypass boundaryIB :=
  Requirements.tunnel_boundary_from_local_stack_checks config expectedEncapStack [15] [13] 1 6
    local_stack_conditions boundary_ib_inbound_tags (by native_decide) (by native_decide)

lemma boundary_ib_recorded_inbound_gaps :
    rejectedRecordedSteps.filter (fun i => 31 ≤ i && i < 35) = [32] := by native_decide

def boundaryOA := Requirements.mixedTunnelBoundary forwardingModel expectedEncapStack [17] [16] 2 7

lemma boundary_oa_inbound_tags : ∀ iface, config.owner iface = 7 →
    ∀ a ∈ config.ingressPolicies iface, a.tag = 2 := by
  have checked : ∀ a ∈ (deviceAt devices 7).ingressPolicies, a.tag = 2 := by native_decide
  intro iface owner a member
  change (ifaceAt ifaces iface).owner = 7 at owner
  change a ∈ (deviceAt devices (ifaceAt ifaces iface).owner).ingressPolicies at member
  rw [owner] at member
  exact checked a member

theorem boundary_oa_no_bypass : Requirements.BoundaryNoBypass boundaryOA :=
  Requirements.tunnel_boundary_from_local_stack_checks config expectedEncapStack [17] [16] 2 7
    local_stack_conditions boundary_oa_inbound_tags (by native_decide) (by native_decide)

lemma boundary_oa_recorded_outbound_gaps :
    rejectedRecordedSteps.filter (fun i => 10 ≤ i && i < 15) = [11] := by native_decide

def boundaryOB := Requirements.mixedTunnelBoundary forwardingModel expectedEncapStack [20] [19] 2 8

lemma boundary_ob_inbound_tags : ∀ iface, config.owner iface = 8 →
    ∀ a ∈ config.ingressPolicies iface, a.tag = 2 := by
  have checked : ∀ a ∈ (deviceAt devices 8).ingressPolicies, a.tag = 2 := by native_decide
  intro iface owner a member
  change (ifaceAt ifaces iface).owner = 8 at owner
  change a ∈ (deviceAt devices (ifaceAt ifaces iface).owner).ingressPolicies at member
  rw [owner] at member
  exact checked a member

theorem boundary_ob_no_bypass : Requirements.BoundaryNoBypass boundaryOB :=
  Requirements.tunnel_boundary_from_local_stack_checks config expectedEncapStack [20] [19] 2 8
    local_stack_conditions boundary_ob_inbound_tags (by native_decide) (by native_decide)

lemma boundary_ob_recorded_inbound_gaps :
    rejectedRecordedSteps.filter (fun i => 26 ≤ i && i < 30) = [27] := by native_decide

end TDN.Deployments.DualStack_RedV4_GrayV6_BlackV4

namespace TDN.Deployments.DualStack_RedV4_GrayV6_BlackV6

open DataPlaneForwarding

set_option maxRecDepth 1000000


def boundaryIA := Requirements.mixedTunnelBoundary forwardingModel expectedEncapStack [12] [10] 1 5

lemma boundary_ia_inbound_tags : ∀ iface, config.owner iface = 5 →
    ∀ a ∈ config.ingressPolicies iface, a.tag = 1 := by
  have checked : ∀ a ∈ (deviceAt devices 5).ingressPolicies, a.tag = 1 := by native_decide
  intro iface owner a member
  change (ifaceAt ifaces iface).owner = 5 at owner
  change a ∈ (deviceAt devices (ifaceAt ifaces iface).owner).ingressPolicies at member
  rw [owner] at member
  exact checked a member

theorem boundary_ia_no_bypass : Requirements.BoundaryNoBypass boundaryIA :=
  Requirements.tunnel_boundary_from_local_stack_checks config expectedEncapStack [12] [10] 1 5
    local_stack_conditions boundary_ia_inbound_tags (by native_decide) (by native_decide)

lemma boundary_ia_recorded_outbound_gaps :
    rejectedRecordedSteps.filter (fun i => 4 ≤ i && i < 9) = [5] := by native_decide

def boundaryIB := Requirements.mixedTunnelBoundary forwardingModel expectedEncapStack [15] [13] 1 6

lemma boundary_ib_inbound_tags : ∀ iface, config.owner iface = 6 →
    ∀ a ∈ config.ingressPolicies iface, a.tag = 1 := by
  have checked : ∀ a ∈ (deviceAt devices 6).ingressPolicies, a.tag = 1 := by native_decide
  intro iface owner a member
  change (ifaceAt ifaces iface).owner = 6 at owner
  change a ∈ (deviceAt devices (ifaceAt ifaces iface).owner).ingressPolicies at member
  rw [owner] at member
  exact checked a member

theorem boundary_ib_no_bypass : Requirements.BoundaryNoBypass boundaryIB :=
  Requirements.tunnel_boundary_from_local_stack_checks config expectedEncapStack [15] [13] 1 6
    local_stack_conditions boundary_ib_inbound_tags (by native_decide) (by native_decide)

lemma boundary_ib_recorded_inbound_gaps :
    rejectedRecordedSteps.filter (fun i => 31 ≤ i && i < 35) = [32] := by native_decide

def boundaryOA := Requirements.mixedTunnelBoundary forwardingModel expectedEncapStack [17] [16] 2 7

lemma boundary_oa_inbound_tags : ∀ iface, config.owner iface = 7 →
    ∀ a ∈ config.ingressPolicies iface, a.tag = 2 := by
  have checked : ∀ a ∈ (deviceAt devices 7).ingressPolicies, a.tag = 2 := by native_decide
  intro iface owner a member
  change (ifaceAt ifaces iface).owner = 7 at owner
  change a ∈ (deviceAt devices (ifaceAt ifaces iface).owner).ingressPolicies at member
  rw [owner] at member
  exact checked a member

theorem boundary_oa_no_bypass : Requirements.BoundaryNoBypass boundaryOA :=
  Requirements.tunnel_boundary_from_local_stack_checks config expectedEncapStack [17] [16] 2 7
    local_stack_conditions boundary_oa_inbound_tags (by native_decide) (by native_decide)

lemma boundary_oa_recorded_outbound_gaps :
    rejectedRecordedSteps.filter (fun i => 10 ≤ i && i < 15) = [11] := by native_decide

def boundaryOB := Requirements.mixedTunnelBoundary forwardingModel expectedEncapStack [20] [19] 2 8

lemma boundary_ob_inbound_tags : ∀ iface, config.owner iface = 8 →
    ∀ a ∈ config.ingressPolicies iface, a.tag = 2 := by
  have checked : ∀ a ∈ (deviceAt devices 8).ingressPolicies, a.tag = 2 := by native_decide
  intro iface owner a member
  change (ifaceAt ifaces iface).owner = 8 at owner
  change a ∈ (deviceAt devices (ifaceAt ifaces iface).owner).ingressPolicies at member
  rw [owner] at member
  exact checked a member

theorem boundary_ob_no_bypass : Requirements.BoundaryNoBypass boundaryOB :=
  Requirements.tunnel_boundary_from_local_stack_checks config expectedEncapStack [20] [19] 2 8
    local_stack_conditions boundary_ob_inbound_tags (by native_decide) (by native_decide)

lemma boundary_ob_recorded_inbound_gaps :
    rejectedRecordedSteps.filter (fun i => 26 ≤ i && i < 30) = [27] := by native_decide

end TDN.Deployments.DualStack_RedV4_GrayV6_BlackV6

namespace TDN.Deployments.DualStack_RedV6_GrayV4_BlackV4

open DataPlaneForwarding

set_option maxRecDepth 1000000


def boundaryIA := Requirements.mixedTunnelBoundary forwardingModel expectedEncapStack [12] [10] 1 5

lemma boundary_ia_inbound_tags : ∀ iface, config.owner iface = 5 →
    ∀ a ∈ config.ingressPolicies iface, a.tag = 1 := by
  have checked : ∀ a ∈ (deviceAt devices 5).ingressPolicies, a.tag = 1 := by native_decide
  intro iface owner a member
  change (ifaceAt ifaces iface).owner = 5 at owner
  change a ∈ (deviceAt devices (ifaceAt ifaces iface).owner).ingressPolicies at member
  rw [owner] at member
  exact checked a member

theorem boundary_ia_no_bypass : Requirements.BoundaryNoBypass boundaryIA :=
  Requirements.tunnel_boundary_from_local_stack_checks config expectedEncapStack [12] [10] 1 5
    local_stack_conditions boundary_ia_inbound_tags (by native_decide) (by native_decide)

lemma boundary_ia_recorded_outbound_gaps :
    rejectedRecordedSteps.filter (fun i => 4 ≤ i && i < 9) = [5] := by native_decide

def boundaryIB := Requirements.mixedTunnelBoundary forwardingModel expectedEncapStack [15] [13] 1 6

lemma boundary_ib_inbound_tags : ∀ iface, config.owner iface = 6 →
    ∀ a ∈ config.ingressPolicies iface, a.tag = 1 := by
  have checked : ∀ a ∈ (deviceAt devices 6).ingressPolicies, a.tag = 1 := by native_decide
  intro iface owner a member
  change (ifaceAt ifaces iface).owner = 6 at owner
  change a ∈ (deviceAt devices (ifaceAt ifaces iface).owner).ingressPolicies at member
  rw [owner] at member
  exact checked a member

theorem boundary_ib_no_bypass : Requirements.BoundaryNoBypass boundaryIB :=
  Requirements.tunnel_boundary_from_local_stack_checks config expectedEncapStack [15] [13] 1 6
    local_stack_conditions boundary_ib_inbound_tags (by native_decide) (by native_decide)

lemma boundary_ib_recorded_inbound_gaps :
    rejectedRecordedSteps.filter (fun i => 31 ≤ i && i < 35) = [32] := by native_decide

def boundaryOA := Requirements.mixedTunnelBoundary forwardingModel expectedEncapStack [17] [16] 2 7

lemma boundary_oa_inbound_tags : ∀ iface, config.owner iface = 7 →
    ∀ a ∈ config.ingressPolicies iface, a.tag = 2 := by
  have checked : ∀ a ∈ (deviceAt devices 7).ingressPolicies, a.tag = 2 := by native_decide
  intro iface owner a member
  change (ifaceAt ifaces iface).owner = 7 at owner
  change a ∈ (deviceAt devices (ifaceAt ifaces iface).owner).ingressPolicies at member
  rw [owner] at member
  exact checked a member

theorem boundary_oa_no_bypass : Requirements.BoundaryNoBypass boundaryOA :=
  Requirements.tunnel_boundary_from_local_stack_checks config expectedEncapStack [17] [16] 2 7
    local_stack_conditions boundary_oa_inbound_tags (by native_decide) (by native_decide)

lemma boundary_oa_recorded_outbound_gaps :
    rejectedRecordedSteps.filter (fun i => 10 ≤ i && i < 15) = [11] := by native_decide

def boundaryOB := Requirements.mixedTunnelBoundary forwardingModel expectedEncapStack [20] [19] 2 8

lemma boundary_ob_inbound_tags : ∀ iface, config.owner iface = 8 →
    ∀ a ∈ config.ingressPolicies iface, a.tag = 2 := by
  have checked : ∀ a ∈ (deviceAt devices 8).ingressPolicies, a.tag = 2 := by native_decide
  intro iface owner a member
  change (ifaceAt ifaces iface).owner = 8 at owner
  change a ∈ (deviceAt devices (ifaceAt ifaces iface).owner).ingressPolicies at member
  rw [owner] at member
  exact checked a member

theorem boundary_ob_no_bypass : Requirements.BoundaryNoBypass boundaryOB :=
  Requirements.tunnel_boundary_from_local_stack_checks config expectedEncapStack [20] [19] 2 8
    local_stack_conditions boundary_ob_inbound_tags (by native_decide) (by native_decide)

lemma boundary_ob_recorded_inbound_gaps :
    rejectedRecordedSteps.filter (fun i => 26 ≤ i && i < 30) = [27] := by native_decide

end TDN.Deployments.DualStack_RedV6_GrayV4_BlackV4

namespace TDN.Deployments.DualStack_RedV6_GrayV4_BlackV6

open DataPlaneForwarding

set_option maxRecDepth 1000000


def boundaryIA := Requirements.mixedTunnelBoundary forwardingModel expectedEncapStack [12] [10] 1 5

lemma boundary_ia_inbound_tags : ∀ iface, config.owner iface = 5 →
    ∀ a ∈ config.ingressPolicies iface, a.tag = 1 := by
  have checked : ∀ a ∈ (deviceAt devices 5).ingressPolicies, a.tag = 1 := by native_decide
  intro iface owner a member
  change (ifaceAt ifaces iface).owner = 5 at owner
  change a ∈ (deviceAt devices (ifaceAt ifaces iface).owner).ingressPolicies at member
  rw [owner] at member
  exact checked a member

theorem boundary_ia_no_bypass : Requirements.BoundaryNoBypass boundaryIA :=
  Requirements.tunnel_boundary_from_local_stack_checks config expectedEncapStack [12] [10] 1 5
    local_stack_conditions boundary_ia_inbound_tags (by native_decide) (by native_decide)

lemma boundary_ia_recorded_outbound_gaps :
    rejectedRecordedSteps.filter (fun i => 4 ≤ i && i < 9) = [5] := by native_decide

def boundaryIB := Requirements.mixedTunnelBoundary forwardingModel expectedEncapStack [15] [13] 1 6

lemma boundary_ib_inbound_tags : ∀ iface, config.owner iface = 6 →
    ∀ a ∈ config.ingressPolicies iface, a.tag = 1 := by
  have checked : ∀ a ∈ (deviceAt devices 6).ingressPolicies, a.tag = 1 := by native_decide
  intro iface owner a member
  change (ifaceAt ifaces iface).owner = 6 at owner
  change a ∈ (deviceAt devices (ifaceAt ifaces iface).owner).ingressPolicies at member
  rw [owner] at member
  exact checked a member

theorem boundary_ib_no_bypass : Requirements.BoundaryNoBypass boundaryIB :=
  Requirements.tunnel_boundary_from_local_stack_checks config expectedEncapStack [15] [13] 1 6
    local_stack_conditions boundary_ib_inbound_tags (by native_decide) (by native_decide)

lemma boundary_ib_recorded_inbound_gaps :
    rejectedRecordedSteps.filter (fun i => 31 ≤ i && i < 35) = [32] := by native_decide

def boundaryOA := Requirements.mixedTunnelBoundary forwardingModel expectedEncapStack [17] [16] 2 7

lemma boundary_oa_inbound_tags : ∀ iface, config.owner iface = 7 →
    ∀ a ∈ config.ingressPolicies iface, a.tag = 2 := by
  have checked : ∀ a ∈ (deviceAt devices 7).ingressPolicies, a.tag = 2 := by native_decide
  intro iface owner a member
  change (ifaceAt ifaces iface).owner = 7 at owner
  change a ∈ (deviceAt devices (ifaceAt ifaces iface).owner).ingressPolicies at member
  rw [owner] at member
  exact checked a member

theorem boundary_oa_no_bypass : Requirements.BoundaryNoBypass boundaryOA :=
  Requirements.tunnel_boundary_from_local_stack_checks config expectedEncapStack [17] [16] 2 7
    local_stack_conditions boundary_oa_inbound_tags (by native_decide) (by native_decide)

lemma boundary_oa_recorded_outbound_gaps :
    rejectedRecordedSteps.filter (fun i => 10 ≤ i && i < 15) = [11] := by native_decide

def boundaryOB := Requirements.mixedTunnelBoundary forwardingModel expectedEncapStack [20] [19] 2 8

lemma boundary_ob_inbound_tags : ∀ iface, config.owner iface = 8 →
    ∀ a ∈ config.ingressPolicies iface, a.tag = 2 := by
  have checked : ∀ a ∈ (deviceAt devices 8).ingressPolicies, a.tag = 2 := by native_decide
  intro iface owner a member
  change (ifaceAt ifaces iface).owner = 8 at owner
  change a ∈ (deviceAt devices (ifaceAt ifaces iface).owner).ingressPolicies at member
  rw [owner] at member
  exact checked a member

theorem boundary_ob_no_bypass : Requirements.BoundaryNoBypass boundaryOB :=
  Requirements.tunnel_boundary_from_local_stack_checks config expectedEncapStack [20] [19] 2 8
    local_stack_conditions boundary_ob_inbound_tags (by native_decide) (by native_decide)

lemma boundary_ob_recorded_inbound_gaps :
    rejectedRecordedSteps.filter (fun i => 26 ≤ i && i < 30) = [27] := by native_decide

end TDN.Deployments.DualStack_RedV6_GrayV4_BlackV6

namespace TDN.Deployments.DualStack_RedV6_GrayV6_BlackV4

open DataPlaneForwarding

set_option maxRecDepth 1000000


def boundaryIA := Requirements.mixedTunnelBoundary forwardingModel expectedEncapStack [12] [10] 1 5

lemma boundary_ia_inbound_tags : ∀ iface, config.owner iface = 5 →
    ∀ a ∈ config.ingressPolicies iface, a.tag = 1 := by
  have checked : ∀ a ∈ (deviceAt devices 5).ingressPolicies, a.tag = 1 := by native_decide
  intro iface owner a member
  change (ifaceAt ifaces iface).owner = 5 at owner
  change a ∈ (deviceAt devices (ifaceAt ifaces iface).owner).ingressPolicies at member
  rw [owner] at member
  exact checked a member

theorem boundary_ia_no_bypass : Requirements.BoundaryNoBypass boundaryIA :=
  Requirements.tunnel_boundary_from_local_stack_checks config expectedEncapStack [12] [10] 1 5
    local_stack_conditions boundary_ia_inbound_tags (by native_decide) (by native_decide)

lemma boundary_ia_recorded_outbound_gaps :
    rejectedRecordedSteps.filter (fun i => 4 ≤ i && i < 9) = [5] := by native_decide

def boundaryIB := Requirements.mixedTunnelBoundary forwardingModel expectedEncapStack [15] [13] 1 6

lemma boundary_ib_inbound_tags : ∀ iface, config.owner iface = 6 →
    ∀ a ∈ config.ingressPolicies iface, a.tag = 1 := by
  have checked : ∀ a ∈ (deviceAt devices 6).ingressPolicies, a.tag = 1 := by native_decide
  intro iface owner a member
  change (ifaceAt ifaces iface).owner = 6 at owner
  change a ∈ (deviceAt devices (ifaceAt ifaces iface).owner).ingressPolicies at member
  rw [owner] at member
  exact checked a member

theorem boundary_ib_no_bypass : Requirements.BoundaryNoBypass boundaryIB :=
  Requirements.tunnel_boundary_from_local_stack_checks config expectedEncapStack [15] [13] 1 6
    local_stack_conditions boundary_ib_inbound_tags (by native_decide) (by native_decide)

lemma boundary_ib_recorded_inbound_gaps :
    rejectedRecordedSteps.filter (fun i => 31 ≤ i && i < 35) = [32] := by native_decide

def boundaryOA := Requirements.mixedTunnelBoundary forwardingModel expectedEncapStack [17] [16] 2 7

lemma boundary_oa_inbound_tags : ∀ iface, config.owner iface = 7 →
    ∀ a ∈ config.ingressPolicies iface, a.tag = 2 := by
  have checked : ∀ a ∈ (deviceAt devices 7).ingressPolicies, a.tag = 2 := by native_decide
  intro iface owner a member
  change (ifaceAt ifaces iface).owner = 7 at owner
  change a ∈ (deviceAt devices (ifaceAt ifaces iface).owner).ingressPolicies at member
  rw [owner] at member
  exact checked a member

theorem boundary_oa_no_bypass : Requirements.BoundaryNoBypass boundaryOA :=
  Requirements.tunnel_boundary_from_local_stack_checks config expectedEncapStack [17] [16] 2 7
    local_stack_conditions boundary_oa_inbound_tags (by native_decide) (by native_decide)

lemma boundary_oa_recorded_outbound_gaps :
    rejectedRecordedSteps.filter (fun i => 10 ≤ i && i < 15) = [11] := by native_decide

def boundaryOB := Requirements.mixedTunnelBoundary forwardingModel expectedEncapStack [20] [19] 2 8

lemma boundary_ob_inbound_tags : ∀ iface, config.owner iface = 8 →
    ∀ a ∈ config.ingressPolicies iface, a.tag = 2 := by
  have checked : ∀ a ∈ (deviceAt devices 8).ingressPolicies, a.tag = 2 := by native_decide
  intro iface owner a member
  change (ifaceAt ifaces iface).owner = 8 at owner
  change a ∈ (deviceAt devices (ifaceAt ifaces iface).owner).ingressPolicies at member
  rw [owner] at member
  exact checked a member

theorem boundary_ob_no_bypass : Requirements.BoundaryNoBypass boundaryOB :=
  Requirements.tunnel_boundary_from_local_stack_checks config expectedEncapStack [20] [19] 2 8
    local_stack_conditions boundary_ob_inbound_tags (by native_decide) (by native_decide)

lemma boundary_ob_recorded_inbound_gaps :
    rejectedRecordedSteps.filter (fun i => 26 ≤ i && i < 30) = [27] := by native_decide

end TDN.Deployments.DualStack_RedV6_GrayV6_BlackV4

namespace TDN.Deployments.DualStack_RedV6_GrayV6_BlackV6

open DataPlaneForwarding

set_option maxRecDepth 1000000


def boundaryIA := Requirements.mixedTunnelBoundary forwardingModel expectedEncapStack [12] [10] 1 5

lemma boundary_ia_inbound_tags : ∀ iface, config.owner iface = 5 →
    ∀ a ∈ config.ingressPolicies iface, a.tag = 1 := by
  have checked : ∀ a ∈ (deviceAt devices 5).ingressPolicies, a.tag = 1 := by native_decide
  intro iface owner a member
  change (ifaceAt ifaces iface).owner = 5 at owner
  change a ∈ (deviceAt devices (ifaceAt ifaces iface).owner).ingressPolicies at member
  rw [owner] at member
  exact checked a member

theorem boundary_ia_no_bypass : Requirements.BoundaryNoBypass boundaryIA :=
  Requirements.tunnel_boundary_from_local_stack_checks config expectedEncapStack [12] [10] 1 5
    local_stack_conditions boundary_ia_inbound_tags (by native_decide) (by native_decide)

lemma boundary_ia_recorded_outbound_gaps :
    rejectedRecordedSteps.filter (fun i => 4 ≤ i && i < 9) = [5] := by native_decide

def boundaryIB := Requirements.mixedTunnelBoundary forwardingModel expectedEncapStack [15] [13] 1 6

lemma boundary_ib_inbound_tags : ∀ iface, config.owner iface = 6 →
    ∀ a ∈ config.ingressPolicies iface, a.tag = 1 := by
  have checked : ∀ a ∈ (deviceAt devices 6).ingressPolicies, a.tag = 1 := by native_decide
  intro iface owner a member
  change (ifaceAt ifaces iface).owner = 6 at owner
  change a ∈ (deviceAt devices (ifaceAt ifaces iface).owner).ingressPolicies at member
  rw [owner] at member
  exact checked a member

theorem boundary_ib_no_bypass : Requirements.BoundaryNoBypass boundaryIB :=
  Requirements.tunnel_boundary_from_local_stack_checks config expectedEncapStack [15] [13] 1 6
    local_stack_conditions boundary_ib_inbound_tags (by native_decide) (by native_decide)

lemma boundary_ib_recorded_inbound_gaps :
    rejectedRecordedSteps.filter (fun i => 31 ≤ i && i < 35) = [32] := by native_decide

def boundaryOA := Requirements.mixedTunnelBoundary forwardingModel expectedEncapStack [17] [16] 2 7

lemma boundary_oa_inbound_tags : ∀ iface, config.owner iface = 7 →
    ∀ a ∈ config.ingressPolicies iface, a.tag = 2 := by
  have checked : ∀ a ∈ (deviceAt devices 7).ingressPolicies, a.tag = 2 := by native_decide
  intro iface owner a member
  change (ifaceAt ifaces iface).owner = 7 at owner
  change a ∈ (deviceAt devices (ifaceAt ifaces iface).owner).ingressPolicies at member
  rw [owner] at member
  exact checked a member

theorem boundary_oa_no_bypass : Requirements.BoundaryNoBypass boundaryOA :=
  Requirements.tunnel_boundary_from_local_stack_checks config expectedEncapStack [17] [16] 2 7
    local_stack_conditions boundary_oa_inbound_tags (by native_decide) (by native_decide)

lemma boundary_oa_recorded_outbound_gaps :
    rejectedRecordedSteps.filter (fun i => 10 ≤ i && i < 15) = [11] := by native_decide

def boundaryOB := Requirements.mixedTunnelBoundary forwardingModel expectedEncapStack [20] [19] 2 8

lemma boundary_ob_inbound_tags : ∀ iface, config.owner iface = 8 →
    ∀ a ∈ config.ingressPolicies iface, a.tag = 2 := by
  have checked : ∀ a ∈ (deviceAt devices 8).ingressPolicies, a.tag = 2 := by native_decide
  intro iface owner a member
  change (ifaceAt ifaces iface).owner = 8 at owner
  change a ∈ (deviceAt devices (ifaceAt ifaces iface).owner).ingressPolicies at member
  rw [owner] at member
  exact checked a member

theorem boundary_ob_no_bypass : Requirements.BoundaryNoBypass boundaryOB :=
  Requirements.tunnel_boundary_from_local_stack_checks config expectedEncapStack [20] [19] 2 8
    local_stack_conditions boundary_ob_inbound_tags (by native_decide) (by native_decide)

lemma boundary_ob_recorded_inbound_gaps :
    rejectedRecordedSteps.filter (fun i => 26 ≤ i && i < 30) = [27] := by native_decide

end TDN.Deployments.DualStack_RedV6_GrayV6_BlackV6
