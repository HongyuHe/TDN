import TDN.Requirements.CsfcRoleObligations

namespace TDN.Requirements.Msc
open Compliance

def security_level_connectivity {S A : Type} (context : ComplianceContext S A) : Prop :=
  red_network_connectivity context.deployment context.model
    context.authenticatedInnerPairs context.establishedInnerTunnels context.requiredConnectivity
    context.includedUnclassified ∧
  (∃ contexts, context ∈ contexts ∧ ReferencesClosed contexts) ∧
  ∀ network ∈ context.includedUnclassified, context.AllApplicableDuties (.enclaveNetwork network)

def outer_firewall_placement := @TDN.Requirements.graph_outer_firewall_placement

end TDN.Requirements.Msc
