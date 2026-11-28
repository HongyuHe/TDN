import TDN.Import.SnapshotLoader
import TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4_V13_SampleTrace
import TDN.Models.IngressToOutputReplyPairChecks
import TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4_V13

namespace TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4_V13

load_network_records responseSourceGuards : List (Nat × List PacketPolicy.PacketAclRule) from "../../data/evidence/DualStack_RedV4_GrayV4_BlackV4_V13_ReplyGuards.json" ["TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4_V13.responseSourceGuards"]

lemma all_input_interfaces_covered :
    SourceResponseGuards.TableDrivenGuardCoverage ifaces responseSourceGuards := by native_decide

lemma all_source_output_reply_pairs_checked :
    SourceResponseGuards.TableDrivenReplyChecks devices ifaces responseSourceGuards := by native_decide

theorem source_output_reply_layers
    {guard : Nat × List PacketPolicy.PacketAclRule} (guardMember : guard ∈ responseSourceGuards)
    {entry output : DataPlaneForwarding.IfaceData} (entryMember : entry ∈ ifaces)
    (entryOwner : entry.owner = guard.1) (inputExternal : entry.name ≠ "lo")
    (outputMember : output ∈ ifaces) (owner : output.owner = entry.owner)
    (outputExternal : output.name ≠ "lo") {auth : List Nat}
    (authenticated : auth ∈ DataPlaneForwarding.possibleAuthentications
      (DataPlaneForwarding.deviceAt devices entry.owner) entry)
    (original reply : PacketPolicy.Packet)
    (inputName : original.ingress = entry.name) (outputName : reply.egress = output.name)
    (inputAuth : original.matchedInboundPolicyIds = auth)
    (selectorBound : ∀ id ∈ auth, ∃ association ∈ (DataPlaneForwarding.deviceAt devices entry.owner).ingressPolicies,
      association.id = id ∧ association.matches original = true)
    (address : SourceResponseGuards.ValidSourceAddress original.source)
    (inputAccepted : Filter.evaluate (guard.2.map PacketPolicy.PacketAclRule.toFilter) .allow original = .allow)
    (outputAccepted : Filter.evaluate
      ((DataPlaneForwarding.deviceAt devices output.owner).outputRules.map PacketPolicy.PacketAclRule.toFilter) .deny reply = .allow)
    (returnsToSource : reply.destination = original.source)
    (protocol : KernelResponses.ResponseProtocol reply.protocol) :
    (if auth = [] then entry.stack else entry.stack.tail) = output.stack :=
  SourceResponseGuards.table_driven_reply_checks_preserve_layers
    devices ifaces responseSourceGuards all_source_output_reply_pairs_checked
    guardMember entryMember entryOwner inputExternal outputMember owner outputExternal authenticated
    original reply inputName outputName inputAuth selectorBound
    (SourceResponseGuards.table_driven_guard_coverage_excludes_fallback ifaces responseSourceGuards
      all_input_interfaces_covered guardMember entryMember entryOwner inputExternal original inputName address)
    inputAccepted outputAccepted returnsToSource protocol

end TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4_V13
