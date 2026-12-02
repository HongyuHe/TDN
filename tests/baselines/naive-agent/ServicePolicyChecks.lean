import TDN.Import.SnapshotLoader
import TDN.Tools.BenchmarkRuntime

namespace TDN.Benchmark.ServicePolicy

load_network_records chains : List Chain from "evidence.json" ["chains"]
load_network_records diagram : Diagram from "evidence.json" ["diagram"]
load_network_records outcomes : List (List Outcome) from "evidence.json" ["outcomes"]
load_network_records registeredPanel : Bool from "evidence.json" ["registeredPanel"]
load_network_records checkIPv4Options : Bool from "evidence.json" ["checkIPv4Options"]

set_option Elab.async false
run_cmd do Lean.logInfo m!"TDN_BEGIN {← IO.monoNanosNow}"

lemma compiled_policy_checked : checkBatch chains diagram outcomes = true := by native_decide

lemma gray_http_only_for_inner_revocation : checks chains outcomes "MSC-PF-25" = true := by native_decide
lemma gray_permits_required_ike : checks chains outcomes "MSC-PF-23" = true := by native_decide
lemma inner_gray_admits_only_approved_services : checks chains outcomes "MSC-PF-5" = true := by native_decide
lemma outer_gray_checks_source_interface : checks chains outcomes "MSC-PF-18" = true := by native_decide
lemma outer_black_uses_intended_peers : checks chains outcomes "MSC-OR-10" = true := by native_decide
lemma selected_outer_ipv4_options_are_dropped : checkIPv4Options → checks chains outcomes "MSC-PF-10" = true := by native_decide
lemma outer_gray_denies_unapproved_traffic : registeredPanel → checks chains outcomes "MSC-PF-20" = true := by native_decide
lemma gray_management_requires_management_interface : registeredPanel → checks chains outcomes "MSC-PF-27" = true := by native_decide

theorem captured_clause_is_satisfied (clause : String) (passed : checks chains outcomes clause = true) :
    ClauseHolds chains clause :=
  clause_from_checked_batch chains diagram outcomes clause compiled_policy_checked passed

run_cmd do Lean.logInfo m!"TDN_END {← IO.monoNanosNow}"

end TDN.Benchmark.ServicePolicy
