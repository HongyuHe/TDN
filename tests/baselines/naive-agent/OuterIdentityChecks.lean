import TDN.Import.SnapshotLoader

namespace TDN.Benchmark.OuterIdentity

structure PeerIdentity where
  gateway : String
  peer : String
  expected : String
  presented : String

load_network_records pairs : List PeerIdentity from "evidence.json" ["pairs"]

set_option Elab.async false
run_cmd do Lean.logInfo m!"TDN_BEGIN {← IO.monoNanosNow}"

lemma required_outer_peer_identities_match :
    pairs.isEmpty = false ∧ pairs.all (fun pair => pair.expected == pair.presented) = true := by native_decide

run_cmd do Lean.logInfo m!"TDN_END {← IO.monoNanosNow}"

end TDN.Benchmark.OuterIdentity
