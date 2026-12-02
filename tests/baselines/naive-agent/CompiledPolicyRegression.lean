import TDN.Import.SnapshotLoader
import TDN.Tools.BenchmarkRuntime

/-! Exhaustively generated ACL cases and their compiled results are checked together in Lean. -/

namespace TDN.Tests.CompiledPolicyRegression
open TDN.Benchmark.ServicePolicy

structure InputCase where
  chains : List Chain
  diagram : Diagram
  outcomes : List (List Outcome)
  deriving Lean.FromJson, Lean.ToJson

load_network_records cases : List InputCase from "evidence.json" ["cases"]

set_option Elab.async false
run_cmd do Lean.logInfo m!"TDN_BEGIN {← IO.monoNanosNow}"

example : cases.all (fun c => checkBatch c.chains c.diagram c.outcomes) = true := by native_decide

run_cmd do Lean.logInfo m!"TDN_END {← IO.monoNanosNow}"

end TDN.Tests.CompiledPolicyRegression
