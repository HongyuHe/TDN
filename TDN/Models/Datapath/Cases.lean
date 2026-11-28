import TDN.Models.Datapath.DeviceDatapathLemmas
import TDN.Models.Datapath.IpRoutingLemmas
import TDN.Models.Datapath.NetfilterAclLemmas
import TDN.Models.Datapath.IpsecXfrmLemmas
import TDN.Models.Datapath.L2BridgeLemmas
import TDN.Models.Datapath.L2TunnelLemmas
import TDN.Models.Datapath.MacsecSecYLemmas
import Lean.Elab.Tactic

open Lean Meta Elab Tactic in
private def expandProtocolCases : TacticM Unit := do
  let mut finished := []
  for goal in ← getGoals do
    let originalTag := (← goal.getTag).eraseMacroScopes
    let caseTag := if originalTag.getString! == "link" then originalTag.getPrefix ++ `linkTransmit else originalTag
    let count ← match caseTag.getString! with
      | "receive" => pure 4
      | "routeDecision" => pure 5
      | "routeLocalOutputDecision" => pure 5
      | "forwardFilterDecision" => pure 4
      | "outputFilterDecision" => pure 4
      | "encryptIPsecDecision" => pure 6
      | "routeOuterPacketDecision" => pure 5
      | "forwardWithoutEncapDecision" => pure 4
      | "decryptIPsecDecision" => pure 9
      | "inputFilterDecision" => pure 4
      | "deliver" => pure 5
      | "deliverEthernet" => pure 5
      | "linkTransmit" => pure 3
      | "bridge" => pure 3
      | "bridgeOutput" => pure 3
      | "encryptMACsec" => pure 6
      | "unprotectedMACsec" => pure 6
      | "protectMACsec" => pure 9
      | "decryptMACsec" => pure 10
      | "validateMACsec" => pure 12
      | "uncheckedMACsec" => pure 5
      | "encapsulate" => pure 4
      | "decapsulate" => pure 6
      | "drop" => pure 1
      | _ => throwError "Unknown protocol case {caseTag}"
    let (args, goal) ← goal.introN (count + 2)
    setGoals [goal]
    let actionEq ← goal.withContext do pure (mkIdent (← args[count]!.getDecl).userName)
    let stateEq ← goal.withContext do pure (mkIdent (← args[count+1]!.getDecl).userName)
    evalTactic (← `(tactic| cases $actionEq:ident))
    evalTactic (← `(tactic| all_goals cases $stateEq:ident))
    for remaining in ← getGoals do
      remaining.setTag caseTag
      finished := finished ++ [remaining]
  setGoals finished

open Lean Meta Elab Tactic in
elab "cases_component " member:term " using " helper:ident : tactic => focus do
  evalTactic (← `(tactic| apply $helper $member))
  let name := helper.getId.getString!
  if name == "cases_receive" || name == "cases_transmit" then
    for goal in ← getGoals do
      goal.setTag (if name == "cases_receive" then `receive else `linkTransmit)
  expandProtocolCases

open Lean Meta Elab Tactic in
elab "cases_datapath " step:Lean.Parser.Tactic.elimTarget : tactic => focus do
  evalTactic (← `(tactic| cases $step))
  let branches ← getGoals
  let mut finished := []
  for branch in branches do
    setGoals [branch]
    let tag := (← branch.getTag).eraseMacroScopes
    if tag.getString! == "drop" then
      evalTactic (← `(tactic| dsimp only [TDN.MultiProtocolForwarding.TunnelForwardingState.advance] at *))
      finished := finished ++ (← getGoals)
      continue
    let helper ← match tag.getString! with
      | "receive" => pure ``TDN.DeviceDatapath.cases_receive
      | "routing" => pure ``TDN.IpRouting.cases_steps
      | "filter" => pure ``TDN.NetfilterAcl.cases_steps
      | "ipsec" => pure ``TDN.IpsecXfrm.cases_steps
      | "macsec" => pure ``TDN.MacsecSecY.cases_steps
      | "tunnel" => pure ``TDN.L2Tunnel.cases_steps
      | "bridge" => pure ``TDN.L2Bridge.cases_steps
      | "link" => pure ``TDN.L2Bridge.cases_transmit
      | "deliver" => pure ``TDN.DeviceDatapath.cases_deliver
      | _ => throwError "Expected a DeviceDatapath.Step constructor"
    let helper := mkIdent helper
    let member := mkIdent `component_membership
    evalTactic (← `(tactic| rename_i $member:ident))
    evalTactic (← `(tactic| apply ($helper:ident) $member:ident))
    expandProtocolCases
    finished := finished ++ (← getGoals)
  setGoals finished

namespace TDN.DeviceDatapath
open MultiProtocolForwarding

@[local simp] private theorem no_list_result {α : Type} : (failure : List α) = [] := rfl

@[local simp] private theorem guard_witness (p : Prop) [Decidable p] :
    (∃ n : Unit, n ∈ (if p then [()] else [])) ↔ p := by
  by_cases h : p <;> simp [h]

lemma Step.wire_allowed {c : TunnelForwardingModel} {s t : TunnelForwardingState}
    (step : Step c s .linkTransmit t) : c.wireAllowed s.iface t.iface s.frame = true := by
  cases_datapath step
  case linkTransmit next stage linked =>
    have member := ‹(.linkTransmit, _) ∈ L2Bridge.transmit c s›
    simpa [L2Bridge.transmit, stage, guard, List.mem_flatMap, TunnelForwardingState.advance, linked] using member

end TDN.DeviceDatapath
