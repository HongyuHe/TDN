import TDN.Import.SnapshotLoader
import TDN.Models.Datapath.TraceReplay

namespace TDN.Import.IpTrace
open Lean Elab Command LayeredFrame DataPlaneForwarding MultiProtocolForwarding

structure LayerRecord where
  authentication : EspSaTuple
  header : PacketPolicy.Packet

structure FrameRecord where
  payload : Nat
  originDomain : Nat
  packet : PacketPolicy.Packet
  encapLayers : List LayerRecord
  enteredIface : Nat

structure StateRecord where
  iface : Nat
  datapathStage : DatapathStage
  frame : FrameRecord
  authenticated : List Nat

inductive ActionRecord where
  | route | filter | encrypt | decrypt | linkTransmit | bridge | internalProcessing | deliver | drop
  deriving DecidableEq

private def wireHeader (p : PacketPolicy.Packet) : PacketPolicy.Packet :=
  {p with ingress := "", egress := "", matchedInboundPolicyIds := [], matchedOutboundPolicyIds := [], connectionState := ""}

private def frameBody (p : PacketPolicy.Packet) : List LayerRecord → EncapStack
  | [] => .datagram (wireHeader p)
  | layer :: rest => .ipsec layer.authentication (frameBody layer.header rest)

def StateRecord.packetState (s : StateRecord) : TunnelForwardingState where
  iface := s.iface
  datapathStage := s.datapathStage
  frame := {payload := s.frame.payload, originDomain := s.frame.originDomain, body := frameBody s.frame.packet s.frame.encapLayers}
  ingressIface := s.frame.enteredIface
  authenticatedInboundPolicies := s.authenticated
  conntrackState := s.frame.packet.connectionState

def ActionRecord.action (before : DatapathStage) : ActionRecord → Option TunnelForwardingAction
  | .route => some .route
  | .filter => match before with
    | .routed => some .forwardFilter
    | .outputRouted => some .outputFilter
    | _ => none
  | .encrypt => some .encryptIPsec
  | .decrypt => some .decryptIPsec
  | .internalProcessing => match before with
    | .received => some .receive
    | .filtered => some .forwardWithoutEncap
    | .ingress => some .inputFilter
    | _ => none
  | .linkTransmit => some .linkTransmit
  | .bridge => some .bridge
  | .deliver => some .deliver
  | .drop => some .drop

def rejectedSteps (model : TunnelForwardingModel) (states : List StateRecord)
    (actions : List ActionRecord) : List Nat :=
  if states.length != actions.length + 1 then List.range (actions.length + 1) else
  ((states.zip states.tail).zip actions).zipIdx.filterMap fun (((s, t), old), i) =>
    match old.action s.datapathStage with
    | some a => if DeviceDatapath.Step model s.packetState a t.packetState then none else some i
    | none => some i

syntax "read_ip_trace " ident " from " str : command

elab_rules : command
  | `(read_ip_trace $model:ident from $file:str) => do
    let here := (System.FilePath.mk (← getFileName)).parent.getD "."
    let path := here / file.getString
    let j ← match Json.parse (← IO.FS.readFile path) with
      | .ok value => pure value
      | .error e => throwError "Cannot read {path}: {e}"
    let recordPrefix := (← getCurrNamespace).toString ++ "."
    let key := fun (s : String) => Syntax.mkStrLit (recordPrefix ++ s)
    let names ← match j.getObjValAs? (List String) (recordPrefix ++ "witnessActions") with
      | .ok actions => pure actions
      | .error e => throwError "Cannot read actions: {e}"
    let last := names.length
    let count := (← IO.ofExcept j.getObj?).toList.countP (fun field => field.1.startsWith (recordPrefix ++ "witnessState"))
    unless count == last + 1 do throwError "A trace requires an endpoint for every action"
    let state := fun (i : Nat) => mkIdent (Name.mkSimple s!"recordedState{i}")
    let actions := mkIdent (Name.mkSimple "recordedActions")
    let states := mkIdent (Name.mkSimple "recordedStates")
    let rejected := mkIdent (Name.mkSimple "rejectedRecordedSteps")
    elabCommand (← `(load_network_records $actions : List TDN.Import.IpTrace.ActionRecord from $file [$(key "witnessActions")]))
    for i in [:last+1] do
      elabCommand (← `(load_network_records $(state i) : TDN.Import.IpTrace.StateRecord from $file [$(key s!"witnessState{i}")]))
    let entries : Array (TSyntax `term) := (List.range (last+1)).toArray.map fun i => ⟨(state i).raw⟩
    elabCommand (← `(def $states : List TDN.Import.IpTrace.StateRecord := [$entries,*]))
    elabCommand (← `(def $rejected := TDN.Import.IpTrace.rejectedSteps $model $states $actions))

end TDN.Import.IpTrace
