import TDN.Models.Datapath.State

namespace TDN.MacsecSecY
open MultiProtocolForwarding LayeredFrame

def tx (c : TunnelForwardingModel) (s : TunnelForwardingState) (port : MultiProtocolForwarding.MacsecSecY) : Outcomes := Id.run do
  if s.iface != port.controlledPort || !port.settings.controlledPortEnabled then return []
  let out := {s with isInitialEntry := false, iface := port.commonPort}
  if !port.settings.protectFrames then return [(.forwardWithoutEncap, out)]
  let some sa := port.transmitAssociation | return []
  match LinkProtection.transmit port.settings (some sa.keyGeneration) s.frame.body with
  | some (.encrypted _ 0 _) => return [(.encryptMACsec, {out with frame := c.encryptedMacsecFrame s.frame sa})]
  | some (.encrypted _ _ _) | some (.integrityOnly _ _) =>
    return [(.protectMACsec, {out with frame := c.macsecFrameWithOptions s.frame sa port.settings.encryptFrames port.settings.confidentialityOffset})]
  | _ => return []

def protectedBody : EncapStack → Option (TunnelForwardingAction × MacsecAssociation × EncapStack)
  | .macsecEncrypted sa body => some (.decryptMACsec, sa, body)
  | .macsecWithOptions sa _ _ body => some (.validateMACsec, sa, body)
  | _ => none

def rx (c : TunnelForwardingModel) (s : TunnelForwardingState) (port : MultiProtocolForwarding.MacsecSecY) : Outcomes :=
  if s.iface ≠ port.commonPort then [] else
    let received := {s with isInitialEntry := false, iface := port.controlledPort, authenticatedInboundPolicies := []}
    let checked := match protectedBody s.frame.body with
      | none => []
      | some (action, wire, inner) =>
        if c.LinkAdmitted s.iface false s.frame ∧
            ∃ sa ∈ port.receiveAssociations, SameMACWireIdentity wire sa then
          [(action, {received with frame := c.restoredFrame s.frame inner})]
        else []
    checked ++ (if port.isStrictValidation then [] else [(.forwardWithoutEncap, received)])

def steps (c : TunnelForwardingModel) (s : TunnelForwardingState) : Outcomes :=
  match s.datapathStage with
  | .egressReady => c.macsecPorts.flatMap (tx c s)
  | .received => c.macsecPorts.flatMap (rx c s)
  | _ => []

end TDN.MacsecSecY
