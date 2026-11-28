import TDN.Models.TableDrivenMultiProtocolAuth

open TDN TDN.MultiProtocolForwarding TDN.LayeredFrame

namespace MixedInboundRegression

def ifaces : List DataPlaneForwarding.IfaceData :=
  [{ owner := 0, name := "black", stack := [2, 1] },
   { owner := 0, name := "carrier", stack := [1] }]

def l2Tunnel : L2TunnelIface :=
  { virtualIface := 1, routingIface := 1, transmit := { source := 100, destination := 200, sourcePort := 1701, destinationPort := 1701, peerSession := 8 },
    localSession := 7 }

def unguarded : List DataPlaneForwarding.DeviceData :=
  [{ inputRules := [⟨[], .allow⟩] }]

def authenticated : List DataPlaneForwarding.DeviceData :=
  [{ inputRules := [⟨[.inboundPolicy 200], .allow⟩] }]

/-- A l2Tunnel can otherwise move an arbitrary unauthenticated body across the cut. -/
example : ¬ TableDrivenL2TunnelInputChecks unguarded ifaces [l2Tunnel] 2 := by
  unfold TableDrivenL2TunnelInputChecks
  native_decide
/-- The real receive-policy guard blocks the unauthenticated l2Tunnel path. -/
example : TableDrivenL2TunnelInputChecks authenticated ifaces [l2Tunnel] 2 := by
  unfold TableDrivenL2TunnelInputChecks
  native_decide
/-- A permissive fallback cannot be hidden by an empty rule inventory. -/
example : ¬ TableDrivenL2TunnelInputChecks [{ inputDefaultPolicy := .allow }] ifaces [l2Tunnel] 2 := by
  unfold TableDrivenL2TunnelInputChecks
  native_decide
def receivedAssociation : MacsecAssociation := ⟨1, 100, 0, 7⟩
def transmittedAssociation : MacsecAssociation := ⟨99, 100, 0, 123⟩

/-- SCI/AN agree even when arbitrary local generation and role annotations differ. -/
example : SameMACWireIdentity transmittedAssociation receivedAssociation := by native_decide

def macsecPort : MacsecSecY :=
  { controlledPort := 1, commonPort := 0, settings := ⟨true, true, true, 0⟩,
    transmitAssociation := none, receiveAssociations := [receivedAssociation], isStrictValidation := true }

def wireFrame : LinkAdmission.EthernetFrame :=
  { header := ⟨0, 2, 35045, []⟩,
    headerBytes := [0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 136, 229],
    payload := 8 :: List.replicate 21 0 }

def config : MultiProtocolForwarding.TunnelForwardingModel :=
  { dataPlaneModelFromRecords [] [] [] [] [] [macsecPort] [] with
    linkEncoding := fun _ _ => some wireFrame,
    linkPolicies := [(0, ⟨⟨[], .allow⟩, ⟨[], .deny⟩⟩)] }

def body : EncapStack := .ethernet ⟨1, 2, 35061, []⟩
def received : MultiProtocolForwarding.TunnelForwardingState :=
  { iface := 0, datapathStage := .received, frame := { payload := 42, originDomain := 3, body := .macsecEncrypted transmittedAssociation body },
    ingressIface := 0, authenticatedInboundPolicies := [], conntrackState := "NEW" }

/-- A real receive transition is not suppressed by an untrusted input annotation. -/
example : DeviceDatapath.Step config received .decryptMACsec
    { received with iface := 1, frame := { received.frame with body := body }, authenticatedInboundPolicies := [] } := by
  native_decide

example : ¬ DeviceDatapath.Step {config with linkPolicies := []} received .decryptMACsec
    { received with iface := 1, frame := { received.frame with body := body }, authenticatedInboundPolicies := [] } := by
  native_decide

end MixedInboundRegression
