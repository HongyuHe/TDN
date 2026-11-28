import TDN.Models.MultiProtocolForwarding
import TDN.Models.Datapath.Cases
import TDN.Models.NetworkSnapshot
import TDN.Models.EndpointTransmitSpec
import Cslib.Foundations.Semantics.LTS.Basic

namespace TDN.Compliance

inductive TrafficClass where
  | protectedData | management | control
  deriving DecidableEq

inductive PayloadOrigin where
  | protectedNetwork (network : String)
  | management (component : String)
  | control (component protocol : String)
  deriving DecidableEq

structure PayloadId where
  originDomain : Nat
  value : Nat
  deriving DecidableEq

def PayloadCode (bytes : List UInt8) : Nat :=
  bytes.foldl (fun accumulator byte => accumulator * 256 + byte.toNat) 1

inductive ProtectionSession where
  | ipsec (association : DataPlaneForwarding.EspSaTuple)
  | macsec (association : LayeredFrame.MacsecAssociation)
  deriving DecidableEq

inductive NetworkEvent where
  | protect (payload : PayloadId) (tunnel : String) (session : ProtectionSession)
  | unprotect (payload : PayloadId) (tunnel : String) (session : ProtectionSession)
  | sessionTransmit (payload : PayloadId) (interface : String) (sessions : List ProtectionSession)
  | sessionReceive (payload : PayloadId) (interface : String) (sessions : List ProtectionSession)
  | useSAK (payload : PayloadId) (tunnel key : String)
  | inject (payload : PayloadId) (network : String)
  | encrypt (payload : PayloadId) (tunnel : String)
  | decrypt (payload : PayloadId) (tunnel : String)
  | encapsulate (payload : PayloadId) (component protocol : String)
  | decapsulate (payload : PayloadId) (component protocol : String)
  | transmit (payload : PayloadId) (interface : String) (layers : List String) (trafficClass : TrafficClass)
  | receive (payload : PayloadId) (interface : String) (layers : List String) (trafficClass : TrafficClass)
  | deliver (payload : PayloadId) (network : String) (layers : List String)
  | authenticate (verifier claimant credential : String)
  | eapTLSVerified (session device server deviceCertificate serverCertificate msk : String)
  | eapKeyDelivered (session server authenticator supplicant msk : String)
  | deriveCAK (session device msk cak : String)
  | issueSAK (server peer key : String)
  | historySend (session sender receiver : String) (message : List UInt8)
  | historyReceive (session sender receiver : String) (message : List UInt8)
  | installSAK (component key installation epoch : String)
  | privateKeyRead (component key principal : String)
  | privateKeyExport (component key interface : String)
  deriving DecidableEq

def MACsecKeyMaterialMatches
    (keyMaterial : LayeredFrame.MacsecAssociation → Option (List UInt8))
    (transmitted installed : LayeredFrame.MacsecAssociation) : Prop :=
  ∃ key, (key.length = 16 ∨ key.length = 32) ∧
    keyMaterial transmitted = some key ∧ keyMaterial installed = some key

inductive IpsecSaDirection where
  | outbound | inbound
  deriving DecidableEq

structure IpsecLocalSa where
  device : Nat
  direction : IpsecSaDirection
  association : DataPlaneForwarding.InstalledSa
  epoch : String
  installation : String
  deriving DecidableEq

structure IpsecTransform where
  encryptionAlgorithm : String
  encryptionKeyBits : Nat
  saltBytes : Nat
  integrityAlgorithm : Option String
  integrityKeyBits : Nat
  authenticationBits : Nat
  deriving DecidableEq

structure IpsecKeyMaterial where
  transform : IpsecTransform
  encryptionKey : List UInt8
  salt : List UInt8
  integrityKey : List UInt8
  deriving DecidableEq

def IpsecKeyMaterial.Valid (material : IpsecKeyMaterial) : Prop :=
  material.transform.encryptionAlgorithm ≠ "" ∧
  0 < material.transform.encryptionKeyBits ∧
  material.encryptionKey.length * 8 = material.transform.encryptionKeyBits ∧
  material.salt.length = material.transform.saltBytes ∧
  0 < material.transform.authenticationBits ∧
  match material.transform.integrityAlgorithm with
  | none => material.integrityKey = [] ∧ material.transform.integrityKeyBits = 0
  | some algorithm => algorithm ≠ "" ∧ 0 < material.transform.integrityKeyBits ∧
      material.integrityKey.length * 8 = material.transform.integrityKeyBits

def IPsecKeyMaterialMatches (keyMaterial : IpsecLocalSa → Option IpsecKeyMaterial)
    (source receiver : IpsecLocalSa) : Prop :=
  ∃ material, material.Valid ∧
    keyMaterial source = some material ∧ keyMaterial receiver = some material

structure DeviceExecutionBinding (State Action : Type) where
  configuration : MultiProtocolForwarding.TunnelForwardingModel
  state : State → MultiProtocolForwarding.TunnelForwardingState
  action : Action → Option MultiProtocolForwarding.TunnelForwardingAction
  ifaceName : Nat → String
  ipsecTunnel : DataPlaneForwarding.EspSaTuple → String
  ipsecEpoch : Option String
  ipsecInstallations : List IpsecLocalSa
  ipsecKeyMaterial : IpsecLocalSa → Option IpsecKeyMaterial
  macsecEpoch : Option String := none
  macsecTunnel : LayeredFrame.MacsecAssociation → String
  macsecKeyMaterial : LayeredFrame.MacsecAssociation → Option (List UInt8)
  componentName : Nat → String
  ingressEnclave : Nat → Option String
  sourceProcessing : PacketSource.Processing
  keyName : Nat → String
  domainName : Nat → String
  origin : Nat → PayloadOrigin

structure HistoricalEvent where
  source : String
  observer : String
  localPosition : Nat
  component : String
  position : Nat
  epoch : String
  session : Option String
  event : NetworkEvent
  deriving DecidableEq

def HistoricalEvent.SetupOnly (record : HistoricalEvent) : Prop :=
  match record.event with
  | .eapTLSVerified session .. | .eapKeyDelivered session .. | .deriveCAK session .. =>
      record.session = some session
  | .historySend session _ _ message | .historyReceive session _ _ message =>
      record.session = some session ∧ message ≠ []
  | .installSAK _ _ _ epoch => record.epoch = epoch
  | .authenticate .. | .issueSAK .. => True
  | _ => False

structure ObservedHistory where
  stream : String := ""
  epoch : String := ""
  cut : Nat := 0
  entries : List HistoricalEvent := []
  dependencies : List (Nat × Nat) := []

def ObservedHistory.Events (history : ObservedHistory) : List NetworkEvent :=
  history.entries.map HistoricalEvent.event

def HistoricalEvent.DirectPrecedes (first second : HistoricalEvent) : Prop :=
  (first.observer = second.observer ∧ first.component = second.component ∧
    first.localPosition < second.localPosition) ∨
  ∃ session sender receiver message,
    message ≠ [] ∧ first.component = sender ∧ second.component = receiver ∧
    first.epoch = second.epoch ∧
    first.event = .historySend session sender receiver message ∧
    second.event = .historyReceive session sender receiver message

def ObservedHistory.DependencyValid (history : ObservedHistory) (edge : Nat × Nat) : Prop :=
  ∃ first ∈ history.entries, ∃ second ∈ history.entries,
    first.position = edge.1 ∧ second.position = edge.2 ∧ first.DirectPrecedes second

def ObservedHistory.CausallyBefore (history : ObservedHistory) (first second : Nat) : Prop :=
  first < second ∧ Relation.ReflTransGen
    (fun earlier later => (earlier, later) ∈ history.dependencies) first second

def ObservedHistory.Valid (history : ObservedHistory) : Prop :=
  (history.entries ≠ [] → history.stream ≠ "" ∧ history.epoch ≠ "") ∧
  (∀ record ∈ history.entries,
    record.source ≠ "" ∧ record.observer ≠ "" ∧ record.epoch = history.epoch ∧
    record.position < history.cut ∧ record.SetupOnly) ∧
  history.entries.Pairwise (fun first second => first.position < second.position) ∧
  (∀ edge ∈ history.dependencies, edge.1 < edge.2 ∧ history.DependencyValid edge)

structure MacsecHistoryInstallation where
  device : Nat
  association : LayeredFrame.MacsecAssociation
  epoch : String
  installation : String
  source : String
  installedAt : Nat
  issuedAt : Nat
  issuer : String
  peer : String
  session : Option String
  keyReference : String
  deriving DecidableEq

structure ForwardingModel (State Action : Type) where
  lts : Cslib.LTS State Action
  initial : State → Prop
  events : Action → List NetworkEvent
  deviceDataPlane : DeviceExecutionBinding State Action
  sourceRecord : State → Option (PacketSource.Request × PacketSource.EncodedDatagram) := fun _ => none
  history : ObservedHistory := {}
  macsecInstallationHistory : List MacsecHistoryInstallation := []
  historicalKeyMaterial : String → Option (List UInt8) := fun _ => none

abbrev ForwardingModel.ForwardsAlongTrace {S A : Type} (model : ForwardingModel S A)
    (start : S) (actions : List A) (finish : S) : Prop :=
  model.lts.MTr start actions finish

def DeviceExecutionBinding.LayerIds {S A : Type} (binding : DeviceExecutionBinding S A) :
    LayeredFrame.EncapStack → List String
  | .datagram _ | .ethernet _ => []
  | .ipsec authentication body => binding.ipsecTunnel authentication :: binding.LayerIds body
  | .macsecEncrypted association body => binding.macsecTunnel association :: binding.LayerIds body
  | .l2Tunnel _ body | .macsecWithOptions _ _ _ body => binding.LayerIds body

def DeviceExecutionBinding.SessionTunnel {S A : Type} (binding : DeviceExecutionBinding S A) :
    ProtectionSession → String
  | .ipsec authentication => binding.ipsecTunnel authentication
  | .macsec association => binding.macsecTunnel association

def BodySessions : LayeredFrame.EncapStack → List ProtectionSession
  | .datagram _ | .ethernet _ => []
  | .ipsec authentication body => .ipsec authentication :: BodySessions body
  | .macsecEncrypted association body | .macsecWithOptions association _ _ body =>
      .macsec association :: BodySessions body
  | .l2Tunnel _ body => BodySessions body

def DeviceExecutionBinding.OperationEvents {S A : Type} (binding : DeviceExecutionBinding S A)
    (before : S) (action : MultiProtocolForwarding.TunnelForwardingAction) (after : S) : List NetworkEvent :=
  let first := binding.state before
  let last := binding.state after
  let payload : PayloadId := ⟨first.frame.originDomain, first.frame.payload⟩
  let trafficClass := match binding.origin first.frame.originDomain with
    | .protectedNetwork _ => TrafficClass.protectedData
    | .management _ => .management
    | .control _ _ => .control
  let oldLayers := binding.LayerIds first.frame.body
  let newLayers := binding.LayerIds last.frame.body
  match action with
  | .encryptIPsec =>
      match last.frame.body with
      | .ipsec authentication _ =>
          [.protect payload (binding.ipsecTunnel authentication) (.ipsec authentication),
            .encrypt payload (binding.ipsecTunnel authentication)]
      | _ => []
  | .encryptMACsec =>
      match last.frame.body with
      | .macsecEncrypted association _ =>
          [.useSAK payload (binding.macsecTunnel association) (binding.keyName association.keyGeneration),
            .protect payload (binding.macsecTunnel association) (.macsec association),
            .encrypt payload (binding.macsecTunnel association)]
      | _ => []
  | .protectMACsec =>
      match last.frame.body with
      | .macsecWithOptions association _ _ _ =>
          [.useSAK payload (binding.macsecTunnel association) (binding.keyName association.keyGeneration),
            .protect payload (binding.macsecTunnel association) (.macsec association)]
      | _ => []
  | .decryptIPsec =>
      match first.frame.body with
      | .ipsec authentication _ =>
          [.unprotect payload (binding.ipsecTunnel authentication) (.ipsec authentication),
            .decrypt payload (binding.ipsecTunnel authentication)]
      | _ => []
  | .decryptMACsec =>
      match first.frame.body with
      | .macsecEncrypted association _ =>
          [.unprotect payload (binding.macsecTunnel association) (.macsec association),
            .decrypt payload (binding.macsecTunnel association)]
      | _ => []
  | .validateMACsec =>
      match first.frame.body with
      | .macsecWithOptions association _ _ _ =>
          [.unprotect payload (binding.macsecTunnel association) (.macsec association)]
      | _ => []
  | .linkTransmit =>
      [.sessionTransmit payload (binding.ifaceName first.iface) (BodySessions first.frame.body),
        .transmit payload (binding.ifaceName first.iface) oldLayers trafficClass,
        .receive payload (binding.ifaceName last.iface) newLayers trafficClass,
        .sessionReceive payload (binding.ifaceName last.iface) (BodySessions last.frame.body)]
  | .receive => []
  | .encapsulate =>
      match last.frame.body with
      | .l2Tunnel l2Tunnel _ =>
          [.encapsulate payload (binding.componentName (binding.configuration.ip.owner first.iface))
            l2Tunnel.protocol]
      | _ => []
  | .decapsulate =>
      match first.frame.body with
      | .l2Tunnel l2Tunnel _ =>
          [.decapsulate payload (binding.componentName (binding.configuration.ip.owner last.iface))
            l2Tunnel.protocol]
      | _ => []
  | .deliver =>
      match binding.configuration.ip.ifaceSecurityDomain first.iface with
      | some domain => [.deliver payload (binding.domainName domain) newLayers]
      | none => []
  | _ => []

def DeviceExecutionBinding.SourceEvents {S A : Type} (binding : DeviceExecutionBinding S A)
    (before : S) : List NetworkEvent :=
  let state := binding.state before
  let payload : PayloadId := ⟨state.frame.originDomain, state.frame.payload⟩
  if state.isInitialEntry then
    match binding.origin state.frame.originDomain with
    | .protectedNetwork network =>
        if binding.ingressEnclave state.iface = some network ∧ binding.LayerIds state.frame.body = []
        then [.inject payload network,
          .receive payload (binding.ifaceName state.iface) [] .protectedData]
        else []
    | _ => []
  else []

def DeviceExecutionBinding.RequiredEvents {S A : Type} (binding : DeviceExecutionBinding S A)
    (before : S) (action : MultiProtocolForwarding.TunnelForwardingAction) (after : S) : List NetworkEvent :=
  binding.SourceEvents before ++ binding.OperationEvents before action after

def NetworkEvent.NetworkOperation : NetworkEvent → Bool
  | .protect .. | .unprotect .. | .sessionTransmit .. | .sessionReceive .. | .useSAK .. |
    .inject .. | .encrypt .. | .decrypt .. | .encapsulate .. | .decapsulate .. |
      .transmit .. | .receive .. | .deliver .. => true
  | _ => false

def DeviceExecutionBinding.MACsecKeyInventory {S A : Type}
    (binding : DeviceExecutionBinding S A) : Prop :=
  ∀ iface ∈ binding.configuration.macsecPorts, ∀ association,
    (iface.transmitAssociation = some association ∨ association ∈ iface.receiveAssociations) →
    ∃ key, binding.macsecKeyMaterial association = some key ∧
      (key.length = 16 ∨ key.length = 32)

def IpsecLocalSa.InstalledAt {S A : Type} (installation : IpsecLocalSa)
    (binding : DeviceExecutionBinding S A) (iface : Nat) : Prop :=
  installation.device = binding.configuration.ip.owner iface ∧
  match installation.direction with
  | .outbound => installation.association ∈ binding.configuration.ip.egressSAs iface
  | .inbound => installation.association ∈ binding.configuration.ip.ingressSAs iface

def IpsecLocalSa.OutboundSaTuple {S A : Type} (installation : IpsecLocalSa)
    (binding : DeviceExecutionBinding S A) (wireSaTuple : DataPlaneForwarding.EspSaTuple) : Prop :=
  installation.direction = .outbound ∧
  ∃ iface, installation.InstalledAt binding iface ∧
    ∃ policy ∈ binding.configuration.ip.egressPolicies iface,
      DataPlaneForwarding.saMatchesPolicy installation.association policy ∧
      policy.saTuple installation.association = wireSaTuple

def IpsecLocalSa.InboundSaTuple {S A : Type} (installation : IpsecLocalSa)
    (binding : DeviceExecutionBinding S A) (iface : Nat) (wireSaTuple : DataPlaneForwarding.EspSaTuple) : Prop :=
  installation.direction = .inbound ∧ installation.InstalledAt binding iface ∧
  ∃ policy ∈ binding.configuration.ip.ingressPolicies iface,
    DataPlaneForwarding.saMatchesPolicy installation.association policy ∧
    policy.saTuple installation.association = wireSaTuple

def DeviceExecutionBinding.IPsecKeyInventory {S A : Type}
    (binding : DeviceExecutionBinding S A) : Prop :=
  (∀ installation ∈ binding.ipsecInstallations, ∃ epoch,
    binding.ipsecEpoch = some epoch ∧ installation.epoch = epoch ∧
    installation.installation ≠ "" ∧
    (∃ iface, installation.InstalledAt binding iface) ∧
    ∃ material, binding.ipsecKeyMaterial installation = some material ∧ material.Valid) ∧
  (∀ iface association, association ∈ binding.configuration.ip.egressSAs iface →
    ∃ installation ∈ binding.ipsecInstallations,
      installation.device = binding.configuration.ip.owner iface ∧
      installation.direction = .outbound ∧ installation.association = association) ∧
  (∀ iface association, association ∈ binding.configuration.ip.ingressSAs iface →
    ∃ installation ∈ binding.ipsecInstallations,
      installation.device = binding.configuration.ip.owner iface ∧
      installation.direction = .inbound ∧ installation.association = association) ∧
  (∀ first ∈ binding.ipsecInstallations, ∀ second ∈ binding.ipsecInstallations,
    first.device = second.device → first.installation = second.installation → first = second) ∧
  (∀ first ∈ binding.ipsecInstallations, ∀ second ∈ binding.ipsecInstallations, ∀ wireSaTuple,
    first.OutboundSaTuple binding wireSaTuple → second.OutboundSaTuple binding wireSaTuple → first = second) ∧
  (∀ first ∈ binding.ipsecInstallations, ∀ second ∈ binding.ipsecInstallations, ∀ iface wireSaTuple,
    first.InboundSaTuple binding iface wireSaTuple → second.InboundSaTuple binding iface wireSaTuple → first = second)

@[simp] def DeviceExecutionBinding.MacsecDecryptKeys {S A : Type} (binding : DeviceExecutionBinding S A)
    (before : MultiProtocolForwarding.TunnelForwardingState) (action : MultiProtocolForwarding.TunnelForwardingAction)
    (after : MultiProtocolForwarding.TunnelForwardingState) : Prop :=
  action = .decryptMACsec →
    ∃ iface ∈ binding.configuration.macsecPorts, ∃ installed ∈ iface.receiveAssociations,
      ∃ transmitted body,
        before.iface = iface.commonPort ∧ after.iface = iface.controlledPort ∧
        before.frame.body = .macsecEncrypted transmitted body ∧ after.frame.body = body ∧
        LayeredFrame.SameMACWireIdentity transmitted installed ∧
        MACsecKeyMaterialMatches binding.macsecKeyMaterial transmitted installed

@[simp] def DeviceExecutionBinding.IpsecDecryptKeys {S A : Type} (binding : DeviceExecutionBinding S A)
    (before : MultiProtocolForwarding.TunnelForwardingState) (action : MultiProtocolForwarding.TunnelForwardingAction)
    (after : MultiProtocolForwarding.TunnelForwardingState) : Prop :=
  action = .decryptIPsec →
    ∃ source ∈ binding.ipsecInstallations, ∃ receiver ∈ binding.ipsecInstallations,
      ∃ wireSaTuple body, before.frame.body = .ipsec wireSaTuple body ∧ after.frame.body = body ∧
        source.OutboundSaTuple binding wireSaTuple ∧
        receiver.InboundSaTuple binding before.iface wireSaTuple ∧
        IPsecKeyMaterialMatches binding.ipsecKeyMaterial source receiver

@[simp] def DeviceExecutionBinding.MacsecValidationKeys {S A : Type} (binding : DeviceExecutionBinding S A)
    (before : MultiProtocolForwarding.TunnelForwardingState) (action : MultiProtocolForwarding.TunnelForwardingAction)
    (after : MultiProtocolForwarding.TunnelForwardingState) : Prop :=
  action = .validateMACsec →
    ∃ iface ∈ binding.configuration.macsecPorts, ∃ installed ∈ iface.receiveAssociations,
      ∃ transmitted encryptFrames confidentialityOffset body,
        before.iface = iface.commonPort ∧ after.iface = iface.controlledPort ∧
        before.frame.body = .macsecWithOptions transmitted encryptFrames confidentialityOffset body ∧
        after.frame.body = body ∧
        LayeredFrame.SameMACWireIdentity transmitted installed ∧
        MACsecKeyMaterialMatches binding.macsecKeyMaterial transmitted installed

def DeviceExecutionBinding.AcceptedStep {S A : Type} (binding : DeviceExecutionBinding S A)
    (before : MultiProtocolForwarding.TunnelForwardingState) (action : MultiProtocolForwarding.TunnelForwardingAction)
    (after : MultiProtocolForwarding.TunnelForwardingState) : Prop :=
  DeviceDatapath.Step binding.configuration before action after ∧
  binding.MacsecDecryptKeys before action after ∧
  binding.IpsecDecryptKeys before action after ∧
  binding.MacsecValidationKeys before action after

def ForwardingModel.Faithful {S A : Type} (model : ForwardingModel S A) : Prop :=
  ∀ before action after, model.lts.Tr before action after →
    match model.deviceDataPlane.action action with
    | some nativeAction =>
        model.deviceDataPlane.AcceptedStep
          (model.deviceDataPlane.state before) nativeAction (model.deviceDataPlane.state after) ∧
        (model.events action).filter NetworkEvent.NetworkOperation =
          model.deviceDataPlane.RequiredEvents before nativeAction after
    | none =>
        model.deviceDataPlane.state before = model.deviceDataPlane.state after ∧
        (model.events action).filter NetworkEvent.NetworkOperation = []

def ForwardingModel.DeviceStepCoverage {S A : Type} (model : ForwardingModel S A) : Prop :=
  ∀ before nativeAction nativeAfter,
    model.deviceDataPlane.AcceptedStep
      (model.deviceDataPlane.state before) nativeAction nativeAfter →
    ∃ action after, model.lts.Tr before action after ∧
      model.deviceDataPlane.action action = some nativeAction ∧ model.deviceDataPlane.state after = nativeAfter

def ForwardingModel.TraceEvents {S A : Type} (model : ForwardingModel S A)
    (actions : List A) : List NetworkEvent :=
  model.history.Events ++ actions.flatMap model.events

def MacsecHistoryInstallation.Bound {S A : Type} (record : MacsecHistoryInstallation)
    (model : ForwardingModel S A) : Prop :=
  model.deviceDataPlane.macsecEpoch = some record.epoch ∧
  record.epoch = model.history.epoch ∧ record.installation ≠ "" ∧ record.source ≠ "" ∧
  record.keyReference ≠ "" ∧
  model.deviceDataPlane.keyName record.association.keyGeneration = record.keyReference ∧
  model.history.CausallyBefore record.issuedAt record.installedAt ∧
  record.installedAt < model.history.cut ∧
  (∃ observation ∈ model.history.entries,
    observation.position = record.installedAt ∧ observation.epoch = record.epoch ∧
    observation.session = record.session ∧
    observation.event = .installSAK (model.deviceDataPlane.componentName record.device)
      record.keyReference record.installation record.epoch) ∧
  (∃ observation ∈ model.history.entries,
    observation.position = record.issuedAt ∧ observation.epoch = record.epoch ∧
    observation.session = record.session ∧
    observation.event = .issueSAK record.issuer record.peer record.keyReference) ∧
  ∃ material, (material.length = 16 ∨ material.length = 32) ∧
    model.historicalKeyMaterial record.keyReference = some material ∧
    model.deviceDataPlane.macsecKeyMaterial record.association = some material

def ForwardingModel.AllTraces {S A : Type} (model : ForwardingModel S A)
    (property : List NetworkEvent → Prop) : Prop :=
  ∀ start actions finish, model.initial start → model.ForwardsAlongTrace start actions finish →
    property (model.TraceEvents actions)

def Before (events : List NetworkEvent) (first second : NetworkEvent) : Prop :=
  ∃ earlier middle later, events = earlier ++ [first] ++ middle ++ [second] ++ later

def BeforeEvery (events : List NetworkEvent) (first second : NetworkEvent) : Prop :=
  ∀ earlier later, events = earlier ++ [second] ++ later → first ∈ earlier

def SourceOutputPhase : LayeredFrame.EncapStack → DataPlaneForwarding.DatapathStage
  | .ethernet _ => .egressReady
  | _ => .localOutput

def DeviceExecutionBinding.SourceState {S A : Type}
    (binding : DeviceExecutionBinding S A) (request : PacketSource.Request)
    (datagram : PacketSource.EncodedDatagram) : MultiProtocolForwarding.TunnelForwardingState :=
  { isInitialEntry := true, iface := request.iface,
    datapathStage := match binding.origin request.originDomain with
      | .protectedNetwork _ => .received
      | .management _ | .control _ _ => SourceOutputPhase datagram.body
    frame := { payload := PayloadCode datagram.application, originDomain := request.originDomain, body := datagram.body }
    ingressIface := request.iface, authenticatedInboundPolicies := [],
    conntrackState := (datagram.body.originalHeader.map PacketPolicy.Packet.connectionState).getD "new" }

structure SourceScope (Entry : Type) where
  allowsRequest : PacketSource.Request → Prop
  initialState : MultiProtocolForwarding.TunnelForwardingState → Prop
  entries : List Entry
  hasOrigin : Nat → Entry → Prop

def ForwardingModel.CoversSources {S A Entry : Type} (model : ForwardingModel S A)
    (sources : SourceScope Entry) : Prop :=
  (∀ request, sources.allowsRequest request →
    (model.deviceDataPlane.sourceProcessing.process request).Valid request
      (model.deviceDataPlane.sourceProcessing.sourceMtu request.iface)) ∧
  (∀ request datagrams datagram, sources.allowsRequest request →
    model.deviceDataPlane.sourceProcessing.process request = .emitted datagrams → datagram ∈ datagrams →
    sources.initialState (model.deviceDataPlane.SourceState request datagram) ∧
    ∃ start, model.initial start ∧
      model.deviceDataPlane.state start = model.deviceDataPlane.SourceState request datagram ∧
      model.sourceRecord start = some (request, datagram)) ∧
  (∀ state, sources.initialState state →
    ∃ start, model.initial start ∧ model.deviceDataPlane.state start = state) ∧
  (∀ start, model.initial start →
    sources.initialState (model.deviceDataPlane.state start) ∧
    ∃ request datagrams datagram,
      model.sourceRecord start = some (request, datagram) ∧
      sources.allowsRequest request ∧
      model.deviceDataPlane.sourceProcessing.process request = .emitted datagrams ∧ datagram ∈ datagrams ∧
      model.deviceDataPlane.state start = model.deviceDataPlane.SourceState request datagram) ∧
  (∀ network ∈ sources.entries, ∃ request datagrams,
    sources.allowsRequest request ∧ request.application ≠ [] ∧
    sources.hasOrigin request.originDomain network ∧
    model.deviceDataPlane.sourceProcessing.process request = .emitted datagrams)

structure DeviceExecutionBinding.ProcessingBound {S A : Type} (binding : DeviceExecutionBinding S A)
    (snap : NetworkSnapshot) : Prop where
  processingWellFormed : snap.ProcessingWellFormed
  udpBindings : snap.UDPBindingsWellFormed
  configuration : snap.processing.configuration = binding.configuration
  ifaceNames : snap.processing.ifaceName = binding.ifaceName
  deviceNames : snap.processing.componentName = binding.componentName
  macsecTunnelNames : snap.processing.macsecTunnel = binding.macsecTunnel
  macsecIfaces : ∀ mac ∈ binding.configuration.macsecPorts,
    mac.commonPort ∈ snap.processing.ifaces ∧ mac.controlledPort ∈ snap.processing.ifaces
  ipsecSizeTransforms : ∀ size ∈ snap.processing.ipsecSizes, ∀ installation ∈ binding.ipsecInstallations,
    installation.direction = .outbound →
    installation.device = binding.configuration.ip.owner size.iface →
    DataPlaneForwarding.saMatchesPolicy installation.association size.policy →
    ∃ material, binding.ipsecKeyMaterial installation = some material ∧
      material.transform.encryptionAlgorithm = "rfc4106(gcm(aes))" ∧
      material.transform.encryptionKeyBits = 256 ∧ material.transform.saltBytes = 4 ∧
      material.transform.authenticationBits = 128 ∧ material.transform.integrityAlgorithm = none

structure ForwardingModel.CoversSnapshot {S A Entry : Type} (model : ForwardingModel S A)
    (snap : NetworkSnapshot) (sources : SourceScope Entry) : Prop
    extends model.deviceDataPlane.ProcessingBound snap where
  faithful : model.Faithful
  deviceSteps : model.DeviceStepCoverage
  sourceCoverage : model.CoversSources sources
  validHistory : model.history.Valid
  l2TunnelRecords : ∀ l2Tunnel ∈ snap.l2TunnelBindings, snap.L2TunnelBindingRecorded l2Tunnel
  physicalEndpoints : ∀ first second, snap.physicalLink first second →
    (∃ iface ∈ snap.interfaces, iface.id = first) ∧ (∃ iface ∈ snap.interfaces, iface.id = second)
  linkPolicies : snap.LinkPoliciesComplete
  headerGeneration : model.deviceDataPlane.configuration.HeaderGenerationKnown snap.processing.ifaces
  reachableHeaders : ∀ start actions state, model.initial start → model.ForwardsAlongTrace start actions state →
    (model.deviceDataPlane.state state).frame.HeadersWellFormed ∧
    model.deviceDataPlane.configuration.LinkEncodingComplete (model.deviceDataPlane.state state)
  macsecKeys : model.deviceDataPlane.MACsecKeyInventory
  ipsecKeys : model.deviceDataPlane.IPsecKeyInventory
  ifaceRecords : ∀ state : S, ∃ iface ∈ snap.interfaces,
    iface.id = model.deviceDataPlane.ifaceName (model.deviceDataPlane.state state).iface ∧
    iface.device = model.deviceDataPlane.componentName (model.deviceDataPlane.configuration.ip.owner
      (model.deviceDataPlane.state state).iface)

theorem ForwardingModel.CoversSnapshot.interfacesCovered {S A Entry : Type} {model : ForwardingModel S A}
    {snap : NetworkSnapshot} {sources : SourceScope Entry} (coverage : model.CoversSnapshot snap sources)
    (iface : InterfaceInventory) (member : iface ∈ snap.interfaces) :
    ∃ i, model.deviceDataPlane.ifaceName i = iface.id ∧
      model.deviceDataPlane.componentName (model.deviceDataPlane.configuration.ip.owner i) = iface.device := by
  obtain ⟨i, _, name, owner⟩ := coverage.processingWellFormed.ifaceIndices iface member
  exact ⟨i, coverage.ifaceNames ▸ name, coverage.configuration ▸ coverage.deviceNames ▸ owner⟩

theorem ForwardingModel.CoversSnapshot.physicalLink {S A Entry : Type} {model : ForwardingModel S A}
    {snap : NetworkSnapshot} {sources : SourceScope Entry} (coverage : model.CoversSnapshot snap sources)
    {first last : Nat} (linked : model.deviceDataPlane.configuration.physicalLink first last) :
    snap.physicalLink (model.deviceDataPlane.ifaceName first) (model.deviceDataPlane.ifaceName last) :=
  ⟨(first, last), coverage.configuration.symm ▸ linked,
    congrFun coverage.ifaceNames first, congrFun coverage.ifaceNames last⟩

end TDN.Compliance
