import TDN.Deployments.MacsecProtection_DeploymentCoverage
import TDN.Requirements.DeviceForwardingTraceCoverage


namespace TDN.Deployments.MacsecProtection
open Compliance Requirements Requirements.Msc StandardDataPlaneBridge MultiProtocolForwarding LayeredFrame

def trafficHeader : PacketPolicy.Packet :=
  { source := 173735937, destination := 173735938, protocol := "udp"
    sourcePort := 10000, destinationPort := 10001, hopLimit := 64
    payloadBytes := some [7, 8], ipv4Ihl := 5, ingress := "", egress := "",
    matchedInboundPolicyIds := [], matchedOutboundPolicyIds := [], connectionState := "new" }

def ProfileRecords.trafficRequest (records : ProfileRecords) : PacketSource.Request :=
  { iface := records.sourceIfaces[0]?.getD 0, originDomain := 0
    body := .datagram trafficHeader, application := [7, 8]
    networkHeaderBytes := 20, transportHeaderBytes := 8, mode := .datagram false }

def ProfileRecords.trafficDatagram (records : ProfileRecords) : PacketSource.EncodedDatagram :=
  PacketSource.encodeFragmentedSourceDatagram records.trafficRequest trafficHeader [7, 8] 1500

def ProfileRecords.trafficStart (records : ProfileRecords) : MultiProtocolForwarding.TunnelForwardingState :=
  records.model.deviceDataPlane.SourceState records.trafficRequest records.trafficDatagram

def ProfileRecords.trafficEntered (records : ProfileRecords) : MultiProtocolForwarding.TunnelForwardingState :=
  { records.trafficStart with isInitialEntry := false, datapathStage := .ingress }

def ProfileRecords.sender (records : ProfileRecords) : MacsecSecY :=
  records.macsecPorts.headD ⟨0, 0, ⟨false, false, false, 0⟩, none, [], true⟩
def ProfileRecords.receiver (records : ProfileRecords) : MacsecSecY :=
  (records.macsecPorts.drop 1).headD records.sender
def ProfileRecords.association (records : ProfileRecords) : MacsecAssociation :=
  records.sender.transmitAssociation.getD ⟨0, 0, 0, 0⟩

def ProfileRecords.trafficRoute (records : ProfileRecords) : DataPlaneForwarding.FibRoute :=
  ⟨records.sourceIfaces[0]?.getD 0, records.sender.controlledPort, 0,
    680564733841876926926749214863536422912, 0, 0, 32766⟩

def ProfileRecords.trafficRouted (records : ProfileRecords) : MultiProtocolForwarding.TunnelForwardingState :=
  { records.trafficEntered with
    iface := records.sender.controlledPort, datapathStage := .routed,
    frame := records.configuration.forwardedFrame records.trafficStart.frame }

def ProfileRecords.trafficFiltered (records : ProfileRecords) : MultiProtocolForwarding.TunnelForwardingState :=
  { records.trafficRouted with datapathStage := .filtered }

def ProfileRecords.trafficReady (records : ProfileRecords) : MultiProtocolForwarding.TunnelForwardingState :=
  { records.trafficFiltered with datapathStage := .egressReady }

def ProfileRecords.trafficEncrypted (records : ProfileRecords) : MultiProtocolForwarding.TunnelForwardingState :=
  { records.trafficReady with
    iface := records.sender.commonPort,
    frame := records.configuration.encryptedMacsecFrame records.trafficReady.frame records.association }

def ProfileRecords.trafficReceived (records : ProfileRecords) : MultiProtocolForwarding.TunnelForwardingState :=
  { records.trafficEncrypted with iface := records.receiver.commonPort, datapathStage := .received }

def ProfileRecords.trafficDecrypted (records : ProfileRecords) : MultiProtocolForwarding.TunnelForwardingState :=
  { records.trafficReceived with
    iface := records.receiver.controlledPort,
    frame := records.configuration.restoredFrame records.trafficReceived.frame records.trafficReady.frame.body }

def ProfileRecords.trafficPeerEntered (records : ProfileRecords) : MultiProtocolForwarding.TunnelForwardingState :=
  { records.trafficDecrypted with datapathStage := .ingress, ingressIface := records.receiver.controlledPort }

def ProfileRecords.trafficLocalInput (records : ProfileRecords) : MultiProtocolForwarding.TunnelForwardingState :=
  { records.trafficPeerEntered with datapathStage := .localInput }

def ProfileRecords.trafficDelivered (records : ProfileRecords) : MultiProtocolForwarding.TunnelForwardingState :=
  { records.trafficLocalInput with datapathStage := .delivered }

lemma profile_traffic_is_source (records : ProfileRecords) (supported : SupportedProfile records) :
    records.model.deviceDataPlane.SourceRequestAllowed records.deployment records.trafficRequest ∧
    records.model.deviceDataPlane.sourceProcessing.process records.trafficRequest =
      .emitted [records.trafficDatagram] := by
  rcases supported with rfl | rfl
  · refine ⟨⟨Or.inl ⟨trafficHeader, rfl⟩, rfl, rfl, direct.networks[0], by native_decide, rfl⟩, rfl⟩
  · refine ⟨⟨Or.inl ⟨trafficHeader, rfl⟩, rfl, rfl, routed.networks[0], by native_decide, rfl⟩, rfl⟩

set_option maxHeartbeats 800000 in
lemma profile_traffic_steps (records : ProfileRecords) (supported : SupportedProfile records) :
    (⟨records.model.deviceDataPlane.AcceptedStep⟩ : Cslib.LTS _ _).MTr records.trafficStart
      [.receive, .route, .forwardFilter, .forwardWithoutEncap, .encryptMACsec,
        .linkTransmit, .decryptMACsec, .receive, .inputFilter, .deliver] records.trafficDelivered := by
  have receiverMember : records.receiver ∈ records.configuration.macsecPorts := by
    rcases supported with rfl | rfl <;> native_decide
  have installed : records.association ∈ records.receiver.receiveAssociations := by
    rcases supported with rfl | rfl <;> native_decide
  have toEntered : DeviceDatapath.Step records.configuration records.trafficStart .receive records.trafficEntered := by
    rcases supported with rfl | rfl <;> native_decide
  have toRouted : DeviceDatapath.Step records.configuration records.trafficEntered .route records.trafficRouted := by
    rcases supported with rfl | rfl <;> native_decide
  have toFiltered : DeviceDatapath.Step records.configuration records.trafficRouted .forwardFilter records.trafficFiltered := by
    rcases supported with rfl | rfl <;> native_decide
  have toReady : DeviceDatapath.Step records.configuration records.trafficFiltered .forwardWithoutEncap records.trafficReady := by
    rcases supported with rfl | rfl <;> native_decide
  have toEncrypted : DeviceDatapath.Step records.configuration records.trafficReady .encryptMACsec records.trafficEncrypted := by
    rcases supported with rfl | rfl <;> native_decide
  have toReceived : DeviceDatapath.Step records.configuration records.trafficEncrypted .linkTransmit records.trafficReceived := by
    rcases supported with rfl | rfl <;> native_decide
  have toDecrypted : DeviceDatapath.Step records.configuration records.trafficReceived .decryptMACsec records.trafficDecrypted := by
    rcases supported with rfl | rfl <;> native_decide
  have toPeerEntered : DeviceDatapath.Step records.configuration records.trafficDecrypted .receive records.trafficPeerEntered := by
    rcases supported with rfl | rfl <;> native_decide
  have toLocalInput : DeviceDatapath.Step records.configuration records.trafficPeerEntered .inputFilter records.trafficLocalInput := by
    rcases supported with rfl | rfl <;> native_decide
  have toDelivered : DeviceDatapath.Step records.configuration records.trafficLocalInput .deliver records.trafficDelivered := by
    rcases supported with rfl | rfl <;> native_decide
  have decryptKeys : records.model.deviceDataPlane.MacsecDecryptKeys records.trafficReceived .decryptMACsec records.trafficDecrypted := by
    intro _
    refine ⟨records.receiver, receiverMember, records.association, installed, records.association,
      records.trafficReady.frame.body, rfl, rfl, rfl, rfl, ⟨rfl, rfl⟩, ?_⟩
    exact ⟨List.replicate 16 (UInt8.ofNat records.association.keyGeneration), Or.inl (by simp), rfl, rfl⟩
  refine .stepL ⟨toEntered, by simp, by simp, by simp⟩ ?_
  refine .stepL ⟨toRouted, by simp, by simp, by simp⟩ ?_
  refine .stepL ⟨toFiltered, by simp, by simp, by simp⟩ ?_
  refine .stepL ⟨toReady, by simp, by simp, by simp⟩ ?_
  refine .stepL ⟨toEncrypted, by simp, by simp, by simp⟩ ?_
  refine .stepL ⟨toReceived, by simp, by simp, by simp⟩ ?_
  refine .stepL ⟨toDecrypted, decryptKeys, by simp, by simp⟩ ?_
  refine .stepL ⟨toPeerEntered, by simp, by simp, by simp⟩ ?_
  refine .stepL ⟨toLocalInput, by simp, by simp, by simp⟩ ?_
  refine .stepL ⟨toDelivered, by simp, by simp, by simp⟩ ?_
  exact .refl

set_option maxHeartbeats 800000 in
theorem profile_nonempty_payload_is_delivered (records : ProfileRecords) (supported : SupportedProfile records) :
    ∃ start actions finish, records.model.initial start ∧
      records.model.ForwardsAlongTrace start actions finish ∧
      (records.model.deviceDataPlane.state finish).datapathStage = .delivered ∧
      (records.model.deviceDataPlane.state finish).frame.payload = LinkAdmission.payloadCode [7, 8] ∧
      (records.model.deviceDataPlane.state finish).frame.body = records.trafficDatagram.body := by
  have covered := profile_deployment_is_covered records supported
  have source := profile_traffic_is_source records supported
  obtain ⟨_, start, initialized, projection, _⟩ :=
    covered.sources.2.1 records.trafficRequest [records.trafficDatagram] records.trafficDatagram
      source.1 source.2 (by simp)
  obtain ⟨actions, finish, trace, final⟩ := device_trace_has_model_trace records.model covered.deviceSteps
    (profile_traffic_steps records supported) projection
  exact ⟨start, actions, finish, initialized, trace, final ▸ rfl, final ▸ rfl, final ▸ rfl⟩

end TDN.Deployments.MacsecProtection
