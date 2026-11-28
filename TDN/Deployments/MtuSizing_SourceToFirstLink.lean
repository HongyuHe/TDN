import TDN.Deployments.MtuSizing_SourceBounds
import TDN.Requirements.NonVacuousReachabilityCheck

namespace TDN.Deployments.MtuSizing_Records
open Compliance Requirements OuterToGray_DeviceModel MultiProtocolForwarding PacketSource LayeredFrame

deriving instance DecidableEq for PacketSource.EncodedFragment
deriving instance DecidableEq for PacketSource.EncodedDatagram
deriving instance DecidableEq for PacketSource.Outcome

structure SizingPath where
  flow : SourceFlow
  route : DataPlaneForwarding.FibRoute
  policy : DataPlaneForwarding.IpsecPolicy
  association : DataPlaneForwarding.InstalledSa
  routeOuterPacket : DataPlaneForwarding.FibRoute
  nextIface : Nat


def SizingPath.template (sample : SizingPath) : PacketPolicy.Packet :=
  { source := sample.flow.source, destination := sample.flow.destination, protocol := "tcp",
    ingress := "", egress := "", sourcePort := 53000, destinationPort := 8080,
    ipv4Ihl := 5, matchedInboundPolicyIds := [], matchedOutboundPolicyIds := [], connectionState := "new",
    payloadBytes := some sample.flow.request.application, hopLimit := 64 }


def SizingPath.datagram (sample : SizingPath) : EncodedDatagram :=
  (encodeSourceDatagram sample.flow.request sample.template sample.flow.request.application).asWhole


def SizingPath.header (sample : SizingPath) : PacketPolicy.Packet :=
  sourceHeader sample.flow.request sample.template sample.flow.request.application


def SizingPath.start (sample : SizingPath) : MultiProtocolForwarding.TunnelForwardingState :=
  { isInitialEntry := true
    iface := sample.flow.iface, datapathStage := .received, ingressIface := sample.flow.iface
    frame := {
      payload := PayloadCode sample.datagram.application, originDomain := sample.flow.domain
      body := sample.datagram.body }
    authenticatedInboundPolicies := [], conntrackState := "new" }


def SizingPath.entered (sample : SizingPath) : MultiProtocolForwarding.TunnelForwardingState :=
  { sample.start with
    isInitialEntry := false, datapathStage := .ingress, ingressIface := sample.flow.iface,
    authenticatedInboundPolicies := [], conntrackState := "new" }


def SizingPath.routed (sample : SizingPath) (records : Records) : MultiProtocolForwarding.TunnelForwardingState :=
  { sample.entered with
    isInitialEntry := false, iface := sample.route.egress, datapathStage := .routed,
    frame := records.configuration.forwardedFrame sample.entered.frame }


def SizingPath.filtered (sample : SizingPath) (records : Records) : MultiProtocolForwarding.TunnelForwardingState :=
  { sample.routed records with
    isInitialEntry := false, datapathStage := .filtered }


def SizingPath.encrypted (sample : SizingPath) (records : Records) : MultiProtocolForwarding.TunnelForwardingState :=
  { sample.filtered records with
    isInitialEntry := false, datapathStage := .encapsulated,
    frame := records.configuration.ipsecFrame sample.route.egress (sample.filtered records).frame
      (sample.policy.saTuple sample.association) }


def SizingPath.egressReady (sample : SizingPath) (records : Records) : MultiProtocolForwarding.TunnelForwardingState :=
  { sample.encrypted records with
    isInitialEntry := false, iface := sample.routeOuterPacket.egress, datapathStage := .egressReady }


def SizingPath.wired (sample : SizingPath) (records : Records) : MultiProtocolForwarding.TunnelForwardingState :=
  { sample.egressReady records with
    isInitialEntry := false, iface := sample.nextIface, datapathStage := .received,
    authenticatedInboundPolicies := [] }


def SizingPath.outerHeader (sample : SizingPath) : PacketPolicy.Packet :=
  { LayeredFrame.mkOuterHeader sample.policy.sender sample.policy.receiver "esp" 0 0 with hopLimit := 64 }


def SizingPath.Checks (sample : SizingPath) (records : Records)
    (installations : List PublicSaRecord) : Prop :=
  sample.route.ingress = sample.flow.iface ∧
  DataPlaneForwarding.SelectedFibRoute records.routes sample.route sample.header ∧
  PacketPolicy.AclAllows (records.configuration.ip.forwardRules sample.route.egress)
    (records.configuration.ip.forwardDefaultPolicy sample.route.egress)
    (policyHeader records.configuration (sample.routed records) { sample.header with hopLimit := 63 }) ∧
  sample.policy ∈ DataPlaneForwarding.lookupSpdPolicies (records.configuration.ip.egressPolicies sample.route.egress)
    { sample.header with hopLimit := 63 } ∧
  sample.association ∈ directionalStates installations (records.configuration.ip.owner sample.route.egress) .outbound ∧
  DataPlaneForwarding.saMatchesPolicy sample.association sample.policy ∧
  sample.routeOuterPacket.ingress = sample.route.egress ∧
  DataPlaneForwarding.SelectedFibRoute records.routes sample.routeOuterPacket sample.outerHeader ∧
  (sample.routeOuterPacket.egress, sample.nextIface) ∈ records.links

instance (sample : SizingPath) (records : Records) (installations : List PublicSaRecord) :
    Decidable (sample.Checks records installations) := by
  unfold SizingPath.Checks PacketPolicy.AclAllows
  infer_instance


theorem SizingPath.encrypted_header (sample : SizingPath) (records : Records)
    (bound : DataPlaneForwarding.saMatchesPolicy sample.association sample.policy) :
    records.configuration.visibleHeader (sample.encrypted records).frame = some sample.outerHeader := by
  simp [SizingPath.encrypted, SizingPath.outerHeader, Records.configuration,
    TunnelForwardingModel.visibleHeader, TunnelForwardingModel.ipsecFrame, TunnelFrame.visibleHeader, TunnelFrame.pushHeader,
    EncapStack.visibleHeader, DataPlaneForwarding.IpsecPolicy.saTuple, bound.2.1, bound.2.2.1]


theorem non_link_native_step_is_accepted {S A : Type} (binding : DeviceExecutionBinding S A)
    (before after : MultiProtocolForwarding.TunnelForwardingState) (action : MultiProtocolForwarding.TunnelForwardingAction)
    (step : DeviceDatapath.Step binding.configuration before action after)
    (ordinary : action = .receive ∨ action = .route ∨ action = .forwardFilter ∨ action = .encryptIPsec) :
    binding.AcceptedStep before action after := by
  refine ⟨step, ?_, ?_, ?_⟩
  all_goals rcases ordinary with rfl | rfl | rfl | rfl <;> simp


theorem SizingPath.accepted_prefix {Key : Type} (sample : SizingPath) (records : Records)
    (installations : List PublicSaRecord) (entries : List SourceEntry) (roles : List SizingRole)
    (policies : List (Nat × LinkAdmission.IfacePolicy)) (epoch : String)
    (codec : IpsecFrameEncoding.Codec Key) (material : String → IpsecKeyMaterial)
    (checked : sample.Checks records installations) :
    (Cslib.LTS.mk (prototype records installations entries roles policies epoch codec material).AcceptedStep).MTr
      sample.start [.receive, .route, .forwardFilter, .encryptIPsec, .route] (sample.egressReady records) := by
  obtain ⟨entry, selected, allowed, policy, installed, bound, outerEntry, outerSelected, linked⟩ := checked
  let binding := prototype records installations entries roles policies epoch codec material
  have receive : binding.AcceptedStep sample.start .receive sample.entered :=
    non_link_native_step_is_accepted binding _ _ _
      (.receive (DeviceDatapath.mem_receive rfl rfl "new" (List.Mem.head _))) (Or.inl rfl)
  have route : binding.AcceptedStep sample.entered .route (sample.routed records) :=
    non_link_native_step_is_accepted binding _ _ _
      (.routing (IpRouting.mem_transit sample.route rfl rfl ⟨selected, entry⟩ (by change 1 < (64 : Nat); decide)))
      (Or.inr (Or.inl rfl))
  have filter : binding.AcceptedStep (sample.routed records) .forwardFilter (sample.filtered records) :=
    non_link_native_step_is_accepted binding _ _ _
      (.filter (NetfilterAcl.mem_forward (s := sample.routed records)
        (header := { sample.header with hopLimit := 63 }) rfl rfl allowed))
      (Or.inr (Or.inr (Or.inl rfl)))
  have encrypt : binding.AcceptedStep (sample.filtered records) .encryptIPsec (sample.encrypted records) :=
    non_link_native_step_is_accepted binding _ _ _
      (.ipsec (IpsecXfrm.mem_encrypt (s := sample.filtered records)
        (header := { sample.header with hopLimit := 63 }) sample.policy sample.association
        rfl rfl ⟨policy, installed, bound⟩)) (Or.inr (Or.inr (Or.inr rfl)))
  have outer : binding.AcceptedStep (sample.encrypted records) .route (sample.egressReady records) :=
    non_link_native_step_is_accepted binding _ _ _
      (.routing (IpRouting.mem_outer sample.routeOuterPacket rfl (sample.encrypted_header records bound)
        ⟨outerSelected, outerEntry⟩)) (Or.inr (Or.inl rfl))
  exact .stepL receive (.stepL route (.stepL filter (.stepL encrypt (.stepL outer .refl))))


def SizingPath.SourceChecks (sample : SizingPath) (records : Records) (entries : List SourceEntry)
    (roles : List SizingRole) (networks : List RedNetworkIdentity) : Prop :=
  (∃ network ∈ networks, ingressEnclave entries sample.flow.iface = some network.id ∧
    sourceOrigin entries records.componentName sample.flow.domain = .protectedNetwork network.id) ∧
  processSource (sourceMtu roles sample.flow.iface) sample.flow.request = .emitted [sample.datagram]

instance (sample : SizingPath) (records : Records) (entries : List SourceEntry)
    (roles : List SizingRole) (networks : List RedNetworkIdentity) :
    Decidable (sample.SourceChecks records entries roles networks) := by
  unfold SizingPath.SourceChecks
  infer_instance


def openLinkPolicy : LinkAdmission.IfacePolicy :=
  ⟨⟨[], .allow⟩, ⟨[], .allow⟩⟩


theorem SizingPath.source_to_required_wire {Key : Type} (sample : SizingPath) (records : Records)
    (installations : List PublicSaRecord) (entries : List SourceEntry) (roles : List SizingRole)
    (policies : List (Nat × LinkAdmission.IfacePolicy)) (epoch : String)
    (codec : IpsecFrameEncoding.Codec Key) (material : String → IpsecKeyMaterial)
    (networks : List RedNetworkIdentity) (attachments : List RedNetworkAttachment)
    (services : List ServiceRegistration) (base : MscNetwork)
    (covered : (StandardDataPlaneBridge.model
      (prototype records installations entries roles policies epoch codec material) records.inventory.ifaces
      (completeDeployment records installations policies codec networks attachments services base) {}).AlignWith
      (completeDeployment records installations policies codec networks attachments services base))
    (sizeChecked : SizeRecordChecks records installations roles) (mtuChecked : RoleMtuChecks roles)
    (checked : sample.Checks records installations)
    (sourceChecked : sample.SourceChecks records entries roles networks)
    (required : requiredSizing roles sample.routeOuterPacket.egress = true)
    (notBridge : ∀ edge ∈ records.bridges, edge.1 ≠ sample.routeOuterPacket.egress ∧ edge.2 ≠ sample.routeOuterPacket.egress)
    (nextPolicy : (∀ edge ∈ records.bridges, edge.1 ≠ sample.nextIface ∧ edge.2 ≠ sample.nextIface) ∨
      LinkAdmission.lookup policies sample.nextIface = some openLinkPolicy) :
    ∃ start actions before action after,
      (StandardDataPlaneBridge.model (prototype records installations entries roles policies epoch codec material)
        records.inventory.ifaces (completeDeployment records installations policies codec networks attachments services base) {}).initial start ∧
      (StandardDataPlaneBridge.model (prototype records installations entries roles policies epoch codec material)
        records.inventory.ifaces (completeDeployment records installations policies codec networks attachments services base) {}).lts.MTr start actions before ∧
      (StandardDataPlaneBridge.model (prototype records installations entries roles policies epoch codec material)
        records.inventory.ifaces (completeDeployment records installations policies codec networks attachments services base) {}).lts.Tr before action after ∧
      action.operation = .linkTransmit ∧ before.deviceState = sample.egressReady records ∧
      requiredSizing roles before.deviceState.iface = true ∧ before.deviceState.frame.payload ≠ 0 := by
  let binding := prototype records installations entries roles policies epoch codec material
  let net := completeDeployment records installations policies codec networks attachments services base
  let model := StandardDataPlaneBridge.model binding records.inventory.ifaces net {}
  obtain ⟨network, networkMember, ingressEnclave, origin⟩ := sourceChecked.1
  have allowed : binding.SourceRequestAllowed net sample.flow.request := by
    refine ⟨Or.inl ⟨sample.template, rfl⟩, rfl, ?_⟩
    change match sourceOrigin entries records.componentName sample.flow.domain with
      | .protectedNetwork network => _
      | .management component => _
      | .control component protocol => _
    rw [origin]
    exact ⟨ingressEnclave, network, networkMember, rfl⟩
  have sourceState : binding.SourceState sample.flow.request sample.datagram = sample.start := by
    change (DeviceExecutionBinding.SourceState binding sample.flow.request sample.datagram) = _
    unfold DeviceExecutionBinding.SourceState
    have redOrigin : binding.origin sample.flow.request.originDomain = .protectedNetwork network.id := origin
    rw [redOrigin]
    rfl

  obtain ⟨_, start, initialized, sameStart, _⟩ := covered.sources.2.1
    sample.flow.request [sample.datagram] sample.datagram allowed sourceChecked.2 (by simp)
  have nativeRun := sample.accepted_prefix records installations entries roles policies epoch codec material checked
  obtain ⟨actions, before, run, sameBefore⟩ := model.lift_accepted_native_run covered.deviceSteps nativeRun start
    (sameStart.trans sourceState)
  have budgets := size_checks_from_captured_records records installations roles policies codec sizeChecked
  have emissions : EmissionConditions binding.sourceProcessing :=
    source_processing_emission_conditions (sourceMtu roles) (source_mtu_minimum roles mtuChecked)
  have description := StandardDataPlaneBridge.standard_reachable_link_frame_describes binding records.inventory.ifaces net {}
    codec (requiredSizing roles) (sourceMtu roles) plaintextLimit authenticationLimit budgets.1 emissions
    ⟨fun _ => 64, fun _ => 64⟩ rfl
    (by intro iface; exact ⟨by change 64 ≤ 255; native_decide, by change 64 ≤ 255; native_decide⟩) initialized run
  change (IpsecFrameEncoding.linkEncoding codec before.deviceState.frame).Describes before.deviceState.frame at description
  change before.deviceState = sample.egressReady records at sameBefore
  rw [sameBefore] at description
  have noBefore : ¬ binding.configuration.LinkPath (sample.egressReady records).iface := by
    rintro (⟨mac, impossible, _⟩ | ⟨next, linked | linked⟩ | ⟨l2Tunnel, impossible, _⟩)
    · cases impossible
    · exact (notBridge (_,next) linked).1 rfl
    · exact (notBridge (next,_) linked).2 rfl
    · cases impossible
  have wire : binding.AcceptedStep (sample.egressReady records) .linkTransmit (sample.wired records) := by
    refine ⟨.link (L2Bridge.mem_transmit sample.nextIface rfl checked.2.2.2.2.2.2.2.2 ?_), by simp, by simp, by simp⟩
    apply decide_eq_true
    refine ⟨fun path => False.elim (noBefore path), ?_, fun _ => rfl⟩
    intro path
    rcases nextPolicy with unlinked | openPolicy
    · rcases path with ⟨mac, impossible, _⟩ | ⟨next, forward | backward⟩ | ⟨l2Tunnel, impossible, _⟩
      · cases impossible
      · exact False.elim ((unlinked (sample.nextIface,next) forward).1 rfl)
      · exact False.elim ((unlinked (next,sample.nextIface) backward).2 rfl)
      · cases impossible
    · refine ⟨IpsecFrameEncoding.linkEncoding codec (sample.egressReady records).frame, rfl, description,
        openLinkPolicy, openPolicy, rfl⟩
  obtain ⟨action, after, tr, operation, _⟩ := covered.deviceSteps before .linkTransmit (sample.wired records)
    (by
      change binding.AcceptedStep before.deviceState .linkTransmit (sample.wired records)
      rw [sameBefore]
      exact wire)
  refine ⟨start, actions, before, action, after, initialized, run, tr, ?_, sameBefore, ?_, ?_⟩
  · exact Option.some.inj operation
  · rw [sameBefore]
    exact required
  · rw [sameBefore]
    change PayloadCode sample.flow.request.application ≠ 0
    change PayloadCode ([71, 69, 84, 32, 47, 32, 72, 84, 84, 80] : List UInt8) ≠ 0
    native_decide
end TDN.Deployments.MtuSizing_Records
