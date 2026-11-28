import TDN.Deployments.MtuSizing_SourceToFirstLink

namespace TDN.Deployments.MtuSizing_Records
open Compliance Requirements OuterToGray_DeviceModel MultiProtocolForwarding LayeredFrame

structure SizingMove where
  operation : MultiProtocolForwarding.TunnelForwardingAction
  header : PacketPolicy.Packet
  next : Nat
  route : DataPlaneForwarding.FibRoute
  policy : DataPlaneForwarding.IpsecPolicy
  association : DataPlaneForwarding.InstalledSa


def SizingMove.after (move : SizingMove) (records : Records) (before : MultiProtocolForwarding.TunnelForwardingState) :
    MultiProtocolForwarding.TunnelForwardingState :=
  match move.operation with
  | .receive => { before with
      isInitialEntry := false, datapathStage := .ingress,
      ingressIface := before.iface, authenticatedInboundPolicies := [], conntrackState := "new" }
  | .route => if before.datapathStage = .encapsulated then
      { before with
      isInitialEntry := false, iface := move.route.egress, datapathStage := .egressReady }
    else { before with
      isInitialEntry := false, iface := move.route.egress, datapathStage := .routed,
      frame := records.configuration.forwardedFrame before.frame }
  | .forwardFilter => { before with
      isInitialEntry := false, datapathStage := .filtered }
  | .encryptIPsec => { before with
      isInitialEntry := false, datapathStage := .encapsulated,
      frame := records.configuration.ipsecFrame before.iface before.frame (move.policy.saTuple move.association) }
  | .forwardWithoutEncap => { before with
      isInitialEntry := false, datapathStage := .egressReady }
  | .linkTransmit => { before with
      isInitialEntry := false, iface := move.next, datapathStage := .received, authenticatedInboundPolicies := [] }
  | .bridge => { before with
      isInitialEntry := false, iface := move.next, datapathStage := .egressReady }
  | _ => before


def SizingMove.Check (move : SizingMove) (records : Records) (installations : List PublicSaRecord)
    (before : MultiProtocolForwarding.TunnelForwardingState) : Prop :=
  match move.operation with
  | .receive => before.datapathStage = .received ∧ records.configuration.visibleHeader before.frame = some move.header
  | .route => records.configuration.visibleHeader before.frame = some move.header ∧
      DataPlaneForwarding.SelectedFibRoute records.routes move.route move.header ∧ move.route.ingress = before.iface ∧
      (before.datapathStage = .encapsulated ∨ before.datapathStage = .ingress ∧ 1 < move.header.hopLimit)
  | .forwardFilter => before.datapathStage = .routed ∧ records.configuration.visibleHeader before.frame = some move.header ∧
      PacketPolicy.AclAllows (records.configuration.ip.forwardRules before.iface)
        (records.configuration.ip.forwardDefaultPolicy before.iface)
        (policyHeader { records.configuration with l3PacketBytes := fun body _ => IpsecFrameEncoding.networkLength body }
          before move.header)
  | .encryptIPsec => before.datapathStage = .filtered ∧ records.configuration.visibleHeader before.frame = some move.header ∧
      move.policy ∈ DataPlaneForwarding.lookupSpdPolicies (records.configuration.ip.egressPolicies before.iface) move.header ∧
      move.association ∈ directionalStates installations (records.configuration.ip.owner before.iface) .outbound ∧
      DataPlaneForwarding.saMatchesPolicy move.association move.policy
  | .forwardWithoutEncap => before.datapathStage = .filtered ∧ records.configuration.visibleHeader before.frame = some move.header ∧
      DataPlaneForwarding.lookupSpdPolicies (records.configuration.ip.egressPolicies before.iface) move.header = []
  | .linkTransmit => before.datapathStage = .egressReady ∧ (before.iface, move.next) ∈ records.links
  | .bridge => before.datapathStage = .received ∧ (before.iface, move.next) ∈ records.bridges
  | _ => False

instance (move : SizingMove) (records : Records) (installations : List PublicSaRecord)
    (before : MultiProtocolForwarding.TunnelForwardingState) : Decidable (move.Check records installations before) := by
  unfold SizingMove.Check PacketPolicy.AclAllows
  cases move.operation <;> infer_instance


def SizingOpenIface (records : Records) (policies : List (Nat × LinkAdmission.IfacePolicy)) (iface : Nat) : Prop :=
  (∀ edge ∈ records.bridges, edge.1 ≠ iface ∧ edge.2 ≠ iface) ∨
    LinkAdmission.lookup policies iface = some openLinkPolicy

instance (records : Records) (policies : List (Nat × LinkAdmission.IfacePolicy)) (iface : Nat) :
    Decidable (SizingOpenIface records policies iface) := by
  unfold SizingOpenIface
  infer_instance


def SizingMove.LinkCheck (move : SizingMove) (records : Records)
    (policies : List (Nat × LinkAdmission.IfacePolicy)) (before : MultiProtocolForwarding.TunnelForwardingState) : Prop :=
  move.operation = .linkTransmit ∨ move.operation = .bridge →
    SizingOpenIface records policies before.iface ∧ SizingOpenIface records policies (move.after records before).iface

instance (move : SizingMove) (records : Records) (policies : List (Nat × LinkAdmission.IfacePolicy))
    (before : MultiProtocolForwarding.TunnelForwardingState) : Decidable (move.LinkCheck records policies before) := by
  unfold SizingMove.LinkCheck
  infer_instance


theorem sizing_open_iface_admits {Key : Type} (records : Records)
    (installations : List PublicSaRecord) (policies : List (Nat × LinkAdmission.IfacePolicy))
    (codec : IpsecFrameEncoding.Codec Key) (iface : Nat) (frame : TunnelFrame) (outbound : Bool)
    (checked : SizingOpenIface records policies iface)
    (description : (IpsecFrameEncoding.linkEncoding codec frame).Describes frame)
    (path : (completeConfiguration records installations policies codec).LinkPath iface) :
    (completeConfiguration records installations policies codec).LinkAdmitted iface outbound frame := by
  rcases checked with unlinked | openPolicy
  · rcases path with ⟨mac, impossible, _⟩ | ⟨next, forward | backward⟩ | ⟨l2Tunnel, impossible, _⟩
    · cases impossible
    · exact False.elim ((unlinked (iface,next) forward).1 rfl)
    · exact False.elim ((unlinked (next,iface) backward).2 rfl)
    · cases impossible
  · refine ⟨IpsecFrameEncoding.linkEncoding codec frame, rfl, description, openLinkPolicy, openPolicy, ?_⟩
    cases outbound <;> rfl


theorem SizingMove.step {Key : Type} (move : SizingMove) (records : Records)
    (installations : List PublicSaRecord) (policies : List (Nat × LinkAdmission.IfacePolicy))
    (codec : IpsecFrameEncoding.Codec Key) (before : MultiProtocolForwarding.TunnelForwardingState)
    (checked : move.Check records installations before)
    (linkChecked : move.LinkCheck records policies before)
    (description : (IpsecFrameEncoding.linkEncoding codec before.frame).Describes before.frame) :
    DeviceDatapath.Step (completeConfiguration records installations policies codec)
      before move.operation (move.after records before) := by
  cases operation : move.operation <;> simp only [SizingMove.Check, operation] at checked
  all_goals simp only [SizingMove.after, operation]
  case receive => exact .receive (DeviceDatapath.mem_receive checked.1 checked.2 "new" (List.Mem.head _))
  case route =>
    rcases checked with ⟨visible, selected, entry, stage | ⟨stage, hops⟩⟩
    · simpa only [stage, ite_true] using
        (DeviceDatapath.Step.routing (IpRouting.mem_outer (c := completeConfiguration records installations policies codec)
          move.route stage visible ⟨selected, entry⟩))
    · simpa [stage, TunnelForwardingModel.forwardedFrame, completeConfiguration, directionalConfiguration] using
        (DeviceDatapath.Step.routing (IpRouting.mem_transit (c := completeConfiguration records installations policies codec)
          move.route stage visible ⟨selected, entry⟩ hops))
  case forwardFilter => exact .filter (NetfilterAcl.mem_forward checked.1 checked.2.1 checked.2.2)
  case encryptIPsec =>
    exact .ipsec (IpsecXfrm.mem_encrypt move.policy move.association checked.1 checked.2.1
      ⟨checked.2.2.1, checked.2.2.2.1, checked.2.2.2.2⟩)
  case forwardWithoutEncap => exact .ipsec (IpsecXfrm.mem_bypass checked.1 checked.2.1 checked.2.2)
  case linkTransmit =>
    apply DeviceDatapath.Step.link
    apply L2Bridge.mem_transmit move.next checked.1 checked.2
    obtain ⟨first, last⟩ := linkChecked (Or.inl operation)
    simp only [SizingMove.after, operation] at last
    apply decide_eq_true
    refine ⟨sizing_open_iface_admits records installations policies codec _ _ true first description, ?_, fun _ => rfl⟩
    exact sizing_open_iface_admits records installations policies codec _ _ false last description
  case bridge =>
    apply DeviceDatapath.Step.bridge
    apply L2Bridge.mem_bridge move.next checked.1 checked.2
    obtain ⟨first, last⟩ := linkChecked (Or.inr operation)
    simp only [SizingMove.after, operation] at last
    refine ⟨?_, ?_⟩
    · exact sizing_open_iface_admits records installations policies codec before.iface before.frame false first description
        (Or.inr (Or.inl ⟨move.next, Or.inl checked.2⟩))
    · exact sizing_open_iface_admits records installations policies codec move.next before.frame true last description
        (Or.inr (Or.inl ⟨before.iface, Or.inr checked.2⟩))


theorem SizingMove.accepted {Key : Type} (move : SizingMove) (records : Records)
    (installations : List PublicSaRecord) (entries : List SourceEntry) (roles : List SizingRole)
    (policies : List (Nat × LinkAdmission.IfacePolicy)) (epoch : String)
    (codec : IpsecFrameEncoding.Codec Key) (material : String → IpsecKeyMaterial)
    (before : MultiProtocolForwarding.TunnelForwardingState) (checked : move.Check records installations before)
    (linkChecked : move.LinkCheck records policies before)
    (description : (IpsecFrameEncoding.linkEncoding codec before.frame).Describes before.frame) :
    (prototype records installations entries roles policies epoch codec material).AcceptedStep
      before move.operation (move.after records before) := by
  refine ⟨move.step records installations policies codec before checked linkChecked description, ?_, ?_, ?_⟩
  all_goals intro impossible; simp only [SizingMove.Check, impossible] at checked


def sizingFinish (records : Records) (before : MultiProtocolForwarding.TunnelForwardingState) : List SizingMove → MultiProtocolForwarding.TunnelForwardingState
  | [] => before
  | move :: rest => sizingFinish records (move.after records before) rest


def sizingContinuationChecked (records : Records) (installations : List PublicSaRecord)
    (policies : List (Nat × LinkAdmission.IfacePolicy)) (before : MultiProtocolForwarding.TunnelForwardingState) :
    List SizingMove → Prop
  | [] => True
  | move :: rest => move.Check records installations before ∧ move.LinkCheck records policies before ∧
      sizingContinuationChecked records installations policies (move.after records before) rest

instance (records : Records) (installations : List PublicSaRecord)
    (policies : List (Nat × LinkAdmission.IfacePolicy)) (before : MultiProtocolForwarding.TunnelForwardingState)
    (moves : List SizingMove) : Decidable (sizingContinuationChecked records installations policies before moves) := by
  induction moves generalizing before with
  | nil => exact isTrue trivial
  | cons move rest ih =>
    change Decidable (move.Check records installations before ∧ move.LinkCheck records policies before ∧ _)
    have := ih (move.after records before)
    infer_instance


theorem sizing_continuation_reaches {Key : Type} (records : Records)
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
    (moves : List SizingMove) (start first : StandardDataPlaneBridge.State records.inventory.ifaces)
    (actions : List (StandardDataPlaneBridge.Action records.inventory.ifaces))
    (initialized : (StandardDataPlaneBridge.model
      (prototype records installations entries roles policies epoch codec material) records.inventory.ifaces
      (completeDeployment records installations policies codec networks attachments services base) {}).initial start)
    (run : (StandardDataPlaneBridge.model
      (prototype records installations entries roles policies epoch codec material) records.inventory.ifaces
      (completeDeployment records installations policies codec networks attachments services base) {}).lts.MTr start actions first)
    (checked : sizingContinuationChecked records installations policies first.deviceState moves) :
    ∃ steps last, (StandardDataPlaneBridge.model
      (prototype records installations entries roles policies epoch codec material) records.inventory.ifaces
      (completeDeployment records installations policies codec networks attachments services base) {}).lts.MTr start steps last ∧
      last.deviceState = sizingFinish records first.deviceState moves ∧ last.deviceState.frame.payload = first.deviceState.frame.payload := by
  let binding := prototype records installations entries roles policies epoch codec material
  let net := completeDeployment records installations policies codec networks attachments services base
  let model := StandardDataPlaneBridge.model binding records.inventory.ifaces net {}
  have budgets := size_checks_from_captured_records records installations roles policies codec sizeChecked
  have emissions : PacketSource.EmissionConditions binding.sourceProcessing :=
    PacketSource.source_processing_emission_conditions (sourceMtu roles) (source_mtu_minimum roles mtuChecked)
  induction moves generalizing first actions with
  | nil => exact ⟨actions, first, run, rfl, rfl⟩
  | cons move rest ih =>
    obtain ⟨stepChecked, linkChecked, tailChecked⟩ := checked
    have description := StandardDataPlaneBridge.standard_reachable_link_frame_describes binding records.inventory.ifaces net {}
      codec (requiredSizing roles) (sourceMtu roles) plaintextLimit authenticationLimit budgets.1 emissions
      ⟨fun _ => 64, fun _ => 64⟩ rfl
      (by intro iface; exact ⟨by change 64 ≤ 255; native_decide, by change 64 ≤ 255; native_decide⟩) initialized run
    have accepted := move.accepted records installations entries roles policies epoch codec material
      first.deviceState stepChecked linkChecked description
    obtain ⟨action, after, tr, operation, same⟩ := covered.deviceSteps first move.operation (move.after records first.deviceState) accepted
    change after.deviceState = move.after records first.deviceState at same
    obtain ⟨steps, last, reached, final, payload⟩ := ih after (actions ++ [action])
      ((Cslib.LTS.MTr.append_iff model.lts).mpr ⟨first, run, Cslib.LTS.MTr.stepL tr Cslib.LTS.MTr.refl⟩)
      (by simpa only [same] using tailChecked)
    refine ⟨steps, last, reached, ?_, ?_⟩
    · simpa only [sizingFinish, same] using final
    · rw [same] at payload
      exact payload.trans (MultiProtocolForwarding.step_preserves_payload
        accepted.1).1


theorem sizing_continuation_transmits {Key : Type} (records : Records)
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
    (moves : List SizingMove) (transmission : SizingMove)
    (start first : StandardDataPlaneBridge.State records.inventory.ifaces)
    (actions : List (StandardDataPlaneBridge.Action records.inventory.ifaces))
    (initialized : (StandardDataPlaneBridge.model
      (prototype records installations entries roles policies epoch codec material) records.inventory.ifaces
      (completeDeployment records installations policies codec networks attachments services base) {}).initial start)
    (run : (StandardDataPlaneBridge.model
      (prototype records installations entries roles policies epoch codec material) records.inventory.ifaces
      (completeDeployment records installations policies codec networks attachments services base) {}).lts.MTr start actions first)
    (checked : sizingContinuationChecked records installations policies first.deviceState moves)
    (transmissionChecked : transmission.Check records installations (sizingFinish records first.deviceState moves))
    (linkChecked : transmission.LinkCheck records policies (sizingFinish records first.deviceState moves))
    (wire : transmission.operation = .linkTransmit)
    (endpoint : String)
    (required : ∃ setting ∈ settings roles,
      setting.interface = (sizingFinish records first.deviceState moves).iface ∧
      setting.role = .grayFirewallOrEncryptionExternal ∧ records.ifaceName setting.interface = endpoint)
    (nonempty : first.deviceState.frame.payload ≠ 0) :
    ∃ steps before action after,
      (StandardDataPlaneBridge.model (prototype records installations entries roles policies epoch codec material)
        records.inventory.ifaces (completeDeployment records installations policies codec networks attachments services base) {}).lts.MTr start steps before ∧
      (StandardDataPlaneBridge.model (prototype records installations entries roles policies epoch codec material)
        records.inventory.ifaces (completeDeployment records installations policies codec networks attachments services base) {}).lts.Tr before action after ∧
      action.operation = .linkTransmit ∧ before.deviceState.frame.payload ≠ 0 ∧
      ∃ setting ∈ settings roles, setting.interface = before.deviceState.iface ∧
        setting.role = .grayFirewallOrEncryptionExternal ∧ records.ifaceName setting.interface = endpoint := by
  let binding := prototype records installations entries roles policies epoch codec material
  let net := completeDeployment records installations policies codec networks attachments services base
  let model := StandardDataPlaneBridge.model binding records.inventory.ifaces net {}
  obtain ⟨steps, before, reached, same, payload⟩ := sizing_continuation_reaches records installations entries roles
    policies epoch codec material networks attachments services base covered sizeChecked mtuChecked moves
    start first actions initialized run checked
  have budgets := size_checks_from_captured_records records installations roles policies codec sizeChecked
  have emissions : PacketSource.EmissionConditions binding.sourceProcessing :=
    PacketSource.source_processing_emission_conditions (sourceMtu roles) (source_mtu_minimum roles mtuChecked)
  have description := StandardDataPlaneBridge.standard_reachable_link_frame_describes binding records.inventory.ifaces net {}
    codec (requiredSizing roles) (sourceMtu roles) plaintextLimit authenticationLimit budgets.1 emissions
    ⟨fun _ => 64, fun _ => 64⟩ rfl
    (by intro iface; exact ⟨by change 64 ≤ 255; native_decide, by change 64 ≤ 255; native_decide⟩) initialized reached
  have accepted := transmission.accepted records installations entries roles policies epoch codec material before.deviceState
    (by rw [same]; exact transmissionChecked) (by rw [same]; exact linkChecked) description
  obtain ⟨action, after, tr, operation, _⟩ := covered.deviceSteps before transmission.operation
    (transmission.after records before.deviceState) accepted
  refine ⟨steps, before, action, after, reached, tr, ?_, ?_, ?_⟩
  · exact (Option.some.inj operation).trans wire
  · rw [payload]
    exact nonempty
  · simpa only [same] using required

end TDN.Deployments.MtuSizing_Records
