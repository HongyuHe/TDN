import TDN.Deployments.OuterTunnelNoBypass_Baseline
import TDN.Deployments.MtuSizing_DownstreamHops

namespace TDN.Deployments.OuterTunnelNoBypass_Baseline
open Compliance Requirements Requirements.Msc OuterToGray_DeviceModel MtuSizing_Records StandardDataPlaneBridge MultiProtocolForwarding LayeredFrame

structure DeliveryMove where
  step : SizingMove
  domain : Nat
  source : IpsecLocalSa
  receiver : IpsecLocalSa

def DeliveryMove.after (move : DeliveryMove) (before : MultiProtocolForwarding.TunnelForwardingState) : MultiProtocolForwarding.TunnelForwardingState :=
  match move.step.operation with
  | .decryptIPsec => match before.frame.body with
      | .ipsec _ body => { before with
          isInitialEntry := false, datapathStage := .ingress,
          ingressIface := before.iface, frame := (records.configuration.restoredFrame before.frame body),
          authenticatedInboundPolicies := [move.step.policy.id], conntrackState := "new" }
      | _ => before
  | .inputFilter => { before with isInitialEntry := false, datapathStage := .localInput }
  | .deliver => { before with isInitialEntry := false, datapathStage := .delivered }
  | _ => move.step.after records before

def DeliveryMove.Check (move : DeliveryMove) (before : MultiProtocolForwarding.TunnelForwardingState) : Prop :=
  match move.step.operation with
  | .decryptIPsec => match before.frame.body with
      | .ipsec actual body => before.datapathStage = .received ∧
          actual = move.step.policy.saTuple move.step.association ∧
          move.step.policy ∈ capturedConfiguration.ip.ingressPolicies before.iface ∧
          move.step.association ∈ capturedConfiguration.ip.ingressSAs before.iface ∧
          DataPlaneForwarding.saMatchesPolicy move.step.association move.step.policy ∧
          body.visibleHeader = some move.step.header ∧ move.step.policy.matches move.step.header = true
      | _ => False
  | .inputFilter => before.datapathStage = .ingress ∧
      records.configuration.visibleHeader before.frame = some move.step.header ∧
      records.configuration.ip.localAddress before.iface move.step.header.destination ∧
      PacketPolicy.AclAllows (records.configuration.ip.inputRules before.iface)
        (records.configuration.ip.inputDefaultPolicy before.iface)
        (policyHeader { records.configuration with l3PacketBytes := fun body _ => IpsecFrameEncoding.networkLength body }
          before move.step.header)
  | .deliver => before.datapathStage = .localInput ∧ before.frame.body = .datagram move.step.header ∧
      records.configuration.ip.ifaceSecurityDomain before.iface = some move.domain
  | _ => move.step.Check records installations before

instance deliveryMoveCheckDecidable (move : DeliveryMove) (before : MultiProtocolForwarding.TunnelForwardingState) : Decidable (move.Check before) := by
  unfold DeliveryMove.Check PacketPolicy.AclAllows
  cases move.step.operation <;> dsimp only <;> try infer_instance
  all_goals try { cases before.frame.body <;> dsimp only <;> infer_instance }
  all_goals dsimp [Records.configuration]; infer_instance

def DeliveryMove.Keys (move : DeliveryMove) (primitive : ESPWire.GCMPrimitive IpsecKeyMaterial)
    (before : MultiProtocolForwarding.TunnelForwardingState) : Prop :=
  move.step.operation = .decryptIPsec →
    move.source ∈ (deviceBinding primitive).ipsecInstallations ∧ move.receiver ∈ (deviceBinding primitive).ipsecInstallations ∧
    ∃ saTuple body, before.frame.body = .ipsec saTuple body ∧ (move.after before).frame.body = body ∧
      move.source.OutboundSaTuple (deviceBinding primitive) saTuple ∧ move.receiver.InboundSaTuple (deviceBinding primitive) before.iface saTuple ∧
      IPsecKeyMaterialMatches (deviceBinding primitive).ipsecKeyMaterial move.source move.receiver

lemma DeliveryMove.device_step (move : DeliveryMove) (primitive : ESPWire.GCMPrimitive IpsecKeyMaterial)
    (before : MultiProtocolForwarding.TunnelForwardingState) (checked : move.Check before)
    (links : move.step.LinkCheck records linkPolicies before)
    (description : (IpsecFrameEncoding.linkEncoding (codec primitive) before.frame).Describes before.frame) :
    DeviceDatapath.Step (configuration primitive) before move.step.operation (move.after before) := by
  by_cases decryption : move.step.operation = .decryptIPsec
  · cases shape : before.frame.body <;> simp only [DeliveryMove.Check, decryption, shape] at checked
    next association body =>
      obtain ⟨stage, same, configured, installed, bound, visible, selector⟩ := checked
      have encrypted : before.frame.body = .ipsec (move.step.policy.saTuple move.step.association) body := shape.trans (congrArg (fun saTuple => EncapStack.ipsec saTuple body) same)
      simpa [DeliveryMove.after, decryption, shape, TunnelForwardingModel.restoredFrame, configuration,
        completeConfiguration, directionalConfiguration, Records.configuration] using
        (DeviceDatapath.Step.ipsec (IpsecXfrm.mem_decrypt (c := configuration primitive) move.step.policy move.step.association
          body move.step.header stage encrypted visible ⟨configured, installed, bound, selector⟩ "new" (List.Mem.head _)))
  · by_cases input : move.step.operation = .inputFilter
    · simp only [DeliveryMove.Check, input] at checked
      obtain ⟨stage, visible, localAddress, accepted⟩ := checked
      simpa only [DeliveryMove.after, input] using
        (DeviceDatapath.Step.filter (NetfilterAcl.mem_input (c := configuration primitive) stage visible ⟨localAddress, accepted⟩))
    · by_cases delivery : move.step.operation = .deliver
      · simp only [DeliveryMove.Check, delivery] at checked
        obtain ⟨stage, plain, domain⟩ := checked
        simpa only [DeliveryMove.after, delivery] using
          (DeviceDatapath.Step.deliver (DeviceDatapath.mem_deliver (c := configuration primitive) move.domain stage plain domain
            (by simp [TunnelForwardingModel.deliveryAllowed, TunnelFrame.visibleHeader, plain, EncapStack.visibleHeader])))
      · have ordinary : move.step.Check records installations before := by
          simpa only [DeliveryMove.Check, decryption, input, delivery] using checked
        have same : move.after before = move.step.after records before := by
          cases operation : move.step.operation <;> simp_all [DeliveryMove.after]
        rw [same]
        exact move.step.step records installations linkPolicies (codec primitive) before ordinary links description

lemma DeliveryMove.accepted (move : DeliveryMove) (primitive : ESPWire.GCMPrimitive IpsecKeyMaterial)
    (before : MultiProtocolForwarding.TunnelForwardingState) (checked : move.Check before)
    (keys : move.Keys primitive before) (links : move.step.LinkCheck records linkPolicies before)
    (description : (IpsecFrameEncoding.linkEncoding (codec primitive) before.frame).Describes before.frame) :
    (interpretedForwarding primitive).deviceDataPlane.AcceptedStep before move.step.operation (move.after before) := by
  refine ⟨move.device_step primitive before checked links description, ?_, ?_, ?_⟩
  · intro impossible
    simp [DeliveryMove.Check, impossible, MtuSizing_Records.SizingMove.Check] at checked
  · intro decrypted
    obtain ⟨source, receiver, saTuple, body, original, restored, outbound, inbound, matching⟩ := keys decrypted
    exact ⟨move.source, source, move.receiver, receiver, saTuple, body, original, restored, outbound, inbound, matching⟩
  · intro impossible
    simp [DeliveryMove.Check, impossible, MtuSizing_Records.SizingMove.Check] at checked

end TDN.Deployments.OuterTunnelNoBypass_Baseline
