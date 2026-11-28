import TDN.Requirements.MscNetworkRequirements
import TDN.Models.Datapath.IpsecXfrm
import TDN.Models.Datapath.NetfilterAcl
import TDN.Models.IkeAndEspPacketFormats

namespace TDN.Requirements.Msc.OuterGrayIke
open Compliance DataPlaneForwarding PacketPolicy

structure PeerFlow where
  source : Nat
  destination : Nat
  ingress : Nat
  egress : Nat
  mtu : Nat

inductive IkeTransport where
  | udp500 | udp4500
  deriving DecidableEq

def IkeTransport.port : IkeTransport → Nat
  | .udp500 => 500
  | .udp4500 => 4500

def IkeTransport.form : IkeTransport → IpsecForm
  | .udp500 => .request500
  | .udp4500 => .request4500

private def ikeNotification : List UInt8 :=
  [0,0,0,0,0,0,0,1, 0,0,0,0,0,0,0,0, 41,32,34,32, 0,0,0,0, 0,0,0,36,
   0,0,0,8, 0,0,0,14]

def PeerFlow.probe (flow : PeerFlow) (tables : DataPlaneModel) (transport : IkeTransport) : Packet :=
  let bytes := match transport with
    | .udp500 => ikeNotification
    | .udp4500 => [0,0,0,0] ++ ikeNotification
  { source := flow.source, destination := flow.destination, protocol := "udp"
    ingress := tables.interfaceName flow.ingress, egress := "", ipv4Ihl := 5, hopLimit := 64
    sourcePort := transport.port, destinationPort := transport.port, ipv4FragmentOffset := some 0
    payloadBytes := some bytes, l3PacketBytes := some (28 + bytes.length)
    matchedInboundPolicyIds := [], matchedOutboundPolicyIds := [], connectionState := "NEW" }

def PeerFlow.selector (flow : PeerFlow) (tables : DataPlaneModel) (transport : IkeTransport)
    (inbound : List Nat) : AclFlowSelector :=
  let header := flow.probe tables transport
  transport.form.mask flow.source flow.destination header.ingress (tables.interfaceName flow.egress)
    inbound ((lookupSpdPolicies (tables.egressPolicies flow.egress) header).map IpsecPolicy.id) flow.mtu

inductive Admission where
  | permitted | denied | undetermined
  deriving DecidableEq, Repr, Inhabited

def PeerFlow.admission (flow : PeerFlow) (tables : DataPlaneModel) (transport : IkeTransport)
    (inbound : List Nat) : Admission :=
  let selector := flow.selector tables transport inbound
  let packet := tables.aclPacket flow.egress (flow.probe tables transport) inbound
  if selector.checkPermittedByAclChain (tables.forwardRules flow.egress) then .permitted
  else if packet.IPsecUDPFraming ∧ selector.Matches packet ∧
      IpFilterHook.forward.evalHook tables flow.egress packet = .deny then .denied
  else .undetermined

theorem permitted_ike_flow_forwards_matching_packets (flow : PeerFlow) (tables : DataPlaneModel)
    (transport : IkeTransport) (inbound : List Nat)
    (admitted : flow.admission tables transport inbound = .permitted) (packet : Packet)
    (matched : (flow.selector tables transport inbound).Matches packet) :
    IpFilterHook.forward.accepts tables flow.egress packet := by
  simp only [PeerFlow.admission] at admitted
  split at admitted
  next covered =>
    apply AclFlowSelector.covered_packets_are_allowed _ _ _ _ packet matched
    exact (AclFlowSelector.finite_covers_correct _ _).mp covered
  next => split at admitted <;> contradiction

theorem denied_ike_flow_has_rejected_packet (flow : PeerFlow) (tables : DataPlaneModel)
    (transport : IkeTransport) (inbound : List Nat)
    (denied : flow.admission tables transport inbound = .denied) :
    ∃ packet, packet.IPsecUDPFraming ∧ (flow.selector tables transport inbound).Matches packet ∧
      IpFilterHook.forward.evalHook tables flow.egress packet = .deny := by
  simp only [PeerFlow.admission] at denied
  split at denied
  next => contradiction
  next =>
    split at denied
    next rejected => exact ⟨_, rejected⟩
    next => contradiction

theorem denied_eligible_forward_violates_outer_gray_policy (net : MscNetwork)
    (cdpOnGray : Bool) (interface : Interface) (member : interface ∈ net.interfaces)
    (outer : net.IsLayer interface.device .outer) (gray : interface.zone = .gray)
    (direction : Direction) (traffic : Traffic) (tables : DataPlaneModel) (egress : Nat)
    (eligible : net.PacketEligibleAt interface direction .forward traffic)
    (restrictions : OuterGrayRestrictions net interface direction cdpOnGray traffic)
    (allowance : OuterPolicyAllowance net interface.device cdpOnGray traffic)
    (recorded : ∀ policy ∈ net.policies, policy.interface = interface.id →
      policy.direction = direction → policy.hook = .forward →
      policy.rules = tables.forwardRules egress ∧ policy.defaultVerdict = tables.forwardDefaultPolicy egress)
    (denied : IpFilterHook.forward.evalHook tables egress traffic.packet = .deny) :
    ¬ outer_gray_interface_policy net.architecture cdpOnGray := by
  intro claim
  obtain ⟨_, _, _, _, interfaces⟩ := claim
  obtain ⟨_, _, permits⟩ := interfaces interface member (Or.inl rfl) outer gray
  obtain ⟨_, _, policy, listed, name, side, hook, _, accepted⟩ :=
    permits direction .forward traffic eligible restrictions allowance
  obtain ⟨rules, fallback⟩ := recorded policy listed name side hook
  change Filter.evaluate (policy.rules.map PacketAclRule.toFilter) policy.defaultVerdict traffic.packet = .allow at accepted
  rw [rules, fallback] at accepted
  exact Filter.Verdict.noConfusion (accepted.symm.trans denied)

def PeerFlow.outboundAdmission (flow : PeerFlow) (tables : DataPlaneModel) (transport : IkeTransport) :
    Admission :=
  if (IpsecXfrm.outbound tables flow.egress (flow.probe tables transport)).isEmpty then .undetermined
  else flow.admission tables transport []

def PeerFlow.inboundAdmissions (flow : PeerFlow) (tables : DataPlaneModel) (transport : IkeTransport) :
    List Admission :=
  match IpsecXfrm.inbound tables flow.ingress (flow.probe tables transport) with
  | [] => [.undetermined]
  | states => states.map fun (policy, _) => flow.admission tables transport [policy.id]

end TDN.Requirements.Msc.OuterGrayIke
