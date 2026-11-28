import TDN.Requirements.OuterToGrayInterfaceAllowlist
import TDN.Models.MultiProtocolHeaderInvariants
import TDN.Models.RawIkeAndUdpEspByteOffsets

namespace TDN.Requirements.Msc
open Compliance DeriveEndpointInputOutputRules

lemma IPsecPacket.not_ethernet (packet : PacketPolicy.Packet) (ipsec : IPsecPacket packet) :
    packet.protocol ≠ "ethernet" := by
  rcases ipsec with esp | ike | udpESP
  · simp [esp]
  · simp [ike.1]
  · simp [udpESP.1]

lemma IPsecPacket.inner_pair_is_ip (net : MscNetwork) (traffic : Traffic)
    (source destination : String) (ipsec : IPsecPacket traffic.packet)
    (noL2Tunnels : net.l2TunnelBindings = []) (pair : net.InnerPair traffic source destination) :
    traffic.sourceDevice = some source ∧ traffic.destinationDevice = some destination ∧
      (∃ interface ∈ net.interfaces, interface.device = source ∧ interface.zone = .gray ∧
        interface.address = some traffic.packet.source) ∧
      ∃ interface ∈ net.interfaces, interface.device = destination ∧ interface.zone = .gray ∧
        interface.address = some traffic.packet.destination := by
  have nonEthernet := IPsecPacket.not_ethernet traffic.packet ipsec
  rcases pair with ordinary | link | mka | l2Tunnel
  · simpa only [Interface.PacketAddress, nonEthernet, false_and, ↓reduceIte] using ordinary
  · obtain ⟨association, bytes, _, _, alternatives⟩ := link
    rcases alternatives with ⟨macsec, _⟩ | ⟨mka, _⟩
    · exact False.elim (nonEthernet macsec.1.1)
    · exact False.elim (nonEthernet mka.1.1)
  · obtain ⟨_, _, _, _, mka, _⟩ := mka
    exact False.elim (nonEthernet mka.1.1)
  · obtain ⟨binding, member, _⟩ := l2Tunnel
    simp [noL2Tunnels] at member

def InnerIPsecAddressCoverage (net : MscNetwork) (pairs : List InnerIpsecPair) : Prop :=
  ∀ tunnel ∈ net.tunnels, tunnel.layer = .inner →
    ∀ source ∈ net.interfaces, source.device = tunnel.sender → source.zone = .gray →
      ∀ destination ∈ net.interfaces, destination.device = tunnel.receiver → destination.zone = .gray →
        ∃ record ∈ pairs, source.address = some record.endpoints.sourceAddress ∧
          destination.address = some record.endpoints.destinationAddress

instance (net : MscNetwork) (pairs : List InnerIpsecPair) :
    Decidable (InnerIPsecAddressCoverage net pairs) := by
  unfold InnerIPsecAddressCoverage
  infer_instance

lemma appropriate_inner_ipsec_has_record (net : MscNetwork) (pairs : List InnerIpsecPair)
    (udp : net.udpBindings = []) (l2Tunnel : net.l2TunnelBindings = [])
    (innerUsesIpsec : ∀ tunnel ∈ net.tunnels, tunnel.layer = .inner → tunnel.protocol = .ipsec)
    (coverage : InnerIPsecAddressCoverage net pairs) (traffic : Traffic)
    (appropriate : net.AppropriateInnerTunnel traffic) :
    IPsecPacket traffic.packet ∧ ∃ record ∈ pairs,
      traffic.packet.source = record.endpoints.sourceAddress ∧
      traffic.packet.destination = record.endpoints.destinationAddress := by
  obtain ⟨tunnel, member, layer, pair, protocol⟩ := appropriate
  have tunnelUsesIpsec := innerUsesIpsec tunnel member layer
  have ipsec : IPsecPacket traffic.packet := by
    rcases protocol with ⟨_, protocol⟩ | ⟨macsec, _⟩
    · rcases protocol with native | configured
      · exact native
      · simp [MscNetwork.ConfiguredUDPProtocol, MscNetwork.UDPModePacket, udp] at configured
    · simp [tunnelUsesIpsec] at macsec
  obtain ⟨_, _, source, destination⟩ :=
    IPsecPacket.inner_pair_is_ip net traffic tunnel.sender tunnel.receiver ipsec l2Tunnel pair
  obtain ⟨sourceInterface, sourceMember, sourceOwner, sourceGray, sourceAddress⟩ := source
  obtain ⟨destinationInterface, destinationMember, destinationOwner, destinationGray,
    destinationAddress⟩ := destination
  obtain ⟨record, recordMember, first, second⟩ := coverage tunnel member layer sourceInterface
    sourceMember sourceOwner sourceGray destinationInterface destinationMember destinationOwner destinationGray
  exact ⟨ipsec, record, recordMember, Option.some.inj (sourceAddress.symm.trans first),
    Option.some.inj (destinationAddress.symm.trans second)⟩

lemma outer_ipsec_allowance_has_record (net : MscNetwork) (pairs : List InnerIpsecPair)
    (udp : net.udpBindings = []) (l2Tunnel : net.l2TunnelBindings = [])
    (mechanisms : ∀ tunnel ∈ net.tunnels, tunnel.layer = .inner → tunnel.protocol = .ipsec)
    (coverage : InnerIPsecAddressCoverage net pairs)
    (noApproved : ∀ component traffic, ¬ net.policyApproved component traffic)
    (noManagement : ∀ component traffic, ¬ net.grayManagementService component traffic)
    (component : String) (traffic : Traffic)
    (allowance : OuterPolicyAllowance net component false traffic) :
    IPsecPacket traffic.packet ∧ ∃ record ∈ pairs,
      traffic.packet.source = record.endpoints.sourceAddress ∧
      traffic.packet.destination = record.endpoints.destinationAddress := by
  rcases allowance with ⟨_, sameLevel | management⟩ | ⟨cdp, _⟩ | ⟨_, approved⟩
  · exact appropriate_inner_ipsec_has_record net pairs udp l2Tunnel mechanisms coverage traffic sameLevel.2
  · exact False.elim (noManagement component traffic management.1)
  · cases cdp
  · exact False.elim (noApproved component traffic approved)

end TDN.Requirements.Msc
