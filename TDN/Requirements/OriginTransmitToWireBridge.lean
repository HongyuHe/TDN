import TDN.Requirements.AllRedOriginIfacesCovered
import TDN.Models.OriginTransmitterSatisfiesContract

namespace TDN.Compliance
open PacketSource

lemma source_header_packet_owner (net : MscNetwork) (request : Request) (packet : PacketPolicy.Packet)
    (payload : List UInt8) (address : Nat) :
    net.PacketOwner (sourceHeader request packet payload) address = net.PacketOwner packet address := by
  rfl

lemma source_header_registered_service (net : MscNetwork) (request : Request)
    (packet : PacketPolicy.Packet) (payload : List UInt8) :
    net.RegisteredService (sourceHeader request packet payload) = net.RegisteredService packet := by
  rfl

lemma source_header_class (request : Request) (packet : PacketPolicy.Packet)
    (payload : List UInt8) (same : packet.payloadBytes = some payload ∨ packet.protocol = "tcp") :
    PacketClass (sourceHeader request packet payload) = PacketClass packet := by
  have ike : PacketIKE (sourceHeader request packet payload) ↔ PacketIKE packet := by
    rcases same with bytes | tcp
    · simp only [PacketIKE, sourceHeader, bytes]
    · simp [PacketIKE, sourceHeader, tcp]
  have esp : PacketUDPESP (sourceHeader request packet payload) ↔ PacketUDPESP packet := by
    rcases same with bytes | tcp
    · simp only [PacketUDPESP, sourceHeader, bytes]
    · simp [PacketUDPESP, sourceHeader, tcp]
  have mka : PacketMKA (sourceHeader request packet payload) ↔ PacketMKA packet := by
    rcases same with bytes | tcp
    · simp only [PacketMKA, PacketIsEthernet, sourceHeader, bytes]
    · simp [PacketMKA, PacketIsEthernet, sourceHeader, tcp]
  simp only [PacketClass, PacketService, ike, esp, mka]
  rfl

lemma source_header_observed_class (net : MscNetwork) (request : Request)
    (packet : PacketPolicy.Packet) (payload : List UInt8) (noUDPBindings : net.udpBindings = [])
    (same : packet.payloadBytes = some payload ∨ packet.protocol = "tcp") :
    (net.Observe (sourceHeader request packet payload)).trafficClass = (net.Observe packet).trafficClass := by
  have ike : PacketIKE (sourceHeader request packet payload) ↔ PacketIKE packet := by
    rcases same with bytes | tcp
    · simp only [PacketIKE, sourceHeader, bytes]
    · simp [PacketIKE, sourceHeader, tcp]
  have esp : PacketUDPESP (sourceHeader request packet payload) ↔ PacketUDPESP packet := by
    rcases same with bytes | tcp
    · simp only [PacketUDPESP, sourceHeader, bytes]
    · simp [PacketUDPESP, sourceHeader, tcp]
  simp only [MscNetwork.Observe, MscNetwork.ObservedClass, noUDPBindings, List.any_nil, Bool.false_eq_true,
    ↓reduceIte, ike, esp, source_header_registered_service, source_header_class request packet payload same]
  rfl

lemma source_header_local_source (net : MscNetwork) (component : String) (request : Request)
    (packet : PacketPolicy.Packet) (payload : List UInt8) :
    net.LocalSourceAddress component (sourceHeader request packet payload) ↔ net.LocalSourceAddress component packet := by
  rfl

lemma source_header_local_body_source (net : MscNetwork) (component iface : String) (request : Request)
    (packet : PacketPolicy.Packet) (payload : List UInt8) :
    net.LocalBodySource component iface (.datagram (sourceHeader request packet payload)) ↔
      net.LocalBodySource component iface (.datagram packet) := by
  simp only [MscNetwork.LocalBodySource, source_header_local_source]

lemma source_header_management (net : MscNetwork) (request : Request) (packet : PacketPolicy.Packet)
    (payload : List UInt8) (noUDPBindings : net.udpBindings = [])
    (same : packet.payloadBytes = some payload ∨ packet.protocol = "tcp") :
    BodyManagement net (.datagram (sourceHeader request packet payload)) ↔
      BodyManagement net (.datagram packet) := by
  constructor
  · rintro ⟨header, shape, classified⟩
    have equal := LayeredFrame.EncapStack.datagram.inj shape
    subst header
    exact ⟨packet, rfl, by rw [← source_header_observed_class net request packet payload noUDPBindings same]; exact classified⟩
  · rintro ⟨header, shape, classified⟩
    have equal := LayeredFrame.EncapStack.datagram.inj shape
    subst header
    exact ⟨sourceHeader request packet payload, rfl,
      by rw [source_header_observed_class net request packet payload noUDPBindings same]; exact classified⟩

lemma source_header_control (net : MscNetwork) (request : Request) (packet : PacketPolicy.Packet)
    (payload : List UInt8) (protocol : String) (noUDPBindings : net.udpBindings = [])
    (same : packet.payloadBytes = some payload ∨ packet.protocol = "tcp") :
    BodyControlProtocol net (.datagram (sourceHeader request packet payload)) protocol ↔
      BodyControlProtocol net (.datagram packet) protocol := by
  simp [BodyControlProtocol, source_header_observed_class net request packet payload noUDPBindings same]
  exact fun _ => Iff.rfl

end TDN.Compliance
