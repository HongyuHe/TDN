import TDN.Requirements.ZoneCrossingLinkSlice
import TDN.Models.PerimeterWireToModelCorrespondence

namespace TDN.Compliance

def BoundaryFilterStep (configuration : MultiProtocolForwarding.TunnelForwardingModel)
    (context : PacketProcessing.Context) (filtered : MultiProtocolForwarding.TunnelForwardingState) : Prop :=
  (context.hook = .forward ∧
    DeviceDatapath.Step configuration context.state .forwardFilter filtered) ∨
  (context.hook = .output ∧
    DeviceDatapath.Step configuration context.state .outputFilter filtered)

inductive DeviceBoundaryView (configuration : MultiProtocolForwarding.TunnelForwardingModel)
    (context : PacketProcessing.Context) :
    Direction → Nat → PacketPolicy.Packet → Prop
  | inbound (header : PacketPolicy.Packet)
      (visible : configuration.visibleHeader context.entry.frame = some header) :
      DeviceBoundaryView configuration context .inbound context.entry.iface
        (MultiProtocolForwarding.BoundaryPacket configuration context.entry.iface false header)
  | outbound (filtered ready afterWire : MultiProtocolForwarding.TunnelForwardingState)
      (filter : BoundaryFilterStep configuration context filtered)
      (processing : MultiProtocolForwarding.FirstReadyRun configuration filtered ready)
      (wire : DeviceDatapath.Step configuration ready .linkTransmit afterWire)
      (header : PacketPolicy.Packet)
      (visible : configuration.visibleHeader ready.frame = some header) :
      DeviceBoundaryView configuration context .outbound ready.iface
        (MultiProtocolForwarding.BoundaryPacket configuration ready.iface true header)

def MscNetwork.DeviceBoundaryAccepts (net : MscNetwork) (interface : String)
    (direction : Direction) (traffic : Traffic) : Prop :=
  ∃ inventory, net.processing = inventory ∧
    ∃ filteringInterface ∈ net.interfaces,
    ∃ context : PacketProcessing.Context,
      net.SupportedAt filteringInterface direction context
        (net.Observe (context.Packet inventory.configuration)) ∧
      net.PermitsAtHook filteringInterface.id direction context.hook
        (net.Observe (context.Packet inventory.configuration)) ∧
      context.entry.frame.HeadersWellFormed ∧
      ∃ iface ∈ inventory.ifaces,
        inventory.ifaceName iface = interface ∧
        DeviceBoundaryView inventory.configuration context direction iface traffic.packet ∧
        net.Supported traffic

def MscNetwork.BoundaryAccepts (net : MscNetwork) (interface : String)
    (direction : Direction) (traffic : Traffic) : Prop :=
  net.DeviceBoundaryAccepts interface direction traffic ∨
    net.PermitsAtHook interface direction .link traffic ∨
    net.PhysicalBoundaryAccepts interface direction traffic

end TDN.Compliance

namespace TDN.Compliance

def CryptographicBoundary (device : Device) (interface : Interface) : Prop :=
  (device.layer = some .outer ∧ interface.zone = .black) ∨
    (device.layer = some .inner ∧ interface.zone = .gray)

instance (device : Device) (interface : Interface) :
    Decidable (CryptographicBoundary device interface) := by
  unfold CryptographicBoundary
  infer_instance

def MscNetwork.BoundaryAdmission (net : MscNetwork) (device : Device) (interface : Interface)
    (direction : Direction) (traffic : Traffic) : Prop :=
  if CryptographicBoundary device interface then net.BoundaryAccepts interface.id direction traffic
  else net.PermitsOnInterface interface.id direction traffic

def TransportServicePort (packet : PacketPolicy.Packet) (source : Bool) : Nat :=
  if packet.protocol ∈ ["icmp", "icmpv6"] then 0
  else if source then packet.sourcePort else packet.destinationPort

lemma decoded_icmp_service_ports (packet : PacketPolicy.Packet) (header payload : List UInt8)
    (icmp : packet.protocol ∈ ["icmp", "icmpv6"])
    (decoded : PacketSource.TransportHeaderMatches packet header payload) :
    TransportServicePort packet true = packet.sourcePort ∧
      TransportServicePort packet false = packet.destinationPort := by
  rcases decoded with udp | tcp | control
  · simp_all
  · simp_all
  · simp [TransportServicePort, icmp, control.2.2.1, control.2.2.2.1]

end TDN.Compliance

namespace TDN.Compliance

def MscNetwork.BoundaryPolicyCoverage (net : MscNetwork) (interface : Interface) : Prop :=
  net.PolicyCoverage interface ∧
    ∀ inventory, net.processing = inventory →
      ∀ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface.id →
        net.LinkPath inventory iface →
        ∃ policy, LinkAdmission.lookup inventory.configuration.linkPolicies iface = some policy

end TDN.Compliance
