import TDN.Requirements.MscComplianceSchema

namespace TDN.Compliance

inductive PhysicalBoundaryView (configuration : MultiProtocolForwarding.TunnelForwardingModel) :
    Direction → Nat → LinkAdmission.EthernetFrame → Prop
  | outbound (before after : MultiProtocolForwarding.TunnelForwardingState) (encoded : LinkAdmission.EthernetFrame)
      (wire : DeviceDatapath.Step configuration before .linkTransmit after)
      (describes : encoded.Describes before.frame) :
      PhysicalBoundaryView configuration .outbound before.iface encoded
  | inbound (before after : MultiProtocolForwarding.TunnelForwardingState) (encoded : LinkAdmission.EthernetFrame)
      (wire : DeviceDatapath.Step configuration before .linkTransmit after)
      (describes : encoded.Describes after.frame) :
      PhysicalBoundaryView configuration .inbound after.iface encoded

def PhysicalBoundaryPacket (configuration : MultiProtocolForwarding.TunnelForwardingModel)
    (iface : Nat) (direction : Direction) (encoded : LinkAdmission.EthernetFrame) : PacketPolicy.Packet :=
  encoded.Packet
    (if direction = .inbound then configuration.ip.interfaceName iface else "")
    (if direction = .outbound then configuration.ip.interfaceName iface else "")

def MscNetwork.PhysicalBoundaryAccepts (net : MscNetwork) (interface : String)
    (direction : Direction) (traffic : Traffic) : Prop :=
  ∃ inventory, net.processing = inventory ∧
    ∃ iface ∈ inventory.ifaces,
      net.LinkPath inventory iface ∧ inventory.ifaceName iface = interface ∧
      inventory.configuration.ip.interfaceName iface = interface ∧
      ∃ record ∈ net.interfaces, record.id = interface ∧
        record.device = inventory.componentName (inventory.configuration.ip.owner iface) ∧
        ∃ encoded,
          PhysicalBoundaryView inventory.configuration direction iface encoded ∧
          traffic.packet = PhysicalBoundaryPacket inventory.configuration iface direction encoded ∧
          net.Supported traffic ∧
          LinkAdmission.Admitted inventory.configuration.linkPolicies iface
            (direction = .outbound) traffic.packet

end TDN.Compliance
