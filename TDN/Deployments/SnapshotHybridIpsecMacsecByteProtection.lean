import TDN.Requirements.HybridIpsecMacsecByteProtection
import TDN.Deployments.TunnelMatrix_EncapStackChecks
import TDN.Deployments.SnapshotBridgedMacsecChecks
import TDN.Deployments.SnapshotHybridIpsecMacsecDeliverySuite

namespace TDN.Deployments.PairingIpsecIpsecIntegrated
open MultiProtocolForwarding

theorem every_hybrid_ipsec_macsec_byte_keeps_stack {Byte : Type}
    {after : List (ByteFlows.PacketBytes MultiProtocolForwarding.TunnelForwardingState Byte)}
    {actions : List (ByteFlows.ByteFlowAction MultiProtocolForwarding.TunnelForwardingAction)}
    (run : (ByteFlow.lts config (Requirements.MultiProtocolByteOrigin redSources)).MTr [] actions after) :
    ByteFlows.Safe (fun _ => EncapStackConsistent config expectedEncapStack) after :=
  Requirements.multi_protocol_bytes_keep_protection config expectedEncapStack redSources mixed_local_conditions
    red_sources_checked run

theorem every_hybrid_ipsec_macsec_black_byte_has_actual_layer_order {Byte : Type}
    {after : List (ByteFlows.PacketBytes MultiProtocolForwarding.TunnelForwardingState Byte)}
    {actions : List (ByteFlows.ByteFlowAction MultiProtocolForwarding.TunnelForwardingAction)}
    (run : (ByteFlow.lts config (Requirements.MultiProtocolByteOrigin redSources)).MTr [] actions after)
    (packet : ByteFlows.PacketBytes MultiProtocolForwarding.TunnelForwardingState Byte) (member : packet ∈ after)
    (ready : packet.state.datapathStage = .egressReady) (black : packet.state.iface ∈ blackIfaces)
    (byte : Byte) (contains : byte ∈ packet.bytes) :
    packet.state.frame.body.protectionLayers = [2, 1] ∧
    ∃ start labels, Requirements.MultiProtocolByteOrigin redSources start byte ∧
      (payloadByteOriginPath config).MTr start labels packet.state ∧
      ByteOrderedEncryptions config 1 2 start labels packet.state :=
  Requirements.every_mixed_black_byte_has_ordered_encryptions config expectedEncapStack redSources blackIfaces
    mixed_local_conditions red_sources_checked black_ifaces_checked
    (fun iface => outer_iface_shapes _ (DataPlaneForwarding.iface_at_member_or_default ifaces iface))
    run packet member ready black byte contains

end TDN.Deployments.PairingIpsecIpsecIntegrated

namespace TDN.Deployments.PairingIpsecMacsecIntegrated
open MultiProtocolForwarding

theorem every_hybrid_ipsec_macsec_byte_keeps_stack {Byte : Type}
    {after : List (ByteFlows.PacketBytes MultiProtocolForwarding.TunnelForwardingState Byte)}
    {actions : List (ByteFlows.ByteFlowAction MultiProtocolForwarding.TunnelForwardingAction)}
    (run : (ByteFlow.lts config (Requirements.MultiProtocolByteOrigin redSources)).MTr [] actions after) :
    ByteFlows.Safe (fun _ => EncapStackConsistent config expectedEncapStack) after :=
  Requirements.multi_protocol_bytes_keep_protection config expectedEncapStack redSources mixed_local_conditions
    red_sources_checked run

theorem every_hybrid_ipsec_macsec_black_byte_has_actual_layer_order {Byte : Type}
    {after : List (ByteFlows.PacketBytes MultiProtocolForwarding.TunnelForwardingState Byte)}
    {actions : List (ByteFlows.ByteFlowAction MultiProtocolForwarding.TunnelForwardingAction)}
    (run : (ByteFlow.lts config (Requirements.MultiProtocolByteOrigin redSources)).MTr [] actions after)
    (packet : ByteFlows.PacketBytes MultiProtocolForwarding.TunnelForwardingState Byte) (member : packet ∈ after)
    (ready : packet.state.datapathStage = .egressReady) (black : packet.state.iface ∈ blackIfaces)
    (byte : Byte) (contains : byte ∈ packet.bytes) :
    packet.state.frame.body.protectionLayers = [2, 1] ∧
    ∃ start labels, Requirements.MultiProtocolByteOrigin redSources start byte ∧
      (payloadByteOriginPath config).MTr start labels packet.state ∧
      ByteOrderedEncryptions config 1 2 start labels packet.state :=
  Requirements.every_mixed_black_byte_has_ordered_encryptions config expectedEncapStack redSources blackIfaces
    mixed_local_conditions red_sources_checked black_ifaces_checked
    (fun iface => outer_iface_shapes _ (DataPlaneForwarding.iface_at_member_or_default ifaces iface))
    run packet member ready black byte contains

end TDN.Deployments.PairingIpsecMacsecIntegrated

namespace TDN.Deployments.PairingMacsecIpsecIntegrated
open MultiProtocolForwarding

theorem every_hybrid_ipsec_macsec_byte_keeps_stack {Byte : Type}
    {after : List (ByteFlows.PacketBytes MultiProtocolForwarding.TunnelForwardingState Byte)}
    {actions : List (ByteFlows.ByteFlowAction MultiProtocolForwarding.TunnelForwardingAction)}
    (run : (ByteFlow.lts config (Requirements.MultiProtocolByteOrigin redSources)).MTr [] actions after) :
    ByteFlows.Safe (fun _ => EncapStackConsistent config expectedEncapStack) after :=
  Requirements.multi_protocol_bytes_keep_protection config expectedEncapStack redSources mixed_local_conditions
    red_sources_checked run

theorem every_hybrid_ipsec_macsec_black_byte_has_actual_layer_order {Byte : Type}
    {after : List (ByteFlows.PacketBytes MultiProtocolForwarding.TunnelForwardingState Byte)}
    {actions : List (ByteFlows.ByteFlowAction MultiProtocolForwarding.TunnelForwardingAction)}
    (run : (ByteFlow.lts config (Requirements.MultiProtocolByteOrigin redSources)).MTr [] actions after)
    (packet : ByteFlows.PacketBytes MultiProtocolForwarding.TunnelForwardingState Byte) (member : packet ∈ after)
    (ready : packet.state.datapathStage = .egressReady) (black : packet.state.iface ∈ blackIfaces)
    (byte : Byte) (contains : byte ∈ packet.bytes) :
    packet.state.frame.body.protectionLayers = [2, 1] ∧
    ∃ start labels, Requirements.MultiProtocolByteOrigin redSources start byte ∧
      (payloadByteOriginPath config).MTr start labels packet.state ∧
      ByteOrderedEncryptions config 1 2 start labels packet.state :=
  Requirements.every_mixed_black_byte_has_ordered_encryptions config expectedEncapStack redSources blackIfaces
    mixed_local_conditions red_sources_checked black_ifaces_checked
    (fun iface => outer_iface_shapes _ (DataPlaneForwarding.iface_at_member_or_default ifaces iface))
    run packet member ready black byte contains

end TDN.Deployments.PairingMacsecIpsecIntegrated

namespace TDN.Deployments.PairingMacsecIpsecStandalone
open MultiProtocolForwarding

theorem every_hybrid_ipsec_macsec_byte_keeps_stack {Byte : Type}
    {after : List (ByteFlows.PacketBytes MultiProtocolForwarding.TunnelForwardingState Byte)}
    {actions : List (ByteFlows.ByteFlowAction MultiProtocolForwarding.TunnelForwardingAction)}
    (run : (ByteFlow.lts config (Requirements.MultiProtocolByteOrigin redSources)).MTr [] actions after) :
    ByteFlows.Safe (fun _ => EncapStackConsistent config expectedEncapStack) after :=
  Requirements.multi_protocol_bytes_keep_protection config expectedEncapStack redSources mixed_local_conditions
    red_sources_checked run

theorem every_hybrid_ipsec_macsec_black_byte_has_actual_layer_order {Byte : Type}
    {after : List (ByteFlows.PacketBytes MultiProtocolForwarding.TunnelForwardingState Byte)}
    {actions : List (ByteFlows.ByteFlowAction MultiProtocolForwarding.TunnelForwardingAction)}
    (run : (ByteFlow.lts config (Requirements.MultiProtocolByteOrigin redSources)).MTr [] actions after)
    (packet : ByteFlows.PacketBytes MultiProtocolForwarding.TunnelForwardingState Byte) (member : packet ∈ after)
    (ready : packet.state.datapathStage = .egressReady) (black : packet.state.iface ∈ blackIfaces)
    (byte : Byte) (contains : byte ∈ packet.bytes) :
    packet.state.frame.body.protectionLayers = [2, 1] ∧
    ∃ start labels, Requirements.MultiProtocolByteOrigin redSources start byte ∧
      (payloadByteOriginPath config).MTr start labels packet.state ∧
      ByteOrderedEncryptions config 1 2 start labels packet.state :=
  Requirements.every_mixed_black_byte_has_ordered_encryptions config expectedEncapStack redSources blackIfaces
    mixed_local_conditions red_sources_checked black_ifaces_checked
    (fun iface => outer_iface_shapes _ (DataPlaneForwarding.iface_at_member_or_default ifaces iface))
    run packet member ready black byte contains

end TDN.Deployments.PairingMacsecIpsecStandalone

namespace TDN.Deployments.PairingMacsecMacsecIntegrated
open MultiProtocolForwarding

theorem every_hybrid_ipsec_macsec_byte_keeps_stack {Byte : Type}
    {after : List (ByteFlows.PacketBytes MultiProtocolForwarding.TunnelForwardingState Byte)}
    {actions : List (ByteFlows.ByteFlowAction MultiProtocolForwarding.TunnelForwardingAction)}
    (run : (ByteFlow.lts config (Requirements.MultiProtocolByteOrigin redSources)).MTr [] actions after) :
    ByteFlows.Safe (fun _ => EncapStackConsistent config expectedEncapStack) after :=
  Requirements.multi_protocol_bytes_keep_protection config expectedEncapStack redSources mixed_local_conditions
    red_sources_checked run

theorem every_hybrid_ipsec_macsec_black_byte_has_actual_layer_order {Byte : Type}
    {after : List (ByteFlows.PacketBytes MultiProtocolForwarding.TunnelForwardingState Byte)}
    {actions : List (ByteFlows.ByteFlowAction MultiProtocolForwarding.TunnelForwardingAction)}
    (run : (ByteFlow.lts config (Requirements.MultiProtocolByteOrigin redSources)).MTr [] actions after)
    (packet : ByteFlows.PacketBytes MultiProtocolForwarding.TunnelForwardingState Byte) (member : packet ∈ after)
    (ready : packet.state.datapathStage = .egressReady) (black : packet.state.iface ∈ blackIfaces)
    (byte : Byte) (contains : byte ∈ packet.bytes) :
    packet.state.frame.body.protectionLayers = [2, 1] ∧
    ∃ start labels, Requirements.MultiProtocolByteOrigin redSources start byte ∧
      (payloadByteOriginPath config).MTr start labels packet.state ∧
      ByteOrderedEncryptions config 1 2 start labels packet.state :=
  Requirements.every_mixed_black_byte_has_ordered_encryptions config expectedEncapStack redSources blackIfaces
    mixed_local_conditions red_sources_checked black_ifaces_checked
    (fun iface => outer_iface_shapes _ (DataPlaneForwarding.iface_at_member_or_default ifaces iface))
    run packet member ready black byte contains

end TDN.Deployments.PairingMacsecMacsecIntegrated

namespace TDN.Deployments.PairingMacsecMacsecStandalone
open MultiProtocolForwarding

theorem every_hybrid_ipsec_macsec_byte_keeps_stack {Byte : Type}
    {after : List (ByteFlows.PacketBytes MultiProtocolForwarding.TunnelForwardingState Byte)}
    {actions : List (ByteFlows.ByteFlowAction MultiProtocolForwarding.TunnelForwardingAction)}
    (run : (ByteFlow.lts config (Requirements.MultiProtocolByteOrigin redSources)).MTr [] actions after) :
    ByteFlows.Safe (fun _ => EncapStackConsistent config expectedEncapStack) after :=
  Requirements.multi_protocol_bytes_keep_protection config expectedEncapStack redSources mixed_local_conditions
    red_sources_checked run

theorem every_hybrid_ipsec_macsec_black_byte_has_actual_layer_order {Byte : Type}
    {after : List (ByteFlows.PacketBytes MultiProtocolForwarding.TunnelForwardingState Byte)}
    {actions : List (ByteFlows.ByteFlowAction MultiProtocolForwarding.TunnelForwardingAction)}
    (run : (ByteFlow.lts config (Requirements.MultiProtocolByteOrigin redSources)).MTr [] actions after)
    (packet : ByteFlows.PacketBytes MultiProtocolForwarding.TunnelForwardingState Byte) (member : packet ∈ after)
    (ready : packet.state.datapathStage = .egressReady) (black : packet.state.iface ∈ blackIfaces)
    (byte : Byte) (contains : byte ∈ packet.bytes) :
    packet.state.frame.body.protectionLayers = [2, 1] ∧
    ∃ start labels, Requirements.MultiProtocolByteOrigin redSources start byte ∧
      (payloadByteOriginPath config).MTr start labels packet.state ∧
      ByteOrderedEncryptions config 1 2 start labels packet.state :=
  Requirements.every_mixed_black_byte_has_ordered_encryptions config expectedEncapStack redSources blackIfaces
    mixed_local_conditions red_sources_checked black_ifaces_checked
    (fun iface => outer_iface_shapes _ (DataPlaneForwarding.iface_at_member_or_default ifaces iface))
    run packet member ready black byte contains

end TDN.Deployments.PairingMacsecMacsecStandalone

namespace TDN.Deployments.PairingInnerMacsecOuterIpsec
open MultiProtocolForwarding

theorem every_hybrid_ipsec_macsec_byte_keeps_stack {Byte : Type}
    {after : List (ByteFlows.PacketBytes MultiProtocolForwarding.TunnelForwardingState Byte)}
    {actions : List (ByteFlows.ByteFlowAction MultiProtocolForwarding.TunnelForwardingAction)}
    (run : (ByteFlow.lts config (Requirements.MultiProtocolByteOrigin redSources)).MTr [] actions after) :
    ByteFlows.Safe (fun _ => EncapStackConsistent config expectedEncapStack) after :=
  Requirements.multi_protocol_bytes_keep_protection config expectedEncapStack redSources mixed_local_conditions
    red_sources_checked run

theorem every_hybrid_ipsec_macsec_black_byte_has_actual_layer_order {Byte : Type}
    {after : List (ByteFlows.PacketBytes MultiProtocolForwarding.TunnelForwardingState Byte)}
    {actions : List (ByteFlows.ByteFlowAction MultiProtocolForwarding.TunnelForwardingAction)}
    (run : (ByteFlow.lts config (Requirements.MultiProtocolByteOrigin redSources)).MTr [] actions after)
    (packet : ByteFlows.PacketBytes MultiProtocolForwarding.TunnelForwardingState Byte) (member : packet ∈ after)
    (ready : packet.state.datapathStage = .egressReady) (black : packet.state.iface ∈ blackIfaces)
    (byte : Byte) (contains : byte ∈ packet.bytes) :
    packet.state.frame.body.protectionLayers = [2, 1] ∧
    ∃ start labels, Requirements.MultiProtocolByteOrigin redSources start byte ∧
      (payloadByteOriginPath config).MTr start labels packet.state ∧
      ByteOrderedEncryptions config 1 2 start labels packet.state :=
  Requirements.every_mixed_black_byte_has_ordered_encryptions config expectedEncapStack redSources blackIfaces
    mixed_local_conditions red_sources_checked black_ifaces_checked
    (fun iface => outer_iface_shapes _ (DataPlaneForwarding.iface_at_member_or_default ifaces iface))
    run packet member ready black byte contains

end TDN.Deployments.PairingInnerMacsecOuterIpsec
