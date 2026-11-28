import TDN.Deployments.TunnelMatrix_Configs
import TDN.Models.MultiProtocolSaOriginAttribution

namespace TDN.Deployments.PairingIpsecIpsecIntegrated
open MultiProtocolForwarding LayeredFrame
set_option maxRecDepth 1000000

lemma ip_peer_tag_checks : DataPlaneForwarding.TableDrivenPeerTagAgreement devices := by
  unfold DataPlaneForwarding.TableDrivenPeerTagAgreement DataPlaneForwarding.saMatchesPolicy DataPlaneForwarding.SameWireAssociation devices
  native_decide
lemma ip_peer_wire_tag_agreement : DataPlaneForwarding.PeerTagAgreement config.ip :=
  DataPlaneForwarding.table_driven_peer_tag_agreement_sound devices ifaces routes links [] ip_peer_tag_checks

theorem reachable_ipsec_sa_tuples_have_actual_transmit_provenance
    {start finish : MultiProtocolForwarding.TunnelForwardingState} {actions : List MultiProtocolForwarding.TunnelForwardingAction}
    (source : Requirements.MultiProtocolRedOrigin redSources start) (run : (DeviceDatapath.lts config).MTr start actions finish) :
    ProducedIPBodies config finish.frame.body := by
  apply all_traces_preserve_ip_provenance config run
  rcases source.2.2.2 with ⟨_, header, plain⟩ | ⟨_, header, plain⟩ <;>
    simp [ProducedIPBodies, plain]

lemma route_owner_checks : ∀ route ∈ routes,
    (DataPlaneForwarding.ifaceAt ifaces route.egress).owner = (DataPlaneForwarding.ifaceAt ifaces route.ingress).owner := by
  unfold routes ifaces; native_decide

lemma link_stack_checks : ∀ edge ∈ links,
    (DataPlaneForwarding.ifaceAt ifaces edge.1).stack = (DataPlaneForwarding.ifaceAt ifaces edge.2).stack := by
  unfold links ifaces; native_decide

lemma bridge_stack_checks : ∀ edge ∈ bridges,
    (DataPlaneForwarding.ifaceAt ifaces edge.1).stack = (DataPlaneForwarding.ifaceAt ifaces edge.2).stack := by
  unfold bridges ifaces; native_decide

lemma forward_checks : DataPlaneForwarding.TableDrivenRoutedForwardChecks devices ifaces routes := by
  unfold DataPlaneForwarding.TableDrivenRoutedForwardChecks devices ifaces routes; native_decide

lemma output_checks : DataPlaneForwarding.TableDrivenOutputChecks devices ifaces := by
  unfold DataPlaneForwarding.TableDrivenOutputChecks devices ifaces; native_decide

lemma outer_route_checks : DataPlaneForwarding.TableDrivenOuterRoutes devices ifaces routes := by
  unfold DataPlaneForwarding.TableDrivenOuterRoutes devices ifaces routes; native_decide

lemma ip_local_conditions : DataPlaneForwarding.IpEncapConditions config.ip expectedEncapStack := by
  apply ip_conditions_from_routed_checks devices ifaces routes links bridges
  exact DataPlaneForwarding.local_stack_conditions_of_routed_finite_checks devices ifaces routes links []
    route_owner_checks link_stack_checks (by simp)
    (by unfold devices; native_decide) forward_checks output_checks outer_route_checks

lemma mac_transmit_checks : ∀ iface ∈ macsecPorts, MACTransmitCheck ifaces iface := by
  unfold macsecPorts ifaces; native_decide

lemma mac_receive_checks : ∀ iface ∈ macsecPorts, ∀ association ∈ iface.receiveAssociations,
    association.tag :: (DataPlaneForwarding.ifaceAt ifaces iface.controlledPort).stack =
      (DataPlaneForwarding.ifaceAt ifaces iface.commonPort).stack := by
  unfold macsecPorts ifaces; native_decide

lemma mac_role_checks : ∀ sender ∈ macsecPorts, ∀ transmitted,
    sender.transmitAssociation = some transmitted → ∀ receiver ∈ macsecPorts,
    ∀ association ∈ receiver.receiveAssociations, SameMACWireIdentity transmitted association →
    transmitted.tag = association.tag := by
  simp [macsecPorts, SameMACWireIdentity]

lemma mac_secure_checks : ∀ iface ∈ macsecPorts,
    iface.settings.protectFrames = true ∧ iface.settings.encryptFrames = true ∧
    iface.settings.confidentialityOffset = 0 ∧ iface.isStrictValidation = true := by
  unfold macsecPorts; native_decide

lemma l2_tunnel_output_checks : ∀ l2Tunnel ∈ l2Tunnels,
    (DataPlaneForwarding.ifaceAt ifaces l2Tunnel.virtualIface).stack =
      (DataPlaneForwarding.ifaceAt ifaces l2Tunnel.routingIface).stack := by
  unfold l2Tunnels ifaces; native_decide

lemma l2_tunnel_route_checks : L2TunnelRouteChecks devices ifaces routes l2Tunnels := by
  unfold L2TunnelRouteChecks devices ifaces routes l2Tunnels; native_decide

lemma l2_tunnel_peer_checks : ∀ sender ∈ l2Tunnels, ∀ receiver ∈ l2Tunnels,
    L2TunnelPeers sender receiver →
      (DataPlaneForwarding.ifaceAt ifaces sender.virtualIface).stack =
        (DataPlaneForwarding.ifaceAt ifaces receiver.virtualIface).stack := by
  unfold l2Tunnels ifaces L2TunnelPeers; native_decide

lemma mixed_local_conditions : LocalConditions config expectedEncapStack :=
  local_conditions_from_finite_checks devices ifaces routes links bridges macsecPorts l2Tunnels
    ip_local_conditions link_stack_checks bridge_stack_checks mac_transmit_checks mac_receive_checks
    mac_role_checks mac_secure_checks l2_tunnel_output_checks l2_tunnel_route_checks l2_tunnel_peer_checks

lemma red_sources_checked : ∀ iface ∈ redSources, expectedEncapStack iface = [] ∧ config.ip.canOriginateTraffic iface := by
  unfold redSources expectedEncapStack config MultiProtocolForwarding.dataPlaneModelFromRecords DataPlaneForwarding.dataPlaneModelFromRecords
    DataPlaneForwarding.expectedEncapStackFromRecords ifaces; native_decide

lemma gray_ifaces_checked : ∀ iface ∈ grayIfaces, expectedEncapStack iface = [1] := by
  unfold grayIfaces expectedEncapStack DataPlaneForwarding.expectedEncapStackFromRecords ifaces; native_decide

lemma black_ifaces_checked : ∀ iface ∈ blackIfaces, expectedEncapStack iface = [2, 1] := by
  unfold blackIfaces expectedEncapStack DataPlaneForwarding.expectedEncapStackFromRecords ifaces; native_decide

theorem every_red_origin_transmission_has_gray_or_black_protection
    {start finish : MultiProtocolForwarding.TunnelForwardingState} {actions : List MultiProtocolForwarding.TunnelForwardingAction}
    (source : Requirements.MultiProtocolRedOrigin redSources start) (run : (DeviceDatapath.lts config).MTr start actions finish)
    (ready : finish.datapathStage = .egressReady) :
    (finish.iface ∈ grayIfaces → finish.frame.body.protectionLayers = [1]) ∧
    (finish.iface ∈ blackIfaces → finish.frame.body.protectionLayers = [2, 1]) := by
  have initial := Requirements.multi_protocol_red_initial_invariant config expectedEncapStack redSources red_sources_checked source
  have preserved := all_traces_preserve_stack config expectedEncapStack mixed_local_conditions run initial
  have layers : finish.frame.body.protectionLayers = expectedEncapStack finish.iface := by
    simpa only [ready] using preserved.2
  exact ⟨fun member => layers.trans (gray_ifaces_checked finish.iface member),
    fun member => layers.trans (black_ifaces_checked finish.iface member)⟩

lemma outer_iface_shapes : ∀ iface ∈ ({} : DataPlaneForwarding.IfaceData) :: ifaces,
    iface.stack.head? = some 2 → iface.stack = [2, 1] := by
  unfold ifaces; native_decide

theorem actual_inner_encryption_precedes_outer {start finish : MultiProtocolForwarding.TunnelForwardingState}
    {actions : List MultiProtocolForwarding.TunnelForwardingAction}
    (source : Requirements.MultiProtocolRedOrigin redSources start) (run : (DeviceDatapath.lts config).MTr start actions finish)
    (ready : finish.datapathStage = .egressReady) (black : finish.iface ∈ blackIfaces) :
    MultiProtocolForwarding.OrderedEncryptions config 1 2 start actions finish :=
  Requirements.multi_protocol_black_transmission_has_ordered_encryptions config expectedEncapStack redSources blackIfaces
    mixed_local_conditions red_sources_checked black_ifaces_checked
    (fun iface => outer_iface_shapes _ (DataPlaneForwarding.iface_at_member_or_default ifaces iface))
    source run ready black

theorem every_mixed_forwarding_keeps_actual_layers {start finish : MultiProtocolForwarding.TunnelForwardingState} {actions : List MultiProtocolForwarding.TunnelForwardingAction}
    (run : (DeviceDatapath.lts config).MTr start actions finish)
    (initial : EncapStackConsistent config expectedEncapStack start) :
    EncapStackConsistent config expectedEncapStack finish :=
  all_traces_preserve_stack config expectedEncapStack mixed_local_conditions run initial

end TDN.Deployments.PairingIpsecIpsecIntegrated

namespace TDN.Deployments.PairingIpsecMacsecIntegrated
open MultiProtocolForwarding LayeredFrame
set_option maxRecDepth 1000000

lemma ip_peer_tag_checks : DataPlaneForwarding.TableDrivenPeerTagAgreement devices := by
  unfold DataPlaneForwarding.TableDrivenPeerTagAgreement DataPlaneForwarding.saMatchesPolicy DataPlaneForwarding.SameWireAssociation devices
  native_decide
lemma ip_peer_wire_tag_agreement : DataPlaneForwarding.PeerTagAgreement config.ip :=
  DataPlaneForwarding.table_driven_peer_tag_agreement_sound devices ifaces routes links [] ip_peer_tag_checks

theorem reachable_ipsec_sa_tuples_have_actual_transmit_provenance
    {start finish : MultiProtocolForwarding.TunnelForwardingState} {actions : List MultiProtocolForwarding.TunnelForwardingAction}
    (source : Requirements.MultiProtocolRedOrigin redSources start) (run : (DeviceDatapath.lts config).MTr start actions finish) :
    ProducedIPBodies config finish.frame.body := by
  apply all_traces_preserve_ip_provenance config run
  rcases source.2.2.2 with ⟨_, header, plain⟩ | ⟨_, header, plain⟩ <;>
    simp [ProducedIPBodies, plain]

lemma route_owner_checks : ∀ route ∈ routes,
    (DataPlaneForwarding.ifaceAt ifaces route.egress).owner = (DataPlaneForwarding.ifaceAt ifaces route.ingress).owner := by
  unfold routes ifaces; native_decide

lemma link_stack_checks : ∀ edge ∈ links,
    (DataPlaneForwarding.ifaceAt ifaces edge.1).stack = (DataPlaneForwarding.ifaceAt ifaces edge.2).stack := by
  unfold links ifaces; native_decide

lemma bridge_stack_checks : ∀ edge ∈ bridges,
    (DataPlaneForwarding.ifaceAt ifaces edge.1).stack = (DataPlaneForwarding.ifaceAt ifaces edge.2).stack := by
  unfold bridges ifaces; native_decide

lemma forward_checks : DataPlaneForwarding.TableDrivenRoutedForwardChecks devices ifaces routes := by
  unfold DataPlaneForwarding.TableDrivenRoutedForwardChecks devices ifaces routes; native_decide

lemma output_checks : DataPlaneForwarding.TableDrivenOutputChecks devices ifaces := by
  unfold DataPlaneForwarding.TableDrivenOutputChecks devices ifaces; native_decide

lemma outer_route_checks : DataPlaneForwarding.TableDrivenOuterRoutes devices ifaces routes := by
  unfold DataPlaneForwarding.TableDrivenOuterRoutes devices ifaces routes; native_decide

lemma ip_local_conditions : DataPlaneForwarding.IpEncapConditions config.ip expectedEncapStack := by
  apply ip_conditions_from_routed_checks devices ifaces routes links bridges
  exact DataPlaneForwarding.local_stack_conditions_of_routed_finite_checks devices ifaces routes links []
    route_owner_checks link_stack_checks (by simp)
    (by unfold devices; native_decide) forward_checks output_checks outer_route_checks

lemma mac_transmit_checks : ∀ iface ∈ macsecPorts, MACTransmitCheck ifaces iface := by
  unfold macsecPorts ifaces; native_decide

lemma mac_receive_checks : ∀ iface ∈ macsecPorts, ∀ association ∈ iface.receiveAssociations,
    association.tag :: (DataPlaneForwarding.ifaceAt ifaces iface.controlledPort).stack =
      (DataPlaneForwarding.ifaceAt ifaces iface.commonPort).stack := by
  unfold macsecPorts ifaces; native_decide

lemma mac_role_checks : ∀ sender ∈ macsecPorts, ∀ transmitted,
    sender.transmitAssociation = some transmitted → ∀ receiver ∈ macsecPorts,
    ∀ association ∈ receiver.receiveAssociations, SameMACWireIdentity transmitted association →
    transmitted.tag = association.tag := by
  simp [macsecPorts, SameMACWireIdentity]

lemma mac_secure_checks : ∀ iface ∈ macsecPorts,
    iface.settings.protectFrames = true ∧ iface.settings.encryptFrames = true ∧
    iface.settings.confidentialityOffset = 0 ∧ iface.isStrictValidation = true := by
  unfold macsecPorts; native_decide

lemma l2_tunnel_output_checks : ∀ l2Tunnel ∈ l2Tunnels,
    (DataPlaneForwarding.ifaceAt ifaces l2Tunnel.virtualIface).stack =
      (DataPlaneForwarding.ifaceAt ifaces l2Tunnel.routingIface).stack := by
  unfold l2Tunnels ifaces; native_decide

lemma l2_tunnel_route_checks : L2TunnelRouteChecks devices ifaces routes l2Tunnels := by
  unfold L2TunnelRouteChecks devices ifaces routes l2Tunnels; native_decide

lemma l2_tunnel_peer_checks : ∀ sender ∈ l2Tunnels, ∀ receiver ∈ l2Tunnels,
    L2TunnelPeers sender receiver →
      (DataPlaneForwarding.ifaceAt ifaces sender.virtualIface).stack =
        (DataPlaneForwarding.ifaceAt ifaces receiver.virtualIface).stack := by
  unfold l2Tunnels ifaces L2TunnelPeers; native_decide

lemma mixed_local_conditions : LocalConditions config expectedEncapStack :=
  local_conditions_from_finite_checks devices ifaces routes links bridges macsecPorts l2Tunnels
    ip_local_conditions link_stack_checks bridge_stack_checks mac_transmit_checks mac_receive_checks
    mac_role_checks mac_secure_checks l2_tunnel_output_checks l2_tunnel_route_checks l2_tunnel_peer_checks

lemma red_sources_checked : ∀ iface ∈ redSources, expectedEncapStack iface = [] ∧ config.ip.canOriginateTraffic iface := by
  unfold redSources expectedEncapStack config MultiProtocolForwarding.dataPlaneModelFromRecords DataPlaneForwarding.dataPlaneModelFromRecords
    DataPlaneForwarding.expectedEncapStackFromRecords ifaces; native_decide

lemma gray_ifaces_checked : ∀ iface ∈ grayIfaces, expectedEncapStack iface = [1] := by
  unfold grayIfaces expectedEncapStack DataPlaneForwarding.expectedEncapStackFromRecords ifaces; native_decide

lemma black_ifaces_checked : ∀ iface ∈ blackIfaces, expectedEncapStack iface = [2, 1] := by
  unfold blackIfaces expectedEncapStack DataPlaneForwarding.expectedEncapStackFromRecords ifaces; native_decide

theorem every_red_origin_transmission_has_gray_or_black_protection
    {start finish : MultiProtocolForwarding.TunnelForwardingState} {actions : List MultiProtocolForwarding.TunnelForwardingAction}
    (source : Requirements.MultiProtocolRedOrigin redSources start) (run : (DeviceDatapath.lts config).MTr start actions finish)
    (ready : finish.datapathStage = .egressReady) :
    (finish.iface ∈ grayIfaces → finish.frame.body.protectionLayers = [1]) ∧
    (finish.iface ∈ blackIfaces → finish.frame.body.protectionLayers = [2, 1]) := by
  have initial := Requirements.multi_protocol_red_initial_invariant config expectedEncapStack redSources red_sources_checked source
  have preserved := all_traces_preserve_stack config expectedEncapStack mixed_local_conditions run initial
  have layers : finish.frame.body.protectionLayers = expectedEncapStack finish.iface := by
    simpa only [ready] using preserved.2
  exact ⟨fun member => layers.trans (gray_ifaces_checked finish.iface member),
    fun member => layers.trans (black_ifaces_checked finish.iface member)⟩

lemma outer_iface_shapes : ∀ iface ∈ ({} : DataPlaneForwarding.IfaceData) :: ifaces,
    iface.stack.head? = some 2 → iface.stack = [2, 1] := by
  unfold ifaces; native_decide

theorem actual_inner_encryption_precedes_outer {start finish : MultiProtocolForwarding.TunnelForwardingState}
    {actions : List MultiProtocolForwarding.TunnelForwardingAction}
    (source : Requirements.MultiProtocolRedOrigin redSources start) (run : (DeviceDatapath.lts config).MTr start actions finish)
    (ready : finish.datapathStage = .egressReady) (black : finish.iface ∈ blackIfaces) :
    MultiProtocolForwarding.OrderedEncryptions config 1 2 start actions finish :=
  Requirements.multi_protocol_black_transmission_has_ordered_encryptions config expectedEncapStack redSources blackIfaces
    mixed_local_conditions red_sources_checked black_ifaces_checked
    (fun iface => outer_iface_shapes _ (DataPlaneForwarding.iface_at_member_or_default ifaces iface))
    source run ready black

theorem every_mixed_forwarding_keeps_actual_layers {start finish : MultiProtocolForwarding.TunnelForwardingState} {actions : List MultiProtocolForwarding.TunnelForwardingAction}
    (run : (DeviceDatapath.lts config).MTr start actions finish)
    (initial : EncapStackConsistent config expectedEncapStack start) :
    EncapStackConsistent config expectedEncapStack finish :=
  all_traces_preserve_stack config expectedEncapStack mixed_local_conditions run initial

end TDN.Deployments.PairingIpsecMacsecIntegrated

namespace TDN.Deployments.PairingMacsecIpsecIntegrated
open MultiProtocolForwarding LayeredFrame
set_option maxRecDepth 1000000

lemma ip_peer_tag_checks : DataPlaneForwarding.TableDrivenPeerTagAgreement devices := by
  unfold DataPlaneForwarding.TableDrivenPeerTagAgreement DataPlaneForwarding.saMatchesPolicy DataPlaneForwarding.SameWireAssociation devices
  native_decide
lemma ip_peer_wire_tag_agreement : DataPlaneForwarding.PeerTagAgreement config.ip :=
  DataPlaneForwarding.table_driven_peer_tag_agreement_sound devices ifaces routes links [] ip_peer_tag_checks

theorem reachable_ipsec_sa_tuples_have_actual_transmit_provenance
    {start finish : MultiProtocolForwarding.TunnelForwardingState} {actions : List MultiProtocolForwarding.TunnelForwardingAction}
    (source : Requirements.MultiProtocolRedOrigin redSources start) (run : (DeviceDatapath.lts config).MTr start actions finish) :
    ProducedIPBodies config finish.frame.body := by
  apply all_traces_preserve_ip_provenance config run
  rcases source.2.2.2 with ⟨_, header, plain⟩ | ⟨_, header, plain⟩ <;>
    simp [ProducedIPBodies, plain]

lemma route_owner_checks : ∀ route ∈ routes,
    (DataPlaneForwarding.ifaceAt ifaces route.egress).owner = (DataPlaneForwarding.ifaceAt ifaces route.ingress).owner := by
  unfold routes ifaces; native_decide

lemma link_stack_checks : ∀ edge ∈ links,
    (DataPlaneForwarding.ifaceAt ifaces edge.1).stack = (DataPlaneForwarding.ifaceAt ifaces edge.2).stack := by
  unfold links ifaces; native_decide

lemma bridge_stack_checks : ∀ edge ∈ bridges,
    (DataPlaneForwarding.ifaceAt ifaces edge.1).stack = (DataPlaneForwarding.ifaceAt ifaces edge.2).stack := by
  unfold bridges ifaces; native_decide

lemma forward_checks : DataPlaneForwarding.TableDrivenRoutedForwardChecks devices ifaces routes := by
  unfold DataPlaneForwarding.TableDrivenRoutedForwardChecks devices ifaces routes; native_decide

lemma output_checks : DataPlaneForwarding.TableDrivenOutputChecks devices ifaces := by
  unfold DataPlaneForwarding.TableDrivenOutputChecks devices ifaces; native_decide

lemma outer_route_checks : DataPlaneForwarding.TableDrivenOuterRoutes devices ifaces routes := by
  unfold DataPlaneForwarding.TableDrivenOuterRoutes devices ifaces routes; native_decide

lemma ip_local_conditions : DataPlaneForwarding.IpEncapConditions config.ip expectedEncapStack := by
  apply ip_conditions_from_routed_checks devices ifaces routes links bridges
  exact DataPlaneForwarding.local_stack_conditions_of_routed_finite_checks devices ifaces routes links []
    route_owner_checks link_stack_checks (by simp)
    (by unfold devices; native_decide) forward_checks output_checks outer_route_checks

lemma mac_transmit_checks : ∀ iface ∈ macsecPorts, MACTransmitCheck ifaces iface := by
  unfold macsecPorts ifaces; native_decide

lemma mac_receive_checks : ∀ iface ∈ macsecPorts, ∀ association ∈ iface.receiveAssociations,
    association.tag :: (DataPlaneForwarding.ifaceAt ifaces iface.controlledPort).stack =
      (DataPlaneForwarding.ifaceAt ifaces iface.commonPort).stack := by
  unfold macsecPorts ifaces; native_decide

lemma mac_role_checks : ∀ sender ∈ macsecPorts, ∀ transmitted,
    sender.transmitAssociation = some transmitted → ∀ receiver ∈ macsecPorts,
    ∀ association ∈ receiver.receiveAssociations, SameMACWireIdentity transmitted association →
    transmitted.tag = association.tag := by
  simp [macsecPorts, SameMACWireIdentity]

lemma mac_secure_checks : ∀ iface ∈ macsecPorts,
    iface.settings.protectFrames = true ∧ iface.settings.encryptFrames = true ∧
    iface.settings.confidentialityOffset = 0 ∧ iface.isStrictValidation = true := by
  unfold macsecPorts; native_decide

lemma l2_tunnel_output_checks : ∀ l2Tunnel ∈ l2Tunnels,
    (DataPlaneForwarding.ifaceAt ifaces l2Tunnel.virtualIface).stack =
      (DataPlaneForwarding.ifaceAt ifaces l2Tunnel.routingIface).stack := by
  unfold l2Tunnels ifaces; native_decide

lemma l2_tunnel_route_checks : L2TunnelRouteChecks devices ifaces routes l2Tunnels := by
  unfold L2TunnelRouteChecks devices ifaces routes l2Tunnels; native_decide

lemma l2_tunnel_peer_checks : ∀ sender ∈ l2Tunnels, ∀ receiver ∈ l2Tunnels,
    L2TunnelPeers sender receiver →
      (DataPlaneForwarding.ifaceAt ifaces sender.virtualIface).stack =
        (DataPlaneForwarding.ifaceAt ifaces receiver.virtualIface).stack := by
  unfold l2Tunnels ifaces L2TunnelPeers; native_decide

lemma mixed_local_conditions : LocalConditions config expectedEncapStack :=
  local_conditions_from_finite_checks devices ifaces routes links bridges macsecPorts l2Tunnels
    ip_local_conditions link_stack_checks bridge_stack_checks mac_transmit_checks mac_receive_checks
    mac_role_checks mac_secure_checks l2_tunnel_output_checks l2_tunnel_route_checks l2_tunnel_peer_checks

lemma red_sources_checked : ∀ iface ∈ redSources, expectedEncapStack iface = [] ∧ config.ip.canOriginateTraffic iface := by
  unfold redSources expectedEncapStack config MultiProtocolForwarding.dataPlaneModelFromRecords DataPlaneForwarding.dataPlaneModelFromRecords
    DataPlaneForwarding.expectedEncapStackFromRecords ifaces; native_decide

lemma gray_ifaces_checked : ∀ iface ∈ grayIfaces, expectedEncapStack iface = [1] := by
  unfold grayIfaces expectedEncapStack DataPlaneForwarding.expectedEncapStackFromRecords ifaces; native_decide

lemma black_ifaces_checked : ∀ iface ∈ blackIfaces, expectedEncapStack iface = [2, 1] := by
  unfold blackIfaces expectedEncapStack DataPlaneForwarding.expectedEncapStackFromRecords ifaces; native_decide

theorem every_red_origin_transmission_has_gray_or_black_protection
    {start finish : MultiProtocolForwarding.TunnelForwardingState} {actions : List MultiProtocolForwarding.TunnelForwardingAction}
    (source : Requirements.MultiProtocolRedOrigin redSources start) (run : (DeviceDatapath.lts config).MTr start actions finish)
    (ready : finish.datapathStage = .egressReady) :
    (finish.iface ∈ grayIfaces → finish.frame.body.protectionLayers = [1]) ∧
    (finish.iface ∈ blackIfaces → finish.frame.body.protectionLayers = [2, 1]) := by
  have initial := Requirements.multi_protocol_red_initial_invariant config expectedEncapStack redSources red_sources_checked source
  have preserved := all_traces_preserve_stack config expectedEncapStack mixed_local_conditions run initial
  have layers : finish.frame.body.protectionLayers = expectedEncapStack finish.iface := by
    simpa only [ready] using preserved.2
  exact ⟨fun member => layers.trans (gray_ifaces_checked finish.iface member),
    fun member => layers.trans (black_ifaces_checked finish.iface member)⟩

lemma outer_iface_shapes : ∀ iface ∈ ({} : DataPlaneForwarding.IfaceData) :: ifaces,
    iface.stack.head? = some 2 → iface.stack = [2, 1] := by
  unfold ifaces; native_decide

theorem actual_inner_encryption_precedes_outer {start finish : MultiProtocolForwarding.TunnelForwardingState}
    {actions : List MultiProtocolForwarding.TunnelForwardingAction}
    (source : Requirements.MultiProtocolRedOrigin redSources start) (run : (DeviceDatapath.lts config).MTr start actions finish)
    (ready : finish.datapathStage = .egressReady) (black : finish.iface ∈ blackIfaces) :
    MultiProtocolForwarding.OrderedEncryptions config 1 2 start actions finish :=
  Requirements.multi_protocol_black_transmission_has_ordered_encryptions config expectedEncapStack redSources blackIfaces
    mixed_local_conditions red_sources_checked black_ifaces_checked
    (fun iface => outer_iface_shapes _ (DataPlaneForwarding.iface_at_member_or_default ifaces iface))
    source run ready black

theorem every_mixed_forwarding_keeps_actual_layers {start finish : MultiProtocolForwarding.TunnelForwardingState} {actions : List MultiProtocolForwarding.TunnelForwardingAction}
    (run : (DeviceDatapath.lts config).MTr start actions finish)
    (initial : EncapStackConsistent config expectedEncapStack start) :
    EncapStackConsistent config expectedEncapStack finish :=
  all_traces_preserve_stack config expectedEncapStack mixed_local_conditions run initial

end TDN.Deployments.PairingMacsecIpsecIntegrated

namespace TDN.Deployments.PairingMacsecIpsecStandalone
open MultiProtocolForwarding LayeredFrame
set_option maxRecDepth 1000000

lemma ip_peer_tag_checks : DataPlaneForwarding.TableDrivenPeerTagAgreement devices := by
  unfold DataPlaneForwarding.TableDrivenPeerTagAgreement DataPlaneForwarding.saMatchesPolicy DataPlaneForwarding.SameWireAssociation devices
  native_decide
lemma ip_peer_wire_tag_agreement : DataPlaneForwarding.PeerTagAgreement config.ip :=
  DataPlaneForwarding.table_driven_peer_tag_agreement_sound devices ifaces routes links [] ip_peer_tag_checks

theorem reachable_ipsec_sa_tuples_have_actual_transmit_provenance
    {start finish : MultiProtocolForwarding.TunnelForwardingState} {actions : List MultiProtocolForwarding.TunnelForwardingAction}
    (source : Requirements.MultiProtocolRedOrigin redSources start) (run : (DeviceDatapath.lts config).MTr start actions finish) :
    ProducedIPBodies config finish.frame.body := by
  apply all_traces_preserve_ip_provenance config run
  rcases source.2.2.2 with ⟨_, header, plain⟩ | ⟨_, header, plain⟩ <;>
    simp [ProducedIPBodies, plain]

lemma route_owner_checks : ∀ route ∈ routes,
    (DataPlaneForwarding.ifaceAt ifaces route.egress).owner = (DataPlaneForwarding.ifaceAt ifaces route.ingress).owner := by
  unfold routes ifaces; native_decide

lemma link_stack_checks : ∀ edge ∈ links,
    (DataPlaneForwarding.ifaceAt ifaces edge.1).stack = (DataPlaneForwarding.ifaceAt ifaces edge.2).stack := by
  unfold links ifaces; native_decide

lemma bridge_stack_checks : ∀ edge ∈ bridges,
    (DataPlaneForwarding.ifaceAt ifaces edge.1).stack = (DataPlaneForwarding.ifaceAt ifaces edge.2).stack := by
  unfold bridges ifaces; native_decide

lemma forward_checks : DataPlaneForwarding.TableDrivenRoutedForwardChecks devices ifaces routes := by
  unfold DataPlaneForwarding.TableDrivenRoutedForwardChecks devices ifaces routes; native_decide

lemma output_checks : DataPlaneForwarding.TableDrivenOutputChecks devices ifaces := by
  unfold DataPlaneForwarding.TableDrivenOutputChecks devices ifaces; native_decide

lemma outer_route_checks : DataPlaneForwarding.TableDrivenOuterRoutes devices ifaces routes := by
  unfold DataPlaneForwarding.TableDrivenOuterRoutes devices ifaces routes; native_decide

lemma ip_local_conditions : DataPlaneForwarding.IpEncapConditions config.ip expectedEncapStack := by
  apply ip_conditions_from_routed_checks devices ifaces routes links bridges
  exact DataPlaneForwarding.local_stack_conditions_of_routed_finite_checks devices ifaces routes links []
    route_owner_checks link_stack_checks (by simp)
    (by unfold devices; native_decide) forward_checks output_checks outer_route_checks

lemma mac_transmit_checks : ∀ iface ∈ macsecPorts, MACTransmitCheck ifaces iface := by
  unfold macsecPorts ifaces; native_decide

lemma mac_receive_checks : ∀ iface ∈ macsecPorts, ∀ association ∈ iface.receiveAssociations,
    association.tag :: (DataPlaneForwarding.ifaceAt ifaces iface.controlledPort).stack =
      (DataPlaneForwarding.ifaceAt ifaces iface.commonPort).stack := by
  unfold macsecPorts ifaces; native_decide

lemma mac_role_checks : ∀ sender ∈ macsecPorts, ∀ transmitted,
    sender.transmitAssociation = some transmitted → ∀ receiver ∈ macsecPorts,
    ∀ association ∈ receiver.receiveAssociations, SameMACWireIdentity transmitted association →
    transmitted.tag = association.tag := by
  simp [macsecPorts, SameMACWireIdentity]

lemma mac_secure_checks : ∀ iface ∈ macsecPorts,
    iface.settings.protectFrames = true ∧ iface.settings.encryptFrames = true ∧
    iface.settings.confidentialityOffset = 0 ∧ iface.isStrictValidation = true := by
  unfold macsecPorts; native_decide

lemma l2_tunnel_output_checks : ∀ l2Tunnel ∈ l2Tunnels,
    (DataPlaneForwarding.ifaceAt ifaces l2Tunnel.virtualIface).stack =
      (DataPlaneForwarding.ifaceAt ifaces l2Tunnel.routingIface).stack := by
  unfold l2Tunnels ifaces; native_decide

lemma l2_tunnel_route_checks : L2TunnelRouteChecks devices ifaces routes l2Tunnels := by
  unfold L2TunnelRouteChecks devices ifaces routes l2Tunnels; native_decide

lemma l2_tunnel_peer_checks : ∀ sender ∈ l2Tunnels, ∀ receiver ∈ l2Tunnels,
    L2TunnelPeers sender receiver →
      (DataPlaneForwarding.ifaceAt ifaces sender.virtualIface).stack =
        (DataPlaneForwarding.ifaceAt ifaces receiver.virtualIface).stack := by
  unfold l2Tunnels ifaces L2TunnelPeers; native_decide

lemma mixed_local_conditions : LocalConditions config expectedEncapStack :=
  local_conditions_from_finite_checks devices ifaces routes links bridges macsecPorts l2Tunnels
    ip_local_conditions link_stack_checks bridge_stack_checks mac_transmit_checks mac_receive_checks
    mac_role_checks mac_secure_checks l2_tunnel_output_checks l2_tunnel_route_checks l2_tunnel_peer_checks

lemma red_sources_checked : ∀ iface ∈ redSources, expectedEncapStack iface = [] ∧ config.ip.canOriginateTraffic iface := by
  unfold redSources expectedEncapStack config MultiProtocolForwarding.dataPlaneModelFromRecords DataPlaneForwarding.dataPlaneModelFromRecords
    DataPlaneForwarding.expectedEncapStackFromRecords ifaces; native_decide

lemma gray_ifaces_checked : ∀ iface ∈ grayIfaces, expectedEncapStack iface = [1] := by
  unfold grayIfaces expectedEncapStack DataPlaneForwarding.expectedEncapStackFromRecords ifaces; native_decide

lemma black_ifaces_checked : ∀ iface ∈ blackIfaces, expectedEncapStack iface = [2, 1] := by
  unfold blackIfaces expectedEncapStack DataPlaneForwarding.expectedEncapStackFromRecords ifaces; native_decide

theorem every_red_origin_transmission_has_gray_or_black_protection
    {start finish : MultiProtocolForwarding.TunnelForwardingState} {actions : List MultiProtocolForwarding.TunnelForwardingAction}
    (source : Requirements.MultiProtocolRedOrigin redSources start) (run : (DeviceDatapath.lts config).MTr start actions finish)
    (ready : finish.datapathStage = .egressReady) :
    (finish.iface ∈ grayIfaces → finish.frame.body.protectionLayers = [1]) ∧
    (finish.iface ∈ blackIfaces → finish.frame.body.protectionLayers = [2, 1]) := by
  have initial := Requirements.multi_protocol_red_initial_invariant config expectedEncapStack redSources red_sources_checked source
  have preserved := all_traces_preserve_stack config expectedEncapStack mixed_local_conditions run initial
  have layers : finish.frame.body.protectionLayers = expectedEncapStack finish.iface := by
    simpa only [ready] using preserved.2
  exact ⟨fun member => layers.trans (gray_ifaces_checked finish.iface member),
    fun member => layers.trans (black_ifaces_checked finish.iface member)⟩

lemma outer_iface_shapes : ∀ iface ∈ ({} : DataPlaneForwarding.IfaceData) :: ifaces,
    iface.stack.head? = some 2 → iface.stack = [2, 1] := by
  unfold ifaces; native_decide

theorem actual_inner_encryption_precedes_outer {start finish : MultiProtocolForwarding.TunnelForwardingState}
    {actions : List MultiProtocolForwarding.TunnelForwardingAction}
    (source : Requirements.MultiProtocolRedOrigin redSources start) (run : (DeviceDatapath.lts config).MTr start actions finish)
    (ready : finish.datapathStage = .egressReady) (black : finish.iface ∈ blackIfaces) :
    MultiProtocolForwarding.OrderedEncryptions config 1 2 start actions finish :=
  Requirements.multi_protocol_black_transmission_has_ordered_encryptions config expectedEncapStack redSources blackIfaces
    mixed_local_conditions red_sources_checked black_ifaces_checked
    (fun iface => outer_iface_shapes _ (DataPlaneForwarding.iface_at_member_or_default ifaces iface))
    source run ready black

theorem every_mixed_forwarding_keeps_actual_layers {start finish : MultiProtocolForwarding.TunnelForwardingState} {actions : List MultiProtocolForwarding.TunnelForwardingAction}
    (run : (DeviceDatapath.lts config).MTr start actions finish)
    (initial : EncapStackConsistent config expectedEncapStack start) :
    EncapStackConsistent config expectedEncapStack finish :=
  all_traces_preserve_stack config expectedEncapStack mixed_local_conditions run initial

end TDN.Deployments.PairingMacsecIpsecStandalone

namespace TDN.Deployments.PairingMacsecMacsecIntegrated
open MultiProtocolForwarding LayeredFrame
set_option maxRecDepth 1000000

lemma ip_peer_tag_checks : DataPlaneForwarding.TableDrivenPeerTagAgreement devices := by
  unfold DataPlaneForwarding.TableDrivenPeerTagAgreement DataPlaneForwarding.saMatchesPolicy DataPlaneForwarding.SameWireAssociation devices
  native_decide
lemma ip_peer_wire_tag_agreement : DataPlaneForwarding.PeerTagAgreement config.ip :=
  DataPlaneForwarding.table_driven_peer_tag_agreement_sound devices ifaces routes links [] ip_peer_tag_checks

theorem reachable_ipsec_sa_tuples_have_actual_transmit_provenance
    {start finish : MultiProtocolForwarding.TunnelForwardingState} {actions : List MultiProtocolForwarding.TunnelForwardingAction}
    (source : Requirements.MultiProtocolRedOrigin redSources start) (run : (DeviceDatapath.lts config).MTr start actions finish) :
    ProducedIPBodies config finish.frame.body := by
  apply all_traces_preserve_ip_provenance config run
  rcases source.2.2.2 with ⟨_, header, plain⟩ | ⟨_, header, plain⟩ <;>
    simp [ProducedIPBodies, plain]

lemma route_owner_checks : ∀ route ∈ routes,
    (DataPlaneForwarding.ifaceAt ifaces route.egress).owner = (DataPlaneForwarding.ifaceAt ifaces route.ingress).owner := by
  unfold routes ifaces; native_decide

lemma link_stack_checks : ∀ edge ∈ links,
    (DataPlaneForwarding.ifaceAt ifaces edge.1).stack = (DataPlaneForwarding.ifaceAt ifaces edge.2).stack := by
  unfold links ifaces; native_decide

lemma bridge_stack_checks : ∀ edge ∈ bridges,
    (DataPlaneForwarding.ifaceAt ifaces edge.1).stack = (DataPlaneForwarding.ifaceAt ifaces edge.2).stack := by
  unfold bridges ifaces; native_decide

lemma forward_checks : DataPlaneForwarding.TableDrivenRoutedForwardChecks devices ifaces routes := by
  unfold DataPlaneForwarding.TableDrivenRoutedForwardChecks devices ifaces routes; native_decide

lemma output_checks : DataPlaneForwarding.TableDrivenOutputChecks devices ifaces := by
  unfold DataPlaneForwarding.TableDrivenOutputChecks devices ifaces; native_decide

lemma outer_route_checks : DataPlaneForwarding.TableDrivenOuterRoutes devices ifaces routes := by
  unfold DataPlaneForwarding.TableDrivenOuterRoutes devices ifaces routes; native_decide

lemma ip_local_conditions : DataPlaneForwarding.IpEncapConditions config.ip expectedEncapStack := by
  apply ip_conditions_from_routed_checks devices ifaces routes links bridges
  exact DataPlaneForwarding.local_stack_conditions_of_routed_finite_checks devices ifaces routes links []
    route_owner_checks link_stack_checks (by simp)
    (by unfold devices; native_decide) forward_checks output_checks outer_route_checks

lemma mac_transmit_checks : ∀ iface ∈ macsecPorts, MACTransmitCheck ifaces iface := by
  unfold macsecPorts ifaces; native_decide

lemma mac_receive_checks : ∀ iface ∈ macsecPorts, ∀ association ∈ iface.receiveAssociations,
    association.tag :: (DataPlaneForwarding.ifaceAt ifaces iface.controlledPort).stack =
      (DataPlaneForwarding.ifaceAt ifaces iface.commonPort).stack := by
  unfold macsecPorts ifaces; native_decide

lemma mac_role_checks : ∀ sender ∈ macsecPorts, ∀ transmitted,
    sender.transmitAssociation = some transmitted → ∀ receiver ∈ macsecPorts,
    ∀ association ∈ receiver.receiveAssociations, SameMACWireIdentity transmitted association →
    transmitted.tag = association.tag := by
  simp [macsecPorts, SameMACWireIdentity]

lemma mac_secure_checks : ∀ iface ∈ macsecPorts,
    iface.settings.protectFrames = true ∧ iface.settings.encryptFrames = true ∧
    iface.settings.confidentialityOffset = 0 ∧ iface.isStrictValidation = true := by
  unfold macsecPorts; native_decide

lemma l2_tunnel_output_checks : ∀ l2Tunnel ∈ l2Tunnels,
    (DataPlaneForwarding.ifaceAt ifaces l2Tunnel.virtualIface).stack =
      (DataPlaneForwarding.ifaceAt ifaces l2Tunnel.routingIface).stack := by
  unfold l2Tunnels ifaces; native_decide

lemma l2_tunnel_route_checks : L2TunnelRouteChecks devices ifaces routes l2Tunnels := by
  unfold L2TunnelRouteChecks devices ifaces routes l2Tunnels; native_decide

lemma l2_tunnel_peer_checks : ∀ sender ∈ l2Tunnels, ∀ receiver ∈ l2Tunnels,
    L2TunnelPeers sender receiver →
      (DataPlaneForwarding.ifaceAt ifaces sender.virtualIface).stack =
        (DataPlaneForwarding.ifaceAt ifaces receiver.virtualIface).stack := by
  unfold l2Tunnels ifaces L2TunnelPeers; native_decide

lemma mixed_local_conditions : LocalConditions config expectedEncapStack :=
  local_conditions_from_finite_checks devices ifaces routes links bridges macsecPorts l2Tunnels
    ip_local_conditions link_stack_checks bridge_stack_checks mac_transmit_checks mac_receive_checks
    mac_role_checks mac_secure_checks l2_tunnel_output_checks l2_tunnel_route_checks l2_tunnel_peer_checks

lemma red_sources_checked : ∀ iface ∈ redSources, expectedEncapStack iface = [] ∧ config.ip.canOriginateTraffic iface := by
  unfold redSources expectedEncapStack config MultiProtocolForwarding.dataPlaneModelFromRecords DataPlaneForwarding.dataPlaneModelFromRecords
    DataPlaneForwarding.expectedEncapStackFromRecords ifaces; native_decide

lemma gray_ifaces_checked : ∀ iface ∈ grayIfaces, expectedEncapStack iface = [1] := by
  unfold grayIfaces expectedEncapStack DataPlaneForwarding.expectedEncapStackFromRecords ifaces; native_decide

lemma black_ifaces_checked : ∀ iface ∈ blackIfaces, expectedEncapStack iface = [2, 1] := by
  unfold blackIfaces expectedEncapStack DataPlaneForwarding.expectedEncapStackFromRecords ifaces; native_decide

theorem every_red_origin_transmission_has_gray_or_black_protection
    {start finish : MultiProtocolForwarding.TunnelForwardingState} {actions : List MultiProtocolForwarding.TunnelForwardingAction}
    (source : Requirements.MultiProtocolRedOrigin redSources start) (run : (DeviceDatapath.lts config).MTr start actions finish)
    (ready : finish.datapathStage = .egressReady) :
    (finish.iface ∈ grayIfaces → finish.frame.body.protectionLayers = [1]) ∧
    (finish.iface ∈ blackIfaces → finish.frame.body.protectionLayers = [2, 1]) := by
  have initial := Requirements.multi_protocol_red_initial_invariant config expectedEncapStack redSources red_sources_checked source
  have preserved := all_traces_preserve_stack config expectedEncapStack mixed_local_conditions run initial
  have layers : finish.frame.body.protectionLayers = expectedEncapStack finish.iface := by
    simpa only [ready] using preserved.2
  exact ⟨fun member => layers.trans (gray_ifaces_checked finish.iface member),
    fun member => layers.trans (black_ifaces_checked finish.iface member)⟩

lemma outer_iface_shapes : ∀ iface ∈ ({} : DataPlaneForwarding.IfaceData) :: ifaces,
    iface.stack.head? = some 2 → iface.stack = [2, 1] := by
  unfold ifaces; native_decide

theorem actual_inner_encryption_precedes_outer {start finish : MultiProtocolForwarding.TunnelForwardingState}
    {actions : List MultiProtocolForwarding.TunnelForwardingAction}
    (source : Requirements.MultiProtocolRedOrigin redSources start) (run : (DeviceDatapath.lts config).MTr start actions finish)
    (ready : finish.datapathStage = .egressReady) (black : finish.iface ∈ blackIfaces) :
    MultiProtocolForwarding.OrderedEncryptions config 1 2 start actions finish :=
  Requirements.multi_protocol_black_transmission_has_ordered_encryptions config expectedEncapStack redSources blackIfaces
    mixed_local_conditions red_sources_checked black_ifaces_checked
    (fun iface => outer_iface_shapes _ (DataPlaneForwarding.iface_at_member_or_default ifaces iface))
    source run ready black

theorem every_mixed_forwarding_keeps_actual_layers {start finish : MultiProtocolForwarding.TunnelForwardingState} {actions : List MultiProtocolForwarding.TunnelForwardingAction}
    (run : (DeviceDatapath.lts config).MTr start actions finish)
    (initial : EncapStackConsistent config expectedEncapStack start) :
    EncapStackConsistent config expectedEncapStack finish :=
  all_traces_preserve_stack config expectedEncapStack mixed_local_conditions run initial

end TDN.Deployments.PairingMacsecMacsecIntegrated

namespace TDN.Deployments.PairingMacsecMacsecStandalone
open MultiProtocolForwarding LayeredFrame
set_option maxRecDepth 1000000

lemma ip_peer_tag_checks : DataPlaneForwarding.TableDrivenPeerTagAgreement devices := by
  unfold DataPlaneForwarding.TableDrivenPeerTagAgreement DataPlaneForwarding.saMatchesPolicy DataPlaneForwarding.SameWireAssociation devices
  native_decide
lemma ip_peer_wire_tag_agreement : DataPlaneForwarding.PeerTagAgreement config.ip :=
  DataPlaneForwarding.table_driven_peer_tag_agreement_sound devices ifaces routes links [] ip_peer_tag_checks

theorem reachable_ipsec_sa_tuples_have_actual_transmit_provenance
    {start finish : MultiProtocolForwarding.TunnelForwardingState} {actions : List MultiProtocolForwarding.TunnelForwardingAction}
    (source : Requirements.MultiProtocolRedOrigin redSources start) (run : (DeviceDatapath.lts config).MTr start actions finish) :
    ProducedIPBodies config finish.frame.body := by
  apply all_traces_preserve_ip_provenance config run
  rcases source.2.2.2 with ⟨_, header, plain⟩ | ⟨_, header, plain⟩ <;>
    simp [ProducedIPBodies, plain]

lemma route_owner_checks : ∀ route ∈ routes,
    (DataPlaneForwarding.ifaceAt ifaces route.egress).owner = (DataPlaneForwarding.ifaceAt ifaces route.ingress).owner := by
  unfold routes ifaces; native_decide

lemma link_stack_checks : ∀ edge ∈ links,
    (DataPlaneForwarding.ifaceAt ifaces edge.1).stack = (DataPlaneForwarding.ifaceAt ifaces edge.2).stack := by
  unfold links ifaces; native_decide

lemma bridge_stack_checks : ∀ edge ∈ bridges,
    (DataPlaneForwarding.ifaceAt ifaces edge.1).stack = (DataPlaneForwarding.ifaceAt ifaces edge.2).stack := by
  unfold bridges ifaces; native_decide

lemma forward_checks : DataPlaneForwarding.TableDrivenRoutedForwardChecks devices ifaces routes := by
  unfold DataPlaneForwarding.TableDrivenRoutedForwardChecks devices ifaces routes; native_decide

lemma output_checks : DataPlaneForwarding.TableDrivenOutputChecks devices ifaces := by
  unfold DataPlaneForwarding.TableDrivenOutputChecks devices ifaces; native_decide

lemma outer_route_checks : DataPlaneForwarding.TableDrivenOuterRoutes devices ifaces routes := by
  unfold DataPlaneForwarding.TableDrivenOuterRoutes devices ifaces routes; native_decide

lemma ip_local_conditions : DataPlaneForwarding.IpEncapConditions config.ip expectedEncapStack := by
  apply ip_conditions_from_routed_checks devices ifaces routes links bridges
  exact DataPlaneForwarding.local_stack_conditions_of_routed_finite_checks devices ifaces routes links []
    route_owner_checks link_stack_checks (by simp)
    (by unfold devices; native_decide) forward_checks output_checks outer_route_checks

lemma mac_transmit_checks : ∀ iface ∈ macsecPorts, MACTransmitCheck ifaces iface := by
  unfold macsecPorts ifaces; native_decide

lemma mac_receive_checks : ∀ iface ∈ macsecPorts, ∀ association ∈ iface.receiveAssociations,
    association.tag :: (DataPlaneForwarding.ifaceAt ifaces iface.controlledPort).stack =
      (DataPlaneForwarding.ifaceAt ifaces iface.commonPort).stack := by
  unfold macsecPorts ifaces; native_decide

lemma mac_role_checks : ∀ sender ∈ macsecPorts, ∀ transmitted,
    sender.transmitAssociation = some transmitted → ∀ receiver ∈ macsecPorts,
    ∀ association ∈ receiver.receiveAssociations, SameMACWireIdentity transmitted association →
    transmitted.tag = association.tag := by
  simp [macsecPorts, SameMACWireIdentity]

lemma mac_secure_checks : ∀ iface ∈ macsecPorts,
    iface.settings.protectFrames = true ∧ iface.settings.encryptFrames = true ∧
    iface.settings.confidentialityOffset = 0 ∧ iface.isStrictValidation = true := by
  unfold macsecPorts; native_decide

lemma l2_tunnel_output_checks : ∀ l2Tunnel ∈ l2Tunnels,
    (DataPlaneForwarding.ifaceAt ifaces l2Tunnel.virtualIface).stack =
      (DataPlaneForwarding.ifaceAt ifaces l2Tunnel.routingIface).stack := by
  unfold l2Tunnels ifaces; native_decide

lemma l2_tunnel_route_checks : L2TunnelRouteChecks devices ifaces routes l2Tunnels := by
  unfold L2TunnelRouteChecks devices ifaces routes l2Tunnels; native_decide

lemma l2_tunnel_peer_checks : ∀ sender ∈ l2Tunnels, ∀ receiver ∈ l2Tunnels,
    L2TunnelPeers sender receiver →
      (DataPlaneForwarding.ifaceAt ifaces sender.virtualIface).stack =
        (DataPlaneForwarding.ifaceAt ifaces receiver.virtualIface).stack := by
  unfold l2Tunnels ifaces L2TunnelPeers; native_decide

lemma mixed_local_conditions : LocalConditions config expectedEncapStack :=
  local_conditions_from_finite_checks devices ifaces routes links bridges macsecPorts l2Tunnels
    ip_local_conditions link_stack_checks bridge_stack_checks mac_transmit_checks mac_receive_checks
    mac_role_checks mac_secure_checks l2_tunnel_output_checks l2_tunnel_route_checks l2_tunnel_peer_checks

lemma red_sources_checked : ∀ iface ∈ redSources, expectedEncapStack iface = [] ∧ config.ip.canOriginateTraffic iface := by
  unfold redSources expectedEncapStack config MultiProtocolForwarding.dataPlaneModelFromRecords DataPlaneForwarding.dataPlaneModelFromRecords
    DataPlaneForwarding.expectedEncapStackFromRecords ifaces; native_decide

lemma gray_ifaces_checked : ∀ iface ∈ grayIfaces, expectedEncapStack iface = [1] := by
  unfold grayIfaces expectedEncapStack DataPlaneForwarding.expectedEncapStackFromRecords ifaces; native_decide

lemma black_ifaces_checked : ∀ iface ∈ blackIfaces, expectedEncapStack iface = [2, 1] := by
  unfold blackIfaces expectedEncapStack DataPlaneForwarding.expectedEncapStackFromRecords ifaces; native_decide

theorem every_red_origin_transmission_has_gray_or_black_protection
    {start finish : MultiProtocolForwarding.TunnelForwardingState} {actions : List MultiProtocolForwarding.TunnelForwardingAction}
    (source : Requirements.MultiProtocolRedOrigin redSources start) (run : (DeviceDatapath.lts config).MTr start actions finish)
    (ready : finish.datapathStage = .egressReady) :
    (finish.iface ∈ grayIfaces → finish.frame.body.protectionLayers = [1]) ∧
    (finish.iface ∈ blackIfaces → finish.frame.body.protectionLayers = [2, 1]) := by
  have initial := Requirements.multi_protocol_red_initial_invariant config expectedEncapStack redSources red_sources_checked source
  have preserved := all_traces_preserve_stack config expectedEncapStack mixed_local_conditions run initial
  have layers : finish.frame.body.protectionLayers = expectedEncapStack finish.iface := by
    simpa only [ready] using preserved.2
  exact ⟨fun member => layers.trans (gray_ifaces_checked finish.iface member),
    fun member => layers.trans (black_ifaces_checked finish.iface member)⟩

lemma outer_iface_shapes : ∀ iface ∈ ({} : DataPlaneForwarding.IfaceData) :: ifaces,
    iface.stack.head? = some 2 → iface.stack = [2, 1] := by
  unfold ifaces; native_decide

theorem actual_inner_encryption_precedes_outer {start finish : MultiProtocolForwarding.TunnelForwardingState}
    {actions : List MultiProtocolForwarding.TunnelForwardingAction}
    (source : Requirements.MultiProtocolRedOrigin redSources start) (run : (DeviceDatapath.lts config).MTr start actions finish)
    (ready : finish.datapathStage = .egressReady) (black : finish.iface ∈ blackIfaces) :
    MultiProtocolForwarding.OrderedEncryptions config 1 2 start actions finish :=
  Requirements.multi_protocol_black_transmission_has_ordered_encryptions config expectedEncapStack redSources blackIfaces
    mixed_local_conditions red_sources_checked black_ifaces_checked
    (fun iface => outer_iface_shapes _ (DataPlaneForwarding.iface_at_member_or_default ifaces iface))
    source run ready black

theorem every_mixed_forwarding_keeps_actual_layers {start finish : MultiProtocolForwarding.TunnelForwardingState} {actions : List MultiProtocolForwarding.TunnelForwardingAction}
    (run : (DeviceDatapath.lts config).MTr start actions finish)
    (initial : EncapStackConsistent config expectedEncapStack start) :
    EncapStackConsistent config expectedEncapStack finish :=
  all_traces_preserve_stack config expectedEncapStack mixed_local_conditions run initial

end TDN.Deployments.PairingMacsecMacsecStandalone
