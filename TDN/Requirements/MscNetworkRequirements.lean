import TDN.Requirements.MscComplianceSchema
import TDN.Requirements.PermittedGrayForwardingFlows
import TDN.Requirements.PerimeterInterfaceSlice
import TDN.Requirements.InnerOuterTunnelCompositionSpec
import TDN.Requirements.MscFirewallWaypointingTheorems

namespace TDN.Requirements.Msc
open Compliance

structure Flow where
  sourceNetwork : String
  destinationNetwork : String
  innerTunnel : String
  outerTunnel : String

def Flow.Valid (net : MscNetwork) (flow : Flow) (independentKeys : String → String → Prop) : Prop :=
  ∃ inner ∈ net.tunnels, ∃ outer ∈ net.tunnels,
    inner.id = flow.innerTunnel ∧ outer.id = flow.outerTunnel ∧
    inner.layer = .inner ∧ outer.layer = .outer ∧
    independentKeys inner.keyContext outer.keyContext ∧
    (∀ tunnel ∈ [inner, outer], ∃ sender ∈ net.devices, ∃ receiver ∈ net.devices,
      sender.id = tunnel.sender ∧ receiver.id = tunnel.receiver ∧
      sender.isInfrastructure = true ∧ receiver.isInfrastructure = true ∧
      sender.layer = some tunnel.layer ∧ receiver.layer = some tunnel.layer ∧
      sender.site ≠ receiver.site ∧
      (tunnel.protocol = .ipsec → sender.kind = .vpn ∧ receiver.kind = .vpn) ∧
      (tunnel.protocol = .macsec → sender.kind = .macsec ∧ receiver.kind = .macsec)) ∧
    (∃ source ∈ net.networks, ∃ destination ∈ net.networks,
      source.id = flow.sourceNetwork ∧ destination.id = flow.destinationNetwork ∧
      inner.sender ∈ source.innerComponents ∧ inner.receiver ∈ destination.innerComponents ∧
      (∃ sender ∈ net.devices, sender.id = outer.sender ∧ sender.site = source.site) ∧
      ∃ receiver ∈ net.devices, receiver.id = outer.receiver ∧ receiver.site = destination.site) ∧
    (outer.protocol = .macsec → ∃ first second,
      first ≠ second ∧ ∀ device ∈ net.devices,
        device.layer = some .outer → device.site = first ∨ device.site = second)

def AuthenticationServices (net : MscNetwork) : Prop :=
  (∀ component ∈ net.devices,
    net.isCertificateAuthenticated component.id = true →
    ∃ authority ∈ net.devices, authority.kind = .certificationAuthority ∧
      net.keyManagementCA component.id authority.id) ∧
  (∀ component ∈ net.devices,
    net.isPreSharedCAKAuthenticated component.id = true →
    ∃ generator ∈ net.devices, generator.kind = .keyGenerationSolution ∧
      net.keyManagementGenerator component.id generator.id)

def ArchitectureServices (net : MscNetwork) : Prop :=
  AuthenticationServices net ∧
  ∀ a ∈ net.devices, ∀ b ∈ net.devices, a.layer = some .inner → b.layer = some .inner →
    a.level ≠ b.level → (∃ outer, net.innerUsesOuter a.id outer ∧ net.innerUsesOuter b.id outer) →
      ∃ firewall ∈ net.devices, firewall.kind = .grayFirewall

def CrossedBlack (net : MscNetwork) (events : List NetworkEvent) (payload : PayloadId) : Prop :=
  ∃ interface ∈ net.interfaces, interface.zone = .black ∧ ∃ layers,
    ∃ trafficClass, .transmit payload interface.id layers trafficClass ∈ events ∨
      .receive payload interface.id layers trafficClass ∈ events

def nested_layer_protection {S A : Type} {snap : NetworkSnapshot} (arch : SecurityArchitecture snap)
    (model : ForwardingModel S A) (flows : List Flow) (flowOf : S → List A → S → PayloadId → Flow)
    (independentKeys : String → String → Prop) : Prop :=
  let net : MscNetwork := ⟨snap, arch⟩
  net.WellFormed ∧
  model.AlignWith net ∧ ArchitectureServices net ∧
  (∀ flow ∈ flows, flow.Valid net independentKeys) ∧
  (∀ start actions finish, model.initial start → model.ForwardsAlongTrace start actions finish →
    let events := model.TraceEvents actions
    let selectedFlow := flowOf start actions finish
    (∀ payload network, .inject payload network ∈ events →
      selectedFlow payload ∈ flows ∧ (selectedFlow payload).sourceNetwork = network) ∧
    (∀ earlier later payload iface layers trafficClass,
      events = earlier ++ [.transmit payload iface layers trafficClass] ++ later →
      model.ProtectedPayload net payload →
      ∀ interface ∈ net.interfaces, interface.id = iface →
      (interface.zone = .gray → selectedFlow payload ∈ flows ∧ layers = [(selectedFlow payload).innerTunnel] ∧
        .encrypt payload (selectedFlow payload).innerTunnel ∈ earlier) ∧
      (interface.zone = .black → selectedFlow payload ∈ flows ∧
        layers = [(selectedFlow payload).outerTunnel, (selectedFlow payload).innerTunnel] ∧
        Before earlier (.encrypt payload (selectedFlow payload).innerTunnel)
          (.encrypt payload (selectedFlow payload).outerTunnel))) ∧
    (∀ payload iface layers trafficClass, .receive payload iface layers trafficClass ∈ events →
      model.ProtectedPayload net payload →
      ∀ interface ∈ net.interfaces, interface.id = iface → interface.zone = .black →
      selectedFlow payload ∈ flows ∧
      layers = [(selectedFlow payload).outerTunnel, (selectedFlow payload).innerTunnel]) ∧
    ∀ earlier later payload network layers,
      events = earlier ++ [.deliver payload network layers] ++ later →
      .inject payload (selectedFlow payload).sourceNetwork ∈ earlier → CrossedBlack net earlier payload →
      selectedFlow payload ∈ flows ∧ network = (selectedFlow payload).destinationNetwork ∧ layers = [] ∧
      Before earlier (.decrypt payload (selectedFlow payload).outerTunnel)
        (.decrypt payload (selectedFlow payload).innerTunnel))

def red_network_connectivity {S A : Type} (net : MscNetwork)
    (model : ForwardingModel S A) (authenticatedInnerPairs establishedInnerTunnels : List (String × String))
    (requiredConnectivity : List (String × String)) (includedUnclassified : List String) : Prop :=
  net.WellFormed ∧
  model.AlignWith net ∧
  DedicatedInnerAssignments net.networks ∧
  (∀ network ∈ net.networks, ∀ inner ∈ network.innerComponents,
    ∃ device ∈ net.devices, device.id = inner ∧ device.layer = some .inner ∧
      device.level = network.level) ∧
  (∀ pair ∈ authenticatedInnerPairs ++ establishedInnerTunnels,
    ∃ first ∈ net.devices, ∃ second ∈ net.devices,
      first.id = pair.1 ∧ second.id = pair.2 ∧ first.layer = some .inner ∧
      second.layer = some .inner ∧ first.level = second.level) ∧
  (model.AllTraces (fun events => ∀ payload source destination layers,
    Before events (.inject payload source) (.deliver payload destination layers) →
    ∃ first ∈ net.networks, ∃ second ∈ net.networks,
      first.id = source ∧ second.id = destination ∧ first.level = second.level)) ∧
  (∀ pair ∈ requiredConnectivity, ∃ start actions finish payload,
    model.initial start ∧ model.ForwardsAlongTrace start actions finish ∧
    Before (model.TraceEvents actions) (.inject payload pair.1) (.deliver payload pair.2 [])) ∧
  ∀ network ∈ includedUnclassified,
    (∃ red ∈ net.networks, red.id = network ∧ red.level.classification = "unclassified")

/-- The deployment supplies the Gray links, local CA designation and level ordering.
Device roles and levels come from its labeled inventory. -/
structure GrayTopology where
  edge : String → String → Prop
  localCA : String → Prop
  highest : SecurityLevel
  dominates : SecurityLevel → SecurityLevel → Prop

def GrayManagement (net : MscNetwork) (topology : GrayTopology) (node : String) : Prop :=
  net.grayWorkstation node ∨ topology.localCA node

def InnerEndpoints (net : MscNetwork) (traffic : Traffic) : Prop :=
  ∃ source destination, traffic.sourceDevice = some source ∧
    traffic.destinationDevice = some destination ∧
    net.IsLayer source .inner ∧ net.IsLayer destination .inner

def FiltersIntendedPeers (net : MscNetwork) (device : String) : Prop :=
  ∀ interface ∈ net.interfaces, interface.device = device → interface.zone = .gray →
    net.PolicyCoverage interface ∧ ∀ direction traffic,
      net.PermitsOnInterface interface.id direction traffic → InnerEndpoints net traffic →
      net.SameLevelInner traffic

def gray_firewall_path_coverage {snap : NetworkSnapshot} (arch : SecurityArchitecture snap)
    (topology : GrayTopology) : Prop :=
  let net : MscNetwork := ⟨snap, arch⟩
  net.WellFormed ∧
  net.AddressInventoryWellFormed ∧
  (∀ node, topology.localCA node → net.GrayService node .certificationAuthority) ∧
  TDN.Requirements.graph_gray_firewall_waypointing topology.edge
    (fun node => net.IsDevice node .grayFirewall) (fun node => net.IsLayer node .inner)
    (GrayManagement net topology) net.deviceLevel? (some topology.highest) (Option.Rel topology.dominates)
    (FiltersIntendedPeers net) net.authority.protectsAsClassified ∧
  (∀ service component,
    (net.grayWorkstation service ∨ net.GrayService service .certificationAuthority ∨
      net.GrayService service .revocationService) → net.IsLayer component .inner →
    net.deviceLevel? service ≠ net.deviceLevel? component →
    ¬ Waypointing.ReachableWithoutWaypoint topology.edge (fun node => net.IsDevice node .grayFirewall) service component) ∧
  (∀ outer, net.IsLayer outer .outer → FiltersIntendedPeers net outer) ∧
  (∀ firewall, net.IsDevice firewall .grayFirewall → ∀ interface ∈ net.interfaces,
    interface.device = firewall → ∀ direction traffic,
      net.PermitsOnInterface interface.id direction traffic →
      ∀ manager component, GrayManagement net topology manager → net.IsLayer component .inner →
        net.deviceLevel? component ≠ some topology.highest →
        ¬ ((traffic.sourceDevice = some manager ∧ traffic.destinationDevice = some component) ∨
          (traffic.sourceDevice = some component ∧ traffic.destinationDevice = some manager))) ∧
  ∀ firewall, net.IsDevice firewall .grayFirewall → ∃ outer inner,
    net.IsLayer outer .outer ∧ net.IsLayer inner .inner ∧
    Waypointing.ReachableByLinks topology.edge inner firewall ∧
    Waypointing.ReachableByLinks topology.edge firewall outer

def InternalZone : EncryptionLayer → Zone
  | .inner => .red
  | .outer => .gray

def ExternalZone : EncryptionLayer → Zone
  | .inner => .gray
  | .outer => .black

def TraceNoBypass (net : MscNetwork) (genuineControl : PayloadId → Prop)
    (layer : EncryptionLayer) (events : List NetworkEvent) : Prop :=
  (∀ earlier middle later payload ingress receivedLayers receiveClass egress sentLayers sendClass,
    events = earlier ++ [.receive payload ingress receivedLayers receiveClass] ++ middle ++
      [.transmit payload egress sentLayers sendClass] ++ later →
    ¬ genuineControl payload →
    ∀ input ∈ net.interfaces, ∀ output ∈ net.interfaces,
      input.id = ingress → output.id = egress → input.device = output.device →
      net.IsLayer input.device layer →
      (input.zone = InternalZone layer → output.zone ≠ InternalZone layer →
        ∃ tunnel ∈ net.tunnels, tunnel.layer = layer ∧ tunnel.sender = input.device ∧
          tunnel.id ∈ sentLayers ∧ .encrypt payload tunnel.id ∈ middle) ∧
      (input.zone = ExternalZone layer → output.zone = InternalZone layer →
        ∃ tunnel ∈ net.tunnels, tunnel.layer = layer ∧ tunnel.receiver = input.device ∧
          tunnel.id ∈ receivedLayers ∧ .decrypt payload tunnel.id ∈ middle)) ∧
  ∀ earlier later payload iface layers trafficClass,
    events = earlier ++ [.transmit payload iface layers trafficClass] ++ later →
    ¬ genuineControl payload →
    ∀ interface ∈ net.interfaces, interface.id = iface →
      net.IsLayer interface.device layer → interface.zone = ExternalZone layer →
      ∃ tunnel ∈ net.tunnels, tunnel.layer = layer ∧ tunnel.sender = interface.device ∧
        tunnel.id ∈ layers ∧ .encrypt payload tunnel.id ∈ earlier

def LayerNoBypass {S A : Type} (net : MscNetwork) (model : ForwardingModel S A)
    (layer : EncryptionLayer) : Prop :=
  model.AlignWith net ∧ model.AllTraces (TraceNoBypass net model.GenuineControl layer)

def ComponentConfigurationCoverage (net : MscNetwork) (layer : EncryptionLayer)
    (components : List EncryptionComponentConfiguration) (deviceScope : Option String := none) : Prop :=
  ∀ device ∈ net.devices, InDeviceScope deviceScope device.id → device.layer = some layer →
    ∃ component ∈ components, component.id = device.id ∧
      ((device.kind = .vpn ∧ component.protocol = .ipsec) ∨
        (device.kind = .macsec ∧ component.protocol = .macsec))

def inner_tunnel_no_bypass {S A : Type} {snap : NetworkSnapshot} (arch : SecurityArchitecture snap)
    (model : ForwardingModel S A) (components : List EncryptionComponentConfiguration)
    (outboundMACObjective inboundMACObjective : Bool) (deviceScope : Option String := none) : Prop :=
  let net : MscNetwork := ⟨snap, arch⟩
  net.WellFormed ∧
  ComponentConfigurationCoverage net .inner components deviceScope ∧ LayerNoBypass net model .inner ∧
  ∀ component ∈ components, InDeviceScope deviceScope component.id →
    (component.protocol = .ipsec → component.isEspTunnelMode = true ∧ component.hasAssociatedIPTunnel = true) ∧
    (outboundMACObjective = true → component.outboundMACPolicy = true) ∧
    (inboundMACObjective = true → component.inboundMACPolicy = true)

def outer_tunnel_no_bypass {S A : Type} {snap : NetworkSnapshot} (arch : SecurityArchitecture snap)
    (model : ForwardingModel S A) (components : List EncryptionComponentConfiguration)
    (outboundMACObjective inboundMACObjective : Bool) (deviceScope : Option String := none) : Prop :=
  let net : MscNetwork := ⟨snap, arch⟩
  net.WellFormed ∧
  ComponentConfigurationCoverage net .outer components deviceScope ∧ LayerNoBypass net model .outer ∧
  (∀ component ∈ components, InDeviceScope deviceScope component.id →
    (component.protocol = .ipsec → component.isEspTunnelMode = true) ∧
    (outboundMACObjective = true → component.outboundMACPolicy = true) ∧
    (inboundMACObjective = true → component.inboundMACPolicy = true)) ∧
  model.AllTraces (fun events => ∀ payload ingress layers trafficClass,
    .receive payload ingress layers trafficClass ∈ events → ¬ model.GenuineControl payload →
    ∀ interface ∈ net.interfaces, InDeviceScope deviceScope interface.device → interface.id = ingress → interface.zone = .gray →
      net.IsLayer interface.device .outer →
      ∃ tunnel ∈ net.tunnels, tunnel.layer = .inner ∧ layers = [tunnel.id])

def ApprovedControl (net : MscNetwork) (device : String) (traffic : Traffic) : Prop :=
  traffic.trafficClass = .control ∧ net.policyApproved device traffic

def AOApprovedControl (net : MscNetwork) (device : String) (traffic : Traffic) : Prop :=
  ApprovedControl net device traffic ∧ net.aoApproved device traffic

def LocalOuterAddress (net : MscNetwork) (firewall outer : String) (address : Nat) : Prop :=
  net.IsDevice firewall .outerFirewall ∧ net.IsLayer outer .outer ∧
  ∃ interface ∈ net.interfaces, interface.device = outer ∧ interface.zone = .black ∧
    interface.address = some address

def boundary_interface_filtering {snap : NetworkSnapshot} (arch : SecurityArchitecture snap) (outerFirewallRequired : Bool)
    (firewallInternal : String → Bool) (localOuter : String → String) (deviceScope : Option String := none) : Prop :=
  let net : MscNetwork := ⟨snap, arch⟩
  net.WellFormed ∧
  net.AddressInventoryWellFormed ∧ net.ProcessingWellFormed ∧ net.UDPBindingsWellFormed ∧
  ∀ interface ∈ net.interfaces, InDeviceScope deviceScope interface.device →
    ∀ device ∈ net.devices, InDeviceScope deviceScope device.id → interface.device = device.id →
    ((device.layer = some .outer ∧ interface.zone = .black) ∨
      (device.layer = some .inner ∧ interface.zone = .gray) ∨
      (device.layer = some .inner ∧ interface.zone = .red) ∨
      (device.kind = .outerFirewall ∧ outerFirewallRequired = true)) →
    net.BoundaryPolicyCoverage interface ∧ ∀ direction traffic, net.BoundaryAdmission device interface direction traffic →
      (device.layer = some .outer → interface.zone = .black →
        ((device.kind = .vpn → net.IPsecTraffic traffic ∨
          ApprovedControl net device.id traffic) ∧
        (device.kind = .macsec → PacketMACsec traffic.packet ∨
          ApprovedControl net device.id traffic) ∧
        (direction = .outbound → net.IntendedPacketPeerAt interface.id device.id traffic))) ∧
      (device.layer = some .inner → interface.zone = .gray →
        net.PermittedTunnelTraffic traffic ∨ AOApprovedControl net device.id traffic) ∧
      (device.layer = some .inner → interface.zone = .red →
        net.redService device.id traffic.packet.source (TransportServicePort traffic.packet true) ∨
        net.redService device.id traffic.packet.destination (TransportServicePort traffic.packet false)) ∧
      (device.kind = .outerFirewall → outerFirewallRequired = true →
        (net.PermittedTunnelTraffic traffic ∨ ApprovedControl net device.id traffic) ∧
        (direction = .inbound → ¬ ApprovedControl net device.id traffic →
          if firewallInternal interface.id then
            LocalOuterAddress net device.id (localOuter device.id) traffic.packet.source
          else LocalOuterAddress net device.id (localOuter device.id) traffic.packet.destination))

def HeaderFilterApplies (device : Device) (interface : Interface) : Prop :=
  (device.layer = some .outer ∧ interface.zone = .black) ∨ device.kind = .vpn

def NecessaryApprovedL2Control (net : MscNetwork) (interface : Interface) (traffic : Traffic) : Prop :=
  traffic.trafficClass = .control ∧ net.policyApproved interface.device traffic ∧
  traffic.packet.destination = 1652522221571 ∧
  ∃ inventory, net.processing = inventory ∧
    ∃ endpoint ∈ inventory.mkaPeers,
      inventory.ifaceName endpoint.destinationIface = interface.id ∧
      PacketPolicy.Packet.MKAFraming traffic.packet endpoint.actorSCI ∧
      (traffic.packet.payloadBytes.bind (fun bytes => bytes[0]?)) = some 3 ∧
      ∃ tunnel ∈ net.tunnels, tunnel.id = endpoint.tunnel ∧ tunnel.layer = .outer ∧
        tunnel.protocol = .macsec ∧
        inventory.componentName (inventory.configuration.ip.owner endpoint.sourceIface) = tunnel.sender ∧
        inventory.componentName (inventory.configuration.ip.owner endpoint.destinationIface) = tunnel.receiver ∧
        tunnel.receiver = interface.device ∧ net.intendedPeer tunnel.sender tunnel.receiver

def ip_header_and_multicast_filtering {snap : NetworkSnapshot} (arch : SecurityArchitecture snap)
    (deviceScope : Option String := none) : Prop :=
  let net : MscNetwork := ⟨snap, arch⟩
  net.WellFormed ∧
  net.AddressInventoryWellFormed ∧ net.ProcessingWellFormed ∧ net.LinkPoliciesComplete ∧
  ∀ interface ∈ net.interfaces, InDeviceScope deviceScope interface.device →
    ∀ device ∈ net.devices, InDeviceScope deviceScope device.id → interface.device = device.id →
    HeaderFilterApplies device interface →
    net.PolicyCoverage interface ∧
    ∀ traffic, net.PermitsOnInterface interface.id .inbound traffic →
      (device.layer = some .outer → interface.zone = .black →
        traffic.isMulticast = false ∨ NecessaryApprovedL2Control net interface traffic) ∧
      (device.kind = .vpn → traffic.ipVersion = some 4 → traffic.ipProtocol ∈ [6, 17, 50, 1]) ∧
      (device.kind = .vpn → traffic.ipVersion = some 6 →
        traffic.packet.ipv6NextHeader ∈ [50, 6, 17, 58]) ∧
      (device.kind = .vpn → device.layer = some .outer → traffic.ipVersion = some 4 →
        net.dropIPv4Options device.id = true → traffic.packet.ipv4Ihl = 5)

def OuterManagementInitiation (net : MscNetwork) (traffic : Traffic) : Prop :=
  traffic.trafficClass = .management ∧
    (net.grayWorkstation traffic.originator ∨
      (net.IsLayer traffic.originator .outer ∧ traffic.service ∈ ["logging", "authentication"]))

def OuterTunnelAllowance (net : MscNetwork) (device : String) (traffic : Traffic) : Prop :=
  (net.TunnelTraffic traffic ∨ (∃ source destination, net.L2TunnelInnerPair traffic source destination)) ∧
    ((net.SameLevelInner traffic ∧ net.AppropriateInnerTunnel traffic) ∨
      (net.grayManagementService device traffic ∧ net.GrayManagementTunnel traffic))

def RevocationHTTP (traffic : Traffic) : Prop :=
  traffic.service = "http" ∧ traffic.isInnerRevocation = true

def OuterPolicyAllowance (net : MscNetwork) (device : String) (cdpOnGray : Bool)
    (traffic : Traffic) : Prop :=
  OuterTunnelAllowance net device traffic ∨
    (cdpOnGray = true ∧ net.IsDevice device .vpn ∧ RevocationHTTP traffic) ∨
    ((traffic.trafficClass = .management ∨ traffic.trafficClass = .control) ∧
      net.policyApproved device traffic)

def OuterGrayRestrictions (net : MscNetwork) (interface : Interface) (direction : Direction)
    (cdpOnGray : Bool) (traffic : Traffic) : Prop :=
  net.HeaderEligible interface traffic ∧
  (traffic.trafficClass = .management → OuterManagementInitiation net traffic) ∧
  (direction = .inbound → net.reachableSource interface.id traffic.packet.source) ∧
  (traffic.trafficClass = .protectedData → ¬ RevocationHTTP traffic →
    net.SameLevelInner traffic ∨
      (net.grayManagementService interface.device traffic ∧ net.GrayManagementTunnel traffic)) ∧
  (traffic.service = "http" → cdpOnGray = true → net.IsDevice interface.device .vpn →
    traffic.isInnerRevocation = true)

def outer_gray_interface_policy {snap : NetworkSnapshot} (arch : SecurityArchitecture snap)
    (cdpOnGray : Bool) (deviceScope : Option String := none) : Prop :=
  let net : MscNetwork := ⟨snap, arch⟩
  net.WellFormed ∧
  net.AddressInventoryWellFormed ∧ net.ProcessingWellFormed ∧ net.UDPBindingsWellFormed ∧
  ∀ interface ∈ net.interfaces, InDeviceScope deviceScope interface.device → net.IsLayer interface.device .outer → interface.zone = .gray →
    net.PolicyCoverage interface ∧
    (∀ direction traffic, net.PermitsOnInterface interface.id direction traffic →
      OuterGrayRestrictions net interface direction cdpOnGray traffic ∧
      OuterPolicyAllowance net interface.device cdpOnGray traffic) ∧
    ∀ direction hook traffic, net.PacketEligibleAt interface direction hook traffic →
      OuterGrayRestrictions net interface direction cdpOnGray traffic →
      OuterPolicyAllowance net interface.device cdpOnGray traffic →
      net.PermitsAtHook interface.id direction hook traffic

def GrayManagementAllowance (net : MscNetwork) (interface : Interface) (traffic : Traffic) : Prop :=
  interface.isPhysical = true ∧ interface.isManagementNetwork = true ∧
    traffic.trafficClass = .management ∧ net.grayManagementService interface.device traffic ∧
    net.policyApproved interface.device traffic

def GrayPolicyAllowance (net : MscNetwork) (interface : Interface) (traffic : Traffic) : Prop :=
  ((net.TunnelTraffic traffic ∨ (∃ source destination, net.L2TunnelInnerPair traffic source destination)) ∧
    net.SameLevelInner traffic ∧ net.AppropriateInnerTunnel traffic) ∨ RevocationHTTP traffic ∨
    GrayManagementAllowance net interface traffic ∨
    (traffic.trafficClass = .control ∧ net.policyApproved interface.device traffic)

def DifferentClassificationVPNs (net : MscNetwork) (traffic : Traffic) : Prop :=
  ∃ source ∈ net.devices, ∃ destination ∈ net.devices,
    source.kind = .vpn ∧ destination.kind = .vpn ∧
    source.layer = some .inner ∧ destination.layer = some .inner ∧
    source.level.classification ≠ destination.level.classification ∧
    net.InnerPair traffic source.id destination.id

def GrayFirewallRestrictions (net : MscNetwork) (interface : Interface) (direction : Direction)
    (traffic : Traffic) : Prop :=
  net.HeaderEligible interface traffic ∧
  (traffic.trafficClass = .management → GrayManagementAllowance net interface traffic) ∧
  (traffic.trafficClass = .protectedData → ¬ RevocationHTTP traffic → net.SameLevelInner traffic) ∧
  (direction = .inbound → net.reachableSource interface.id traffic.packet.source) ∧
  (traffic.service = "http" → traffic.isInnerRevocation = true) ∧
  ¬ DifferentClassificationVPNs net traffic

def gray_firewall_allowlist {snap : NetworkSnapshot} (arch : SecurityArchitecture snap)
    (grayFirewallRequired : Bool) (deviceScope : Option String := none) : Prop :=
  let net : MscNetwork := ⟨snap, arch⟩
  net.WellFormed ∧
  net.AddressInventoryWellFormed ∧
  (grayFirewallRequired = true → net.ProcessingWellFormed ∧ net.UDPBindingsWellFormed ∧
    ∀ interface ∈ net.interfaces, InDeviceScope deviceScope interface.device →
      net.IsDevice interface.device .grayFirewall → net.PolicyCoverage interface ∧
        (∀ direction traffic, net.PermitsOnInterface interface.id direction traffic →
          GrayFirewallRestrictions net interface direction traffic ∧
          GrayPolicyAllowance net interface traffic) ∧
        ∀ direction hook traffic, net.PacketEligibleAt interface direction hook traffic →
          net.GrayForwardPermission interface hook traffic →
          GrayFirewallRestrictions net interface direction traffic →
          GrayPolicyAllowance net interface traffic →
          net.PermitsAtHook interface.id direction hook traffic) ∧
  ∀ interface ∈ net.interfaces, InDeviceScope deviceScope interface.device → net.IsDevice interface.device .grayFirewall →
    ∀ direction traffic, DifferentClassificationVPNs net traffic →
      ¬ net.PermitsOnInterface interface.id direction traffic

end TDN.Requirements.Msc
