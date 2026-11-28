import TDN.Requirements.EncryptedManagementTransportSpec

namespace TDN.Requirements.Msc
open Compliance

inductive EGNetworkRole where
  | management | data | outside
  deriving DecidableEq

structure EGNetwork where
  id : String
  role : EGNetworkRole
  site : String
  components : List String
  interfaces : List String
  addresses : List (Nat × Nat)

structure EGEncryptionComponent where
  component : String
  site : String
  firewall : String
  outer : String
  separateEncryptorSelected : Bool
  protocol : EncryptionProtocol
  internalInterfaces : List String
  externalInterfaces : List String
  managementTunnels : List String
  dataTunnels : List String
  hasAssociatedIPTunnel : Bool
  ipsecTunnelMode : Bool

structure EGRemoteAdministration where
  component : String
  workstation : String
  site : String
  protocol : String
  sshVersion : Nat
  algorithmSuite : AlgorithmSuite
  protectionAtApplication : Bool

structure EGRoutePrefix where
  low : Nat
  high : Nat
  deriving DecidableEq

def EGRoutePrefix.Contains (routePrefix : EGRoutePrefix) (address : Nat) : Prop :=
  routePrefix.low ≤ address ∧ address ≤ routePrefix.high

structure EGRouteAdvertisement where
  component : String
  peer : String
  interface : String
  sourceRole : EGNetworkRole
  targetRole : EGNetworkRole
  routePrefix : EGRoutePrefix
  inbound : Bool

structure EGRouteRule where
  low : Nat
  high : Nat
  peer : Option String
  verdict : Filter.Verdict

def EGRouteRule.toFilter (rule : EGRouteRule) : Filter.FirstMatchRule EGRouteAdvertisement :=
  ⟨fun advertisement => decide (rule.low ≤ advertisement.routePrefix.low ∧
    advertisement.routePrefix.high ≤ rule.high ∧
    (rule.peer = none ∨ rule.peer = some advertisement.peer)), rule.verdict⟩

structure EGRoutePolicy where
  component : String
  interface : String
  inbound : Bool
  rules : List EGRouteRule
  defaultVerdict : Filter.Verdict

structure EGRoutingPeer where
  component : String
  peer : String
  interface : String
  tunnel : String
  protocol : String
  key : String
  entropyBits : Nat
  hash : String
  hashBits : Nat
  authentication : AuthenticationObservation

structure EGRoutingInstance where
  component : String
  id : String
  role : EGNetworkRole
  routes : List EGRoutePrefix

structure EGRouteTransfer where
  component : String
  sourceInstance : String
  targetInstance : String
  routePrefix : EGRoutePrefix

structure EGSurvivabilitySite where
  site : String
  connectionLost : Bool
  localAuthenticationServer : String
  authenticatedComponents : List String
  localDNSRecords : List (String × Nat)
  mainDNSRecords : List (String × Nat)

structure EGConfiguration where
  networks : List EGNetwork
  encryptors : List EGEncryptionComponent
  grayFirewalls : List String
  administration : List EGRemoteAdministration
  routingPeers : List EGRoutingPeer
  advertisements : List EGRouteAdvertisement
  routingPolicies : List EGRoutePolicy
  routingInstances : List EGRoutingInstance
  routeTransfers : List EGRouteTransfer
  necessaryPrefixes : List EGRoutePrefix
  feasiblePrefixes : List EGRoutePrefix
  dynamicRouting : Bool
  sha256RoutingObjective : Bool
  pointToPointKeysObjective : Bool
  vrfsSelected : Bool
  trustedTimeObjective : Bool
  dnssecObjective : Bool
  siteSurvivabilityRequired : Bool
  survivability : List EGSurvivabilitySite
  additionalCapabilityPackages : List String
  httpResponseValidationObjective : Bool
  authorizedTLSSelected : Bool
  protocolPrimitive : MessageAuthenticationPrimitive
  authenticatedTime : List AuthenticatedTimeConfiguration
  dnssec : List DNSSECConfiguration

def EGConfiguration.SupportedMSCArchitecture (configuration : EGConfiguration) : Prop :=
  configuration.additionalCapabilityPackages = [] ∧ configuration.authorizedTLSSelected = false ∧ configuration.httpResponseValidationObjective = false

def EGConfiguration.Managed (configuration : EGConfiguration) (component : String) : Prop :=
  ∃ network ∈ configuration.networks, network.role = .management ∧
    component ∈ network.components

def EGConfiguration.GrayEncryption (configuration : EGConfiguration) (component : String) : Prop :=
  ∃ encryptor ∈ configuration.encryptors, encryptor.component = component

def EGConfiguration.ManagedTarget (configuration : EGConfiguration) (net : MscNetwork)
    (component : String) : Prop :=
  net.IsLayer component .outer ∨ component ∈ configuration.grayFirewalls ∨
    configuration.GrayEncryption component ∨
    (∃ interface ∈ net.interfaces, interface.device = component ∧ interface.zone = .gray ∧
      interface.isManagementNetwork = true)

def EGConfiguration.InventoryBound (configuration : EGConfiguration) (net : MscNetwork) : Prop :=
  configuration.networks ≠ [] ∧ configuration.encryptors ≠ [] ∧
  (∀ network ∈ configuration.networks, network.role = .management →
    network.components ≠ [] ∧ network.interfaces ≠ [] ∧ network.addresses ≠ []) ∧
  (∀ network ∈ configuration.networks, ∀ id ∈ network.interfaces,
    ∃ interface ∈ net.interfaces, interface.id = id ∧
      interface.device ∈ network.components ∧ interface.zone = .gray) ∧
  (∀ interface ∈ net.interfaces, interface.zone = .gray →
    (interface.isManagementNetwork = true ↔
      ∃ network ∈ configuration.networks, network.role = .management ∧
        interface.id ∈ network.interfaces)) ∧
  (∀ component, component ∈ configuration.grayFirewalls ↔ net.IsDevice component .grayFirewall) ∧
  (∀ encryptor ∈ configuration.encryptors,
    (∃ device ∈ net.devices, device.id = encryptor.component ∧ device.site = encryptor.site) ∧
    encryptor.firewall ∈ configuration.grayFirewalls ∧
    net.IsLayer encryptor.outer .outer ∧
    encryptor.internalInterfaces ≠ [] ∧ encryptor.externalInterfaces ≠ [] ∧
    (∀ interface ∈ net.interfaces, interface.device = encryptor.component →
      interface.id ∈ encryptor.internalInterfaces ++ encryptor.externalInterfaces) ∧
    (∀ id ∈ encryptor.internalInterfaces, ∃ interface ∈ net.interfaces,
      interface.id = id ∧ interface.device = encryptor.component ∧
        interface.zone = .gray ∧ interface.isManagementNetwork = true) ∧
    (∀ id ∈ encryptor.externalInterfaces, ∃ interface ∈ net.interfaces,
      interface.id = id ∧ interface.device = encryptor.component ∧
        interface.zone = .gray ∧ interface.isManagementNetwork = false) ∧
    (∀ id ∈ encryptor.internalInterfaces, id ∉ encryptor.externalInterfaces)) ∧
  (∀ site, (∃ device ∈ net.devices, device.site = site ∧
    configuration.ManagedTarget net device.id) →
    ∃ encryptor ∈ configuration.encryptors, encryptor.site = site)

def EGEndpointData (configuration : EGConfiguration) (net : MscNetwork) (traffic : Traffic) : Prop :=
  ∃ source ∈ net.devices, ∃ destination ∈ net.devices,
    source.level.classification = destination.level.classification ∧
    traffic.sourceDevice = some source.id ∧ traffic.destinationDevice = some destination.id ∧
    (source.layer.isSome = true ∨ source.kind = .grayFirewall ∨ configuration.GrayEncryption source.id) ∧
    (destination.layer.isSome = true ∨ destination.kind = .grayFirewall ∨ configuration.GrayEncryption destination.id)

def EGAuthenticationRevocationHTTP (net : MscNetwork) (traffic : Traffic) : Prop :=
  traffic.service = "http" ∧
  ∃ server ∈ net.devices, ∃ responder ∈ net.devices,
    server.kind = .authenticationServer ∧ responder.kind = .revocationService ∧
    (∃ interface ∈ net.interfaces, interface.device = responder.id ∧ interface.zone = .gray) ∧
    ((traffic.sourceDevice = some server.id ∧ traffic.destinationDevice = some responder.id) ∨
      (traffic.sourceDevice = some responder.id ∧ traffic.destinationDevice = some server.id))

def EGControlPeers (configuration : EGConfiguration) (net : MscNetwork) (traffic : Traffic) : Prop :=
  traffic.trafficClass = .control ∧
  ∃ source destination, traffic.sourceDevice = some source ∧
    traffic.destinationDevice = some destination ∧
    (configuration.ManagedTarget net source ∨ configuration.Managed source) ∧
    (configuration.ManagedTarget net destination ∨ configuration.Managed destination)

def EGFirewallRestrictions (configuration : EGConfiguration) (net : MscNetwork)
    (interface : Interface) (direction : Direction) (traffic : Traffic) : Prop :=
  net.HeaderEligible interface traffic ∧
  (traffic.trafficClass = .management →
    interface.isPhysical = true ∧ interface.isManagementNetwork = true) ∧
  (traffic.trafficClass = .protectedData → ¬ EGAuthenticationRevocationHTTP net traffic →
    EGEndpointData configuration net traffic) ∧
  (direction = .inbound → net.reachableSource interface.id traffic.packet.source) ∧
  (traffic.service = "http" → EGAuthenticationRevocationHTTP net traffic) ∧
  ¬ DifferentClassificationVPNs net traffic

def EGConfiguration.FirewallPolicies (configuration : EGConfiguration) (net : MscNetwork) (deviceScope : Option String := none) : Prop :=
  net.AddressInventoryWellFormed ∧ net.ProcessingWellFormed ∧ net.UDPBindingsWellFormed ∧
  ∀ interface ∈ net.interfaces, InDeviceScope deviceScope interface.device →
    interface.device ∈ configuration.grayFirewalls →
    net.PolicyCoverage interface ∧
    (∀ policy ∈ net.policies, policy.interface = interface.id → policy.defaultVerdict = .deny) ∧
    (∀ direction traffic, net.PermitsOnInterface interface.id direction traffic →
      EGFirewallRestrictions configuration net interface direction traffic) ∧
    ∀ direction hook traffic, net.PacketEligibleAt interface direction hook traffic →
      EGFirewallRestrictions configuration net interface direction traffic →
      (EGAuthenticationRevocationHTTP net traffic ∨ EGControlPeers configuration net traffic) →
      net.PermitsAtHook interface.id direction hook traffic

def EGConfiguration.ManagementTopology (configuration : EGConfiguration)
    (net : MscNetwork) : Prop :=
  ∀ source target, configuration.Managed source → configuration.ManagedTarget net target →
    source ≠ target →
    Relation.ReflTransGen net.DeviceAdjacent source target ∧
    ¬ Waypointing.ReachableWithoutWaypoint net.DeviceAdjacent
      (fun component => component ∈ configuration.grayFirewalls) source target

def EGConfiguration.ManagementPaths (configuration : EGConfiguration) (net : MscNetwork)
    (records : TechnicalDutyRecords) : Prop :=
  configuration.ManagementTopology net ∧
  (∀ component ∈ net.devices, configuration.ManagedTarget net component.id →
    ∃ administration ∈ configuration.administration, administration.component = component.id) ∧
  (∀ administration ∈ configuration.administration,
    (∃ target ∈ net.devices, target.id = administration.component ∧
      target.site = administration.site) ∧
    (∃ workstation ∈ net.devices, workstation.id = administration.workstation ∧
      workstation.kind = .workstation ∧ workstation.site = administration.site ∧
      configuration.Managed workstation.id) ∧
    administration.protectionAtApplication = true ∧
    ((administration.protocol = "ssh" ∧ administration.sshVersion = 2) ∨
      administration.protocol ∈ ["ipsec", "tls"]) ∧
    (CNSA1IPsec administration.algorithmSuite ∨ CNSA2IPsec administration.algorithmSuite)) ∧
  (∀ component ∈ net.devices, component.kind = .authenticationServer →
    ∀ auth ∈ records.components, auth.component = component.id →
      ∀ other ∈ records.components, other.component ≠ component.id →
      (net.IsLayer other.component .inner ∨ net.IsLayer other.component .outer) →
      auth.physicalDevice ≠ other.physicalDevice) ∧
  (∀ component ∈ net.devices, configuration.Managed component.id →
    ∀ service ∈ net.services, service.device = component.id →
      service.kind = .application → False) ∧
  (configuration.trustedTimeObjective = true →
    (∀ service ∈ net.services, service.kind = .time →
      ∃ time ∈ configuration.authenticatedTime, time.server = service.device ∧
        time.Secure configuration.protocolPrimitive)) ∧
  (configuration.dnssecObjective = true →
    (∀ service ∈ net.services, service.port = 53 →
      ∃ dns ∈ configuration.dnssec, dns.server = service.device ∧
        dns.Secure configuration.protocolPrimitive))

def EGConfiguration.EncryptorArchitecture (configuration : EGConfiguration) (net : MscNetwork)
    (records : TechnicalDutyRecords) (deviceScope : Option String := none) : Prop :=
  (∀ firewall ∈ configuration.grayFirewalls,
    records.external.Confirms .egTrafficFirewallEligibility (.component firewall)) ∧
  ∀ encryptor ∈ configuration.encryptors, InDeviceScope deviceScope encryptor.component →
    (if encryptor.separateEncryptorSelected then
      encryptor.component ≠ encryptor.firewall ∧
        records.external.Confirms .egSeparateEncryptorNecessary (.component encryptor.component)
    else encryptor.component = encryptor.firewall) ∧
    (∀ inner ∈ records.components, ∀ outer ∈ records.components,
      inner.component = encryptor.component → outer.component = encryptor.outer →
      inner.physicalDevice ≠ outer.physicalDevice ∧
      inner.operatingSystemFamily ≠ outer.operatingSystemFamily ∧
      IndependentCryptographicLibraries records inner outer ∧
      (IndependentManufacturers inner outer ∨
        (inner.product ≠ outer.product ∧ records.external.Confirms
          .egEncryptionIndependenceApproval (.componentPair inner.component outer.component)))) ∧
    (encryptor.protocol = .ipsec →
      (encryptor.ipsecTunnelMode = true ∨ encryptor.hasAssociatedIPTunnel = true) ∧
      records.external.Confirms .egIPsecEligibility (.component encryptor.component) ∧
      ∀ record ∈ records.components, record.component = encryptor.component →
        IPsecAlgorithmConfiguration record) ∧
    (encryptor.protocol = .macsec →
      records.external.Confirms .egMACsecEligibility (.component encryptor.component) ∧
      ∀ record ∈ records.components, record.component = encryptor.component →
        record.macsecBits = 256 ∧ record.macsecAlgorithm ∈ ["GCM-AES-256", "GCM-AES-XPN-256"] ∧
        record.keyWrapAlgorithm = "AES-Key-Wrap" ∧ record.keyWrapBits = 256)

def EGConfiguration.NoSplitTunneling {S A : Type} (configuration : EGConfiguration)
    (net : MscNetwork) (model : ForwardingModel S A) (deviceScope : Option String := none) : Prop :=
  net.WellFormed ∧ model.AlignWith net ∧
  model.AllTraces (fun events =>
    (∀ encryptor ∈ configuration.encryptors, InDeviceScope deviceScope encryptor.component →
      ∀ earlier middle later payload ingress received receiveClass egress sent sendClass,
      events = earlier ++ [.receive payload ingress received receiveClass] ++ middle ++
        [.transmit payload egress sent sendClass] ++ later →
      ¬ model.GenuineControl payload →
      (ingress ∈ encryptor.internalInterfaces → egress ∈ encryptor.externalInterfaces →
        ∃ tunnel ∈ net.tunnels, tunnel.sender = encryptor.component ∧
          tunnel.layer = .inner ∧ tunnel.protocol = encryptor.protocol ∧
          tunnel.id ∈ sent ∧ .encrypt payload tunnel.id ∈ middle) ∧
      (ingress ∈ encryptor.externalInterfaces → egress ∈ encryptor.internalInterfaces →
        ∃ tunnel ∈ net.tunnels, tunnel.receiver = encryptor.component ∧
          tunnel.layer = .inner ∧ tunnel.protocol = encryptor.protocol ∧
          tunnel.id ∈ received ∧ .decrypt payload tunnel.id ∈ middle)) ∧
    (∀ encryptor ∈ configuration.encryptors, InDeviceScope deviceScope encryptor.component →
      ∀ earlier later payload egress sent trafficClass,
        events = earlier ++ [.transmit payload egress sent trafficClass] ++ later →
        egress ∈ encryptor.externalInterfaces → ¬ model.GenuineControl payload →
        ∃ tunnel ∈ net.tunnels, tunnel.sender = encryptor.component ∧
          tunnel.layer = .inner ∧ tunnel.protocol = encryptor.protocol ∧
          tunnel.id ∈ sent ∧ .encrypt payload tunnel.id ∈ earlier) ∧
    ∀ earlier middle later payload ingress received receiveClass egress sent sendClass,
      events = earlier ++ [.receive payload ingress received receiveClass] ++ middle ++
        [.transmit payload egress sent sendClass] ++ later →
      ∀ input ∈ net.interfaces, ∀ output ∈ net.interfaces,
        input.id = ingress → output.id = egress → input.device = output.device →
        net.IsLayer input.device .outer → InDeviceScope deviceScope input.device →
        input.zone = .gray → output.zone = .gray → ingress = egress)

def EGConfiguration.IntersiteProtection {S A : Type} (configuration : EGConfiguration)
    (net : MscNetwork) (model : ForwardingModel S A) (domain : PayloadDomain) (records : TechnicalDutyRecords) : Prop :=
  (∀ first ∈ configuration.encryptors, ∀ second ∈ configuration.encryptors,
    first.site ≠ second.site →
    ∃ tunnel ∈ net.tunnels, tunnel.id ∈ first.managementTunnels ∧
      tunnel.layer = .inner ∧ tunnel.sender = first.component ∧
      tunnel.receiver = second.component ∧ tunnel.protocol = first.protocol ∧
      TunnelTransfer net model domain tunnel) ∧
  (∀ encryptor ∈ configuration.encryptors, ∀ id ∈ encryptor.dataTunnels,
    (∃ tunnel ∈ net.tunnels, tunnel.id = id ∧ tunnel.sender = encryptor.component) ∧
    records.external.Confirms .egNecessaryGrayDataTunnel (.component id)) ∧
  model.AllTraces (fun events => ∀ payload iface layers,
    .transmit payload iface layers .management ∈ events →
    ∀ interface ∈ net.interfaces, interface.id = iface → interface.zone = .black →
      ∃ gray ∈ net.tunnels, ∃ outer ∈ net.tunnels,
        gray.layer = .inner ∧ outer.layer = .outer ∧ layers = [outer.id, gray.id] ∧
        configuration.GrayEncryption gray.sender ∧ net.IsLayer outer.sender .outer ∧
        Before events (.encrypt payload gray.id) (.encrypt payload outer.id))

def EGRoutePolicy.PermitsAdvertisement (policy : EGRoutePolicy) (advertisement : EGRouteAdvertisement) : Prop :=
  Filter.evaluate (policy.rules.map EGRouteRule.toFilter) policy.defaultVerdict advertisement = .allow

def EGConfiguration.SpecificRoute (configuration : EGConfiguration)
    (routePrefix : EGRoutePrefix) : Prop :=
  routePrefix ∈ configuration.feasiblePrefixes ∧
  (∃ necessary ∈ configuration.necessaryPrefixes,
    routePrefix.low ≤ necessary.low ∧ necessary.high ≤ routePrefix.high) ∧
  ∀ candidate ∈ configuration.feasiblePrefixes,
    routePrefix.low ≤ candidate.low → candidate.high ≤ routePrefix.high →
    (∀ necessary ∈ configuration.necessaryPrefixes,
      routePrefix.low ≤ necessary.low → necessary.high ≤ routePrefix.high →
      candidate.low ≤ necessary.low ∧ necessary.high ≤ candidate.high) →
    candidate = routePrefix

def EGConfiguration.Routing (configuration : EGConfiguration) (net : MscNetwork)
    (records : TechnicalDutyRecords) : Prop :=
  (configuration.dynamicRouting = true →
    configuration.vrfsSelected = true ∧
    (∀ use ∈ records.routing, use.dynamicProtocol = true →
      (configuration.GrayEncryption use.component ∨ use.component ∈ configuration.grayFirewalls) ∧
      ∃ peer ∈ configuration.routingPeers, peer.component = use.component) ∧
    (∀ peer ∈ configuration.routingPeers,
      peer.protocol ∈ ["RIPv2", "OSPF", "EIGRP", "BGP", "IS-IS"] ∧
      (configuration.GrayEncryption peer.component ∨ peer.component ∈ configuration.grayFirewalls) ∧
      (configuration.GrayEncryption peer.peer ∨ peer.peer ∈ configuration.grayFirewalls) ∧
      256 ≤ peer.entropyBits ∧
      (if configuration.sha256RoutingObjective then
        peer.hash ∈ ["SHA256", "SHA384", "SHA512"] ∧ 256 ≤ peer.hashBits
      else peer.hash = "MD5") ∧
      peer.authentication.input.verifier = peer.component ∧
      peer.authentication.input.claimant = peer.peer ∧
      AuthenticatedSharedKey records peer.authentication peer.key ∧
      (∃ interface ∈ net.interfaces, interface.id = peer.interface ∧ interface.device = peer.component) ∧
      (∃ tunnel ∈ net.tunnels, tunnel.id = peer.tunnel ∧
        ((tunnel.sender = peer.component ∧ tunnel.receiver = peer.peer) ∨
          (tunnel.receiver = peer.component ∧ tunnel.sender = peer.peer))) ∧
      (∀ direction : Bool, ∃ policy ∈ configuration.routingPolicies,
        policy.component = peer.component ∧ policy.interface = peer.interface ∧
        policy.inbound = direction ∧ policy.defaultVerdict = .deny) ∧
      ∃ encryptor ∈ configuration.encryptors,
        (encryptor.component = peer.component ∨ encryptor.firewall = peer.component) ∧
        peer.tunnel ∈ encryptor.managementTunnels ++ encryptor.dataTunnels) ∧
    (∀ policy ∈ configuration.routingPolicies,
      ∃ peer ∈ configuration.routingPeers,
        peer.component = policy.component ∧ peer.interface = policy.interface) ∧
    (∀ first ∈ configuration.routingPeers, ∀ second ∈ configuration.routingPeers,
      if configuration.pointToPointKeysObjective then
        ({first.component, first.peer} : Finset String) ≠ {second.component, second.peer} →
          first.key ≠ second.key
      else first.key = second.key) ∧
    (∀ advertisement ∈ configuration.advertisements,
      (∃ peer ∈ configuration.routingPeers,
        peer.component = advertisement.component ∧ peer.peer = advertisement.peer ∧
        peer.interface = advertisement.interface) ∧
      advertisement.sourceRole = advertisement.targetRole ∧
      configuration.SpecificRoute advertisement.routePrefix ∧
      ∃ policy ∈ configuration.routingPolicies,
        policy.component = advertisement.component ∧
        policy.interface = advertisement.interface ∧ policy.inbound = advertisement.inbound ∧
        policy.defaultVerdict = .deny ∧ policy.PermitsAdvertisement advertisement)) ∧
  (configuration.vrfsSelected = true →
    (∀ encryptor ∈ configuration.encryptors,
      (∃ management ∈ configuration.routingInstances,
        management.component = encryptor.component ∧ management.role = .management) ∧
      (∃ data ∈ configuration.routingInstances,
        data.component = encryptor.component ∧ data.role = .data)) ∧
    (∀ routingInstance ∈ configuration.routingInstances, ∀ routePrefix ∈ routingInstance.routes,
      ∃ network ∈ configuration.networks, routingInstance.role = network.role ∧
        (routePrefix.low, routePrefix.high) ∈ network.addresses) ∧
    (∀ transfer ∈ configuration.routeTransfers,
      ∀ source ∈ configuration.routingInstances, ∀ target ∈ configuration.routingInstances,
        source.id = transfer.sourceInstance → target.id = transfer.targetInstance →
        source.role = .outside ∨ source.role = target.role) ∧
    ∀ transfer ∈ configuration.routeTransfers,
      ∀ target ∈ configuration.routingInstances, target.id = transfer.targetInstance →
        transfer.routePrefix ∈ target.routes)

def EGConfiguration.Survivability (configuration : EGConfiguration) (net : MscNetwork)
    (records : TechnicalDutyRecords) : Prop :=
  (configuration.siteSurvivabilityRequired = true →
    ∀ encryptor ∈ configuration.encryptors, ∃ site ∈ configuration.survivability,
      site.site = encryptor.site ∧ site.localDNSRecords = site.mainDNSRecords) ∧
  (∀ encryptor ∈ configuration.encryptors, ∃ site ∈ configuration.survivability,
    site.site = encryptor.site ∧
      (site.connectionLost = true → encryptor.component ∈ site.authenticatedComponents)) ∧
  ∀ site ∈ configuration.survivability, site.connectionLost = true →
    (∃ server ∈ net.devices, server.id = site.localAuthenticationServer ∧
      server.kind = .authenticationServer ∧ server.site = site.site) ∧
    ∀ component ∈ site.authenticatedComponents,
      ∃ observation ∈ records.authentications,
        observation.input.verifier = site.localAuthenticationServer ∧
        observation.input.claimant = component ∧ AuthenticatedCertificate records observation

def EGConfiguration.ExternalSizing {S A : Type} (configuration : EGConfiguration)
    (net : MscNetwork) (model : ForwardingModel S A) (sizing : List PacketSizing) (deviceScope : Option String := none) : Prop :=
  ∀ encryptor ∈ configuration.encryptors, InDeviceScope deviceScope encryptor.component →
    ∀ id ∈ encryptor.externalInterfaces,
      ∃ setting ∈ sizing, model.deviceDataPlane.ifaceName setting.interface = id ∧
        setting.role = .grayFirewallOrEncryptionExternal ∧
        0 < setting.externalMtu ∧ 0 < setting.payloadLimit ∧
        (setting.family = .ipv6 → setting.ipv6PmtuConfigured = true) ∧
        (∀ interface ∈ net.interfaces, interface.id = id →
          ∀ address, interface.address = some address →
            (address < 2^32 → setting.family = .ipv4) ∧
            (2^128 ≤ address → setting.family = .ipv6)) ∧
        ∀ bytes, bytes ≤ setting.payloadLimit → setting.encodedSize bytes ≤ setting.externalMtu

def EGConfiguration.Core {S A : Type} (configuration : EGConfiguration)
    (net : MscNetwork) (records : TechnicalDutyRecords) (model : ForwardingModel S A)
    (domain : PayloadDomain) (sizing : List PacketSizing) (deviceScope : Option String := none) : Prop :=
  configuration.SupportedMSCArchitecture ∧ configuration.InventoryBound net ∧
  configuration.FirewallPolicies (deviceScope := deviceScope) net ∧ configuration.ManagementPaths net records ∧
  configuration.EncryptorArchitecture (deviceScope := deviceScope) net records ∧ configuration.NoSplitTunneling (deviceScope := deviceScope) net model ∧
  configuration.IntersiteProtection net model domain records ∧ configuration.Routing net records ∧
  configuration.Survivability net records ∧ configuration.ExternalSizing (deviceScope := deviceScope) net model sizing ∧
  records.external.Confirms .egTestingAnnex (.solution "central-Gray-management")

end TDN.Requirements.Msc
