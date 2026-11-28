import TDN.Requirements.StandardEthernetWireBridge
import TDN.Requirements.VerifiedHostTransmitSources

namespace TDN.Requirements.StandardDataPlaneBridge
open Compliance LayeredFrame PacketSource MultiProtocolForwarding IpsecFrameEncoding

structure DeviceDeploymentBindings {S A : Type} (prototype : DeviceExecutionBinding S A)
    (ifaces : List Nat) (net : MscNetwork) : Prop where
  processing : prototype.ProcessingBound net.snapshot
  mkaPeers : net.architecture.MacsecPeersRecorded
  l2TunnelBindings : ∀ l2Tunnel ∈ net.l2TunnelBindings, net.L2TunnelBindingWellFormed l2Tunnel
  interfaceLinks : net.InterfaceLinksWellFormed
  linkPolicies : net.LinkPoliciesComplete
  headerGeneration : ∃ inventory, net.processing = inventory ∧
    prototype.configuration.HeaderGenerationKnown inventory.ifaces
  macsecKeys : prototype.MACsecKeyInventory
  ipsecKeys : prototype.IPsecKeyInventory
  redNetworks : net.networks ≠ []
  peers : ∀ tunnel ∈ net.tunnels, net.intendedPeer tunnel.sender tunnel.receiver
  ifaceRecords : ∀ iface ∈ ifaces, ∃ interface ∈ net.interfaces,
    interface.id = prototype.ifaceName iface ∧
      interface.device = prototype.componentName (prototype.configuration.ip.owner iface)
  sourceEntries : ∀ iface network, prototype.ingressEnclave iface = some network ↔
    ∃ interface ∈ net.interfaces, interface.id = prototype.ifaceName iface ∧
      interface.zone = .red ∧ interface.isManagementNetwork = false ∧ ∃ red ∈ net.networks,
        red.id = network ∧ interface.device ∈ red.innerComponents
  macsecTunnels : ∀ iface ∈ prototype.configuration.macsecPorts, ∀ association,
    iface.transmitAssociation = some association → ∃ tunnel ∈ net.tunnels,
      tunnel.id = prototype.macsecTunnel association ∧ tunnel.protocol = .macsec ∧
      tunnel.keyContext = prototype.keyName association.keyGeneration ∧
      tunnel.sender = prototype.componentName (prototype.configuration.ip.owner iface.commonPort) ∧
      ∀ peer ∈ prototype.configuration.macsecPorts,
        (∃ installed ∈ peer.receiveAssociations, SameMACWireIdentity association installed) →
        tunnel.receiver = prototype.componentName (prototype.configuration.ip.owner peer.commonPort)
  ipsecTunnels : ∀ iface association policy,
    (association ∈ prototype.configuration.ip.egressSAs iface ∧ policy ∈ prototype.configuration.ip.egressPolicies iface ∨
      association ∈ prototype.configuration.ip.ingressSAs iface ∧ policy ∈ prototype.configuration.ip.ingressPolicies iface) →
    DataPlaneForwarding.saMatchesPolicy association policy → ∃ tunnel ∈ net.tunnels,
      tunnel.id = prototype.ipsecTunnel (policy.saTuple association) ∧ tunnel.protocol = .ipsec ∧
      net.AddressOwner association.sender = some tunnel.sender ∧ net.AddressOwner association.receiver = some tunnel.receiver


theorem DeviceDeploymentBindings.covers_model {S A : Type}
    {prototype : DeviceExecutionBinding S A} {ifaces : List Nat} {net : MscNetwork} {history : ObservedHistory}
    (static : DeviceDeploymentBindings prototype ifaces net)
    (faithful : (model prototype ifaces net history).Faithful)
    (steps : (model prototype ifaces net history).DeviceStepCoverage)
    (sources : (model prototype ifaces net history).SourceCoverage net) (valid : history.Valid)
    (reachable : ∀ start actions state, (model prototype ifaces net history).initial start →
      (model prototype ifaces net history).ForwardsAlongTrace start actions state →
      state.deviceState.frame.HeadersWellFormed ∧ prototype.configuration.LinkEncodingComplete state.deviceState) :
    (model prototype ifaces net history).AlignWith net := by
  refine ⟨{ toProcessingBound := { static.processing with }, faithful := faithful, deviceSteps := steps,
            sourceCoverage := sources, validHistory := valid,
            l2TunnelRecords := fun l2Tunnel mem => (static.l2TunnelBindings l2Tunnel mem).1, physicalEndpoints := ?_,
            linkPolicies := static.linkPolicies, headerGeneration := ?_, reachableHeaders := reachable,
            macsecKeys := static.macsecKeys, ipsecKeys := static.ipsecKeys, ifaceRecords := ?_ },
    ⟨static.mkaPeers, fun l2Tunnel mem => (static.l2TunnelBindings l2Tunnel mem).2, static.redNetworks, static.peers, static.sourceEntries,
      static.macsecTunnels, static.ipsecTunnels⟩⟩
  · intro first last linked
    obtain ⟨⟨a, ha, rfl⟩, ⟨b, hb, rfl⟩⟩ := static.interfaceLinks first last linked
    exact ⟨⟨a.inventory, net.interface_mem_snapshot ha, rfl⟩, ⟨b.inventory, net.interface_mem_snapshot hb, rfl⟩⟩
  · obtain ⟨inventory, rfl, checked⟩ := static.headerGeneration
    exact checked
  · intro state
    obtain ⟨iface, present, name, owner⟩ := static.ifaceRecords state.deviceState.iface state.ifacePresent
    exact ⟨iface.inventory, net.interface_mem_snapshot present, name, owner⟩

theorem standard_deployment_covered {S A Key : Type}
    (prototype : DeviceExecutionBinding S A) (ifaces : List Nat) (net : MscNetwork) (history : ObservedHistory)
    (static : DeviceDeploymentBindings prototype ifaces net) (historyValid : history.Valid)
    (ifaceChecks : IfaceConditions prototype.configuration ifaces)
    (codec : Codec Key) (required : Nat → Bool) (mtu plaintextLimit authenticationLimit : Nat → Nat)
    (sizeChecks : SizeChecks prototype.configuration required mtu plaintextLimit authenticationLimit)
    (processing : HeaderProcessing) (mode : prototype.configuration.headerProcessing = some processing)
    (headerBounds : HeaderBounds processing)
    (encoding : ∀ iface frame, prototype.configuration.linkEncoding iface frame = some (linkEncoding codec frame))
    (sources : prototype.sourceProcessing = sourceProcessing mtu) (minimum : ∀ iface, 1280 ≤ mtu iface)
    (noUDPBindings : net.udpBindings = [])
    (sourceIfaces : ∀ request, (binding prototype ifaces).SourceRequestAllowed net request → request.iface ∈ ifaces)
    (networkSources : ∀ network ∈ net.networks, ∃ request datagrams,
      (binding prototype ifaces).SourceRequestAllowed net request ∧ request.application ≠ [] ∧
      prototype.origin request.originDomain = .protectedNetwork network.id ∧
      prototype.sourceProcessing.process request = .emitted datagrams) :
    (model prototype ifaces net history).AlignWith net := by
  have emissions : EmissionConditions prototype.sourceProcessing := by
    rw [sources]
    exact source_processing_emission_conditions mtu minimum
  apply static.covers_model (standard_model_faithful prototype ifaces net history)
    (standard_model_covers_every_native_step prototype ifaces net history ifaceChecks)
    (standard_generated_source_coverage prototype ifaces net history mtu sources minimum noUDPBindings
      sourceIfaces networkSources) historyValid
  intro start actions state initialized run
  exact ⟨standard_reachable_headers prototype ifaces net history processing mode headerBounds
    start state actions initialized run,
    standard_reachable_link_encoding prototype ifaces net history codec required mtu plaintextLimit
      authenticationLimit sizeChecks emissions processing mode headerBounds encoding initialized run⟩

end TDN.Requirements.StandardDataPlaneBridge
