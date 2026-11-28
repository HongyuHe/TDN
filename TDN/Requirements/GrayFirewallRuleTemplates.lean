import TDN.Requirements.PermittedGrayForwardingFlows
import TDN.Requirements.GrayFirewallAllowlistSpec
import TDN.Requirements.OuterToGrayIptablesPatterns
import TDN.Models.Ipv4OptionsIpsecMasks

namespace TDN.Requirements.Msc
open Compliance DeriveEndpointInputOutputRules MultiProtocolForwarding

def GrayRevocationServiceAbsent (net : MscNetwork) : Prop :=
  ∀ device ∈ net.devices, device.kind ≠ .revocationService

instance (net : MscNetwork) : Decidable (GrayRevocationServiceAbsent net) := by
  unfold GrayRevocationServiceAbsent
  infer_instance

lemma gray_revocation_http_is_absent (net : MscNetwork) (checks : GrayRevocationServiceAbsent net)
    (traffic : Traffic) (supported : net.Supported traffic) : ¬ RevocationHTTP traffic := by
  have noEndpoint : net.RevocationEndpoint traffic.packet = false := by
    unfold MscNetwork.RevocationEndpoint
    apply Bool.eq_false_iff.mpr
    intro hit
    obtain ⟨device, member, matched⟩ := List.any_eq_true.mp hit
    simp only [Bool.and_eq_true, beq_iff_eq] at matched
    exact checks device member matched.1.2
  intro http
  rw [supported.1] at http
  exact Bool.false_ne_true (noEndpoint.symm.trans http.2)

lemma gray_ipsec_allowance_has_record (net : MscNetwork) (pairs : List InnerIpsecPair)
    (udp : net.udpBindings = []) (l2Tunnel : net.l2TunnelBindings = [])
    (mechanisms : ∀ tunnel ∈ net.tunnels, tunnel.layer = .inner → tunnel.protocol = .ipsec)
    (coverage : InnerIPsecAddressCoverage net pairs) (revocation : GrayRevocationServiceAbsent net)
    (interface : Interface)
    (noApproved : ∀ traffic, ¬ net.policyApproved interface.device traffic)
    (noManagement : ∀ traffic, ¬ net.grayManagementService interface.device traffic)
    (traffic : Traffic) (supported : net.Supported traffic)
    (allowance : GrayPolicyAllowance net interface traffic) :
    IPsecPacket traffic.packet ∧ ∃ record ∈ pairs,
      traffic.packet.source = record.endpoints.sourceAddress ∧
      traffic.packet.destination = record.endpoints.destinationAddress := by
  rcases allowance with ⟨_, _, appropriate⟩ | http | management | ⟨_, approved⟩
  · exact appropriate_inner_ipsec_has_record net pairs udp l2Tunnel mechanisms coverage traffic appropriate
  · exact False.elim (gray_revocation_http_is_absent net revocation traffic supported http)
  · exact False.elim (noManagement traffic management.2.2.2.1)
  · exact False.elim (noApproved traffic approved)

def DeviceNamesUniqueByComponent (inventory : PacketProcessing.Inventory) : Prop :=
  ∀ first ∈ inventory.ifaces, ∀ second ∈ inventory.ifaces,
    inventory.componentName (inventory.configuration.ip.owner first) =
      inventory.componentName (inventory.configuration.ip.owner second) →
    inventory.configuration.ip.interfaceName first = inventory.configuration.ip.interfaceName second →
    first = second

instance (inventory : PacketProcessing.Inventory) : Decidable (DeviceNamesUniqueByComponent inventory) := by
  unfold DeviceNamesUniqueByComponent
  infer_instance

def GrayIncomingSource (net : MscNetwork) (inventory : PacketProcessing.Inventory)
    (device : String) (iface source : Nat) : Prop :=
  ∃ incoming ∈ net.interfaces, inventory.ifaceName iface = incoming.id ∧
    incoming.device = device ∧ net.reachableSource incoming.id source

instance (net : MscNetwork) (inventory : PacketProcessing.Inventory) (device : String)
    (iface source : Nat) [∀ interface, DecidablePred (net.reachableSource interface)] :
    Decidable (GrayIncomingSource net inventory device iface source) := by
  unfold GrayIncomingSource
  infer_instance

lemma forward_permission_has_known_source_at_actual_iface (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (unique : DeviceNamesUniqueByComponent inventory)
    (interface : Interface) (traffic : Traffic)
    (iface : Nat) (member : iface ∈ inventory.ifaces)
    (owner : inventory.componentName (inventory.configuration.ip.owner iface) = interface.device)
    (ingress : inventory.configuration.ip.interfaceName iface = traffic.packet.ingress)
    (permission : net.GrayForwardPermission interface .forward traffic) :
    GrayIncomingSource net inventory interface.device iface traffic.packet.source := by
  obtain ⟨actual, actualMember, incoming, incomingMember, name, incomingOwner,
    actualOwner, actualIngress, source⟩ :=
    forward_permission_records_the_actual_incoming_source_check net inventory present interface traffic permission
  have same := unique actual actualMember iface member (actualOwner.trans owner.symm)
    (actualIngress.trans ingress.symm)
  subst actual
  exact ⟨incoming, incomingMember, name, incomingOwner, source⟩

lemma forward_context_without_inbound_policies_has_empty_authentication
    (configuration : TunnelForwardingModel) (processing : HeaderProcessing)
    (mode : configuration.headerProcessing = some processing) (bounds : HeaderBounds processing)
    (context : PacketProcessing.Context) (hook : context.hook = .forward)
    (coherent : context.entry.frame.HeadersWellFormed)
    (atHook : context.AtHook configuration)
    (noInbound : configuration.ip.ingressPolicies context.entry.iface = []) :
    context.state.authenticatedInboundPolicies = [] := by
  obtain ⟨visible, actual⟩ := atHook
  rw [hook] at actual
  obtain ⟨entered, route, ingress, _, routed, _⟩ := actual
  obtain ⟨_, empty | ⟨policy, configured, _⟩⟩ :=
    ingress_route_detailed_authentication processing mode bounds coherent ingress routed visible
  · exact empty.1
  · simp [noInbound] at configured

end TDN.Requirements.Msc
