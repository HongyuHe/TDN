import TDN.Requirements.MscComplianceSchema

namespace TDN.Compliance
open MultiProtocolForwarding

lemma wire_arrival_has_recorded_ingress (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) {before after : MultiProtocolForwarding.TunnelForwardingState}
    (ifaceRecorded : before.iface ∈ inventory.ifaces)
    (arrival : DeviceDatapath.Step inventory.configuration before .linkTransmit after) :
    net.DeviceArrivalEligible inventory after := by
  cases_datapath arrival
  case linkTransmit next datapathStage linked =>
    exact Or.inl (Or.inl ⟨before.iface, ifaceRecorded, linked⟩)

lemma macsec_arrival_has_configured_ingress (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) {before after : MultiProtocolForwarding.TunnelForwardingState}
    (arrival : DeviceDatapath.Step inventory.configuration before .decryptMACsec after) :
    net.DeviceArrivalEligible inventory after := by
  cases_datapath arrival
  case decryptMACsec iface association transmitted body configured datapathStage physical encrypted installed identity =>
    exact Or.inl (Or.inr (Or.inl ⟨iface, configured, rfl⟩))

lemma l2_tunnel_arrival_has_configured_ingress (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) {before after : MultiProtocolForwarding.TunnelForwardingState}
    (arrival : DeviceDatapath.Step inventory.configuration before .decapsulate after) :
    net.DeviceArrivalEligible inventory after := by
  cases_datapath arrival
  case decapsulate iface body configured datapathStage owner unwrapped =>
    exact Or.inl (Or.inr (Or.inr ⟨iface, configured, rfl⟩))

lemma source_bound_local_reinjection_is_eligible (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (state : MultiProtocolForwarding.TunnelForwardingState)
    (header : PacketPolicy.Packet) (visible : state.frame.visibleHeader = some header)
    (source : net.LocalSourceAddress
      (inventory.componentName (inventory.configuration.ip.owner state.iface)) header) :
    net.DeviceArrivalEligible inventory state := by
  exact Or.inr ⟨header, visible, source⟩

lemma local_input_context_has_no_forward_arrival_obligation (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (context : PacketProcessing.Context)
    (hook : context.hook = .input) :
    context.hook = .forward → net.DeviceArrivalEligible inventory context.entry := by
  intro forward
  cases hook.symm.trans forward

lemma local_output_context_has_no_forward_arrival_obligation (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (context : PacketProcessing.Context)
    (hook : context.hook = .output) :
    context.hook = .forward → net.DeviceArrivalEligible inventory context.entry := by
  intro forward
  cases hook.symm.trans forward

end TDN.Compliance
