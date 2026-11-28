import TDN.Requirements.OriginTransmitToWireBridge

namespace TDN.Compliance
open PacketSource

theorem source_processing_preserves_origins {S A : Type} (binding : DeviceExecutionBinding S A)
    (net : MscNetwork) (mtu : Nat → Nat) (processing : binding.sourceProcessing = sourceProcessing mtu)
    (minimum : ∀ iface, 1280 ≤ mtu iface) (noUDPBindings : net.udpBindings = [])
    (request : Request) (datagrams : List EncodedDatagram) (datagram : EncodedDatagram)
    (allowed : binding.SourceRequestAllowed net request)
    (emitted : binding.sourceProcessing.process request = .emitted datagrams)
    (member : datagram ∈ datagrams) : binding.SourceOriginCompatible net request datagram := by
  rw [processing] at emitted
  have template := (source_processing_emission_conditions mtu minimum).template request datagrams emitted
  change processSource (mtu request.iface) request = .emitted datagrams at emitted
  rcases allowed.1 with ⟨packet, body⟩ | ⟨header, body⟩
  · have shape := source_ip_emission_shape request packet _ datagrams body emitted
    rw [shape] at member
    obtain ⟨payload, datagramBody, payloadShape⟩ :=
      source_ip_datagrams_have_source_headers request packet _ datagram body template member
    have same : packet.payloadBytes = some payload ∨ packet.protocol = "tcp" := by
      rcases payloadShape with same | same | tcp
      · exact Or.inl same
      · subst payload
        exact Or.inl (by simpa only [Request.PayloadMatches, body] using allowed.2.1)
      · exact Or.inr tcp
    cases origin : binding.origin request.originDomain with
    | protectedNetwork network => simp only [DeviceExecutionBinding.SourceOriginCompatible, origin]
    | management component =>
      simp only [DeviceExecutionBinding.SourceRequestAllowed, origin] at allowed
      simp only [DeviceExecutionBinding.SourceOriginCompatible, origin, datagramBody]
      exact ⟨(source_header_management net request packet payload noUDPBindings same).mpr
          (by simpa only [body, EncodedDatagram.as_whole_body, encodeSourceEthernet] using allowed.2.2.1),
        (source_header_local_body_source net component (binding.ifaceName request.iface) request packet payload).mpr
          (by simpa only [body, EncodedDatagram.as_whole_body, encodeSourceEthernet] using allowed.2.2.2.2)⟩
    | control component protocol =>
      simp only [DeviceExecutionBinding.SourceRequestAllowed, origin] at allowed
      simp only [DeviceExecutionBinding.SourceOriginCompatible, origin, datagramBody]
      exact ⟨(source_header_control net request packet payload protocol noUDPBindings same).mpr
          (by simpa only [body, EncodedDatagram.as_whole_body, encodeSourceEthernet] using allowed.2.2.1),
        (source_header_local_body_source net component (binding.ifaceName request.iface) request packet payload).mpr
          (by simpa only [body, EncodedDatagram.as_whole_body, encodeSourceEthernet] using allowed.2.2.2.2)⟩
  · have shape := source_ethernet_emission_shape request header _ datagrams body emitted
    rw [shape] at member
    have same := List.mem_singleton.mp member
    subst datagram
    cases origin : binding.origin request.originDomain with
    | protectedNetwork network => simp only [DeviceExecutionBinding.SourceOriginCompatible, origin]
    | management component =>
      simp only [DeviceExecutionBinding.SourceRequestAllowed, origin] at allowed
      simp only [DeviceExecutionBinding.SourceOriginCompatible, origin]
      exact ⟨by simpa only [body, EncodedDatagram.as_whole_body, encodeSourceEthernet] using allowed.2.2.1,
        by simpa only [body, EncodedDatagram.as_whole_body, encodeSourceEthernet] using allowed.2.2.2.2⟩
    | control component protocol =>
      simp only [DeviceExecutionBinding.SourceRequestAllowed, origin] at allowed
      simp only [DeviceExecutionBinding.SourceOriginCompatible, origin]
      exact ⟨by simpa only [body, EncodedDatagram.as_whole_body, encodeSourceEthernet] using allowed.2.2.1,
        by simpa only [body, EncodedDatagram.as_whole_body, encodeSourceEthernet] using allowed.2.2.2.2⟩

end TDN.Compliance

namespace TDN.Requirements.StandardDataPlaneBridge
open Compliance PacketSource

theorem standard_generated_source_coverage {S A : Type}
    (prototype : DeviceExecutionBinding S A) (ifaces : List Nat) (net : MscNetwork) (history : ObservedHistory)
    (mtu : Nat → Nat) (processing : prototype.sourceProcessing = sourceProcessing mtu)
    (minimum : ∀ iface, 1280 ≤ mtu iface) (noUDPBindings : net.udpBindings = [])
    (sourceIfaces : ∀ request, (binding prototype ifaces).SourceRequestAllowed net request → request.iface ∈ ifaces)
    (networkSources : ∀ network ∈ net.networks, ∃ request datagrams,
      (binding prototype ifaces).SourceRequestAllowed net request ∧ request.application ≠ [] ∧
      prototype.origin request.originDomain = .protectedNetwork network.id ∧
      prototype.sourceProcessing.process request = .emitted datagrams) :
    (model prototype ifaces net history).SourceCoverage net := by
  apply standard_source_coverage prototype ifaces net history
  · rw [processing]
    exact source_processing_emission_conditions mtu minimum
  · rw [processing]
    exact source_processing_error_conditions mtu minimum
  · exact sourceIfaces
  · intro request datagrams datagram allowed emitted member
    exact source_processing_preserves_origins (binding prototype ifaces) net mtu processing minimum
      noUDPBindings request datagrams datagram allowed emitted member
  · exact networkSources

end TDN.Requirements.StandardDataPlaneBridge
