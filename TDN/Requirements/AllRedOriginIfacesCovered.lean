import TDN.Requirements.StandardDataPlaneBridge
import TDN.Models.EndpointTransmitContract

namespace TDN.Compliance

def DeviceExecutionBinding.SourceOriginCompatible {S A : Type}
    (binding : DeviceExecutionBinding S A) (net : MscNetwork)
    (request : PacketSource.Request) (datagram : PacketSource.EncodedDatagram) : Prop :=
  match binding.origin request.originDomain with
  | .protectedNetwork _ => True
  | .management component => BodyManagement net datagram.body ∧
      net.LocalBodySource component (binding.ifaceName request.iface) datagram.body
  | .control component protocol => BodyControlProtocol net datagram.body protocol ∧
      net.LocalBodySource component (binding.ifaceName request.iface) datagram.body

lemma DeviceExecutionBinding.emitted_source_state_initial {S A : Type}
    (binding : DeviceExecutionBinding S A) (net : MscNetwork)
    (request : PacketSource.Request) (datagrams : List PacketSource.EncodedDatagram)
    (datagram : PacketSource.EncodedDatagram)
    (allowed : binding.SourceRequestAllowed net request)
    (emitted : binding.sourceProcessing.process request = .emitted datagrams)
    (member : datagram ∈ datagrams)
    (valid : datagram.ValidFor request (binding.sourceProcessing.sourceMtu request.iface))
    (compatible : binding.SourceOriginCompatible net request datagram) :
    binding.SourceInitial net (binding.SourceState request datagram) := by
  have body : binding.SourceBody datagram.body := by
    have decoded := valid.1
    cases shape : datagram.body with
    | datagram header => exact Or.inl ⟨header, rfl⟩
    | ethernet header => exact Or.inr ⟨header, rfl⟩
    | ipsec association contents => simp [PacketSource.EncodedDatagram.Decoded, shape] at decoded
    | macsecEncrypted association contents => simp [PacketSource.EncodedDatagram.Decoded, shape] at decoded
    | macsecWithOptions association encryptFrames confidentialityOffset contents => simp [PacketSource.EncodedDatagram.Decoded, shape] at decoded
    | l2Tunnel endpoint contents => simp [PacketSource.EncodedDatagram.Decoded, shape] at decoded
  refine ⟨rfl, body, ⟨request, datagrams, datagram, allowed, emitted, member, valid, rfl⟩, ?_⟩
  cases origin : binding.origin request.originDomain with
  | protectedNetwork network =>
    simpa [DeviceExecutionBinding.SourceRequestAllowed, origin,
      DeviceExecutionBinding.SourceState] using allowed.2.2
  | management component =>
    simp only [DeviceExecutionBinding.SourceRequestAllowed, origin] at allowed
    simp only [DeviceExecutionBinding.SourceOriginCompatible, origin] at compatible
    simp only [DeviceExecutionBinding.SourceState, origin]
    exact ⟨True.intro, compatible.1, allowed.2.2.2.1, compatible.2⟩
  | control component protocol =>
    simp only [DeviceExecutionBinding.SourceRequestAllowed, origin] at allowed
    simp only [DeviceExecutionBinding.SourceOriginCompatible, origin] at compatible
    simp only [DeviceExecutionBinding.SourceState, origin]
    exact ⟨True.intro, compatible.1, allowed.2.2.2.1, compatible.2⟩

end TDN.Compliance

namespace TDN.Requirements.StandardDataPlaneBridge
open Compliance

theorem standard_source_coverage {S A : Type}
    (prototype : DeviceExecutionBinding S A) (ifaces : List Nat)
    (net : MscNetwork) (history : ObservedHistory)
    (emissions : PacketSource.EmissionConditions prototype.sourceProcessing)
    (errors : PacketSource.ErrorConditions prototype.sourceProcessing)
    (sourceIfaces : ∀ request, (binding prototype ifaces).SourceRequestAllowed net request →
      request.iface ∈ ifaces)
    (sourceOrigins : ∀ request datagrams datagram,
      (binding prototype ifaces).SourceRequestAllowed net request →
      prototype.sourceProcessing.process request = .emitted datagrams →
      datagram ∈ datagrams →
      (binding prototype ifaces).SourceOriginCompatible net request datagram)
    (networkSources : ∀ network ∈ net.networks, ∃ request datagrams,
      (binding prototype ifaces).SourceRequestAllowed net request ∧ request.application ≠ [] ∧
      prototype.origin request.originDomain = .protectedNetwork network.id ∧
      prototype.sourceProcessing.process request = .emitted datagrams) :
    (model prototype ifaces net history).SourceCoverage net := by
  have initialSource : ∀ request datagrams datagram,
      (binding prototype ifaces).SourceRequestAllowed net request →
      prototype.sourceProcessing.process request = .emitted datagrams →
      datagram ∈ datagrams →
      (binding prototype ifaces).SourceInitial net
        ((binding prototype ifaces).SourceState request datagram) := by
    intro request datagrams datagram allowed emitted member
    exact (binding prototype ifaces).emitted_source_state_initial net request datagrams datagram
      allowed emitted member (PacketSource.emitted_datagram_valid emissions emitted member)
      (sourceOrigins request datagrams datagram allowed emitted member)
  refine ⟨?_, ?_, ?_, ?_, networkSources⟩
  · intro request _
    exact PacketSource.processing_outcomes_valid prototype.sourceProcessing emissions errors request
  · intro request datagrams datagram allowed emitted member
    have source := initialSource request datagrams datagram allowed emitted member
    let start : State ifaces :=
      ⟨(binding prototype ifaces).SourceState request datagram,
        sourceIfaces request allowed, some (request, datagram)⟩
    refine ⟨source, start, ?_, rfl, rfl⟩
    exact ⟨source, request, datagrams, datagram, rfl, allowed, emitted, member, rfl⟩
  · intro state source
    obtain ⟨request, datagrams, datagram, allowed, emitted, member, _, same⟩ := source.2.2.1
    let start : State ifaces :=
      ⟨state, same ▸ sourceIfaces request allowed, some (request, datagram)⟩
    refine ⟨start, ?_, rfl⟩
    exact ⟨source, request, datagrams, datagram, rfl, allowed, emitted, member, same⟩
  · intro start initialized
    exact initialized

end TDN.Requirements.StandardDataPlaneBridge
