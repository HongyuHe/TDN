import TDN.Requirements.SnapshotCoversAllDeployedIfaces
import TDN.Models.MacsecExternalOutputProtection

namespace TDN.Requirements.StandardDataPlaneBridge
open Compliance LayeredFrame PacketSource MultiProtocolForwarding

theorem macsec_model_covers_deployment {S A : Type}
    (prototype : DeviceExecutionBinding S A) (ifaces : List Nat) (net : MscNetwork)
    (static : DeviceDeploymentBindings prototype ifaces net)
    (ifaceChecks : IfaceConditions prototype.configuration ifaces)
    (wireChecks : MacsecWireChecks prototype.configuration)
    (processing : HeaderProcessing) (mode : prototype.configuration.headerProcessing = some processing)
    (bounds : HeaderBounds processing)
    (sourceSafe : ∀ state, (model prototype ifaces net {}).initial state →
      MACsecOutputProtected prototype.configuration state.deviceState ∧
        PhysicalMACsecFrames prototype.configuration state.deviceState)
    (encoding : ∀ state, PhysicalMACsecFrames prototype.configuration state →
      prototype.configuration.LinkEncodingComplete state)
    (mtu : Nat → Nat) (sources : prototype.sourceProcessing = sourceProcessing mtu)
    (minimum : ∀ iface, 1280 ≤ mtu iface) (noUDPBindings : net.udpBindings = [])
    (sourceIfaces : ∀ request, (binding prototype ifaces).SourceRequestAllowed net request → request.iface ∈ ifaces)
    (networkSources : ∀ network ∈ net.networks, ∃ request datagrams,
      (binding prototype ifaces).SourceRequestAllowed net request ∧ request.application ≠ [] ∧
      prototype.origin request.originDomain = .protectedNetwork network.id ∧
      prototype.sourceProcessing.process request = .emitted datagrams) :
    (model prototype ifaces net {}).AlignWith net := by
  apply static.covers_model (standard_model_faithful prototype ifaces net {})
    (standard_model_covers_every_native_step prototype ifaces net {} ifaceChecks)
    (standard_generated_source_coverage prototype ifaces net {} mtu sources minimum noUDPBindings
      sourceIfaces networkSources) (by simp [model, ObservedHistory.Valid])
  intro start actions state initialized run
  have preserved : (model prototype ifaces net {}).lts.TrInv (fun state =>
      MACsecOutputProtected prototype.configuration state.deviceState ∧
        PhysicalMACsecFrames prototype.configuration state.deviceState) := by
    intro before action after step invariant
    exact ⟨step_preserves_macsec_output_protection wireChecks.output step.2.2.2.1 invariant.1,
      step_preserves_physical_macsec_frames wireChecks step.2.2.2.1 invariant.1 invariant.2⟩
  have framed := (Cslib.LTS.mtrInv_of_trInv preserved start actions state run
    (sourceSafe start initialized)).2
  exact ⟨standard_reachable_headers prototype ifaces net {} processing mode bounds
    start state actions initialized run, encoding state.deviceState framed⟩

end TDN.Requirements.StandardDataPlaneBridge
