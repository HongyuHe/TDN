import TDN.Models.BlackTransitPayloadOpacity
import TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4_SampleTrace

open TDN MultiProtocolForwarding MultiProtocolForwarding.BlackTransit
open TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4

private theorem recorded_transit :
    (transit config).MTr recordedState14.packetState [.route, .linkTransmit] recordedState16.packetState := by
  have route : DeviceDatapath.Step forwardingModel recordedState14.packetState .route recordedState15.packetState := by native_decide
  have wire : DeviceDatapath.Step forwardingModel recordedState15.packetState .linkTransmit recordedState16.packetState := by native_decide
  exact .stepL ⟨route, rfl⟩ (.stepL ⟨wire, rfl⟩ .refl)

example (payload domain : Nat) (inside : LayeredFrame.EncapStack) :
    (DeviceDatapath.lts forwardingModel).MTr (withHiddenContent payload domain inside recordedState14.packetState)
      [.route, .linkTransmit] (withHiddenContent payload domain inside recordedState16.packetState) :=
  transit_path_preserves_hidden_content config payload domain inside recorded_transit

example : TransitAction .decryptIPsec = false := rfl
example : TransitAction .encryptIPsec = false := rfl
example : TransitAction .deliver = false := rfl
