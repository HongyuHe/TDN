import TDN.Deployments.SnapshotComponentByteResponses
import TDN.Deployments.ProfileShared_IsolationTrace

open TDN DataPlaneForwarding MultiProtocolForwarding
open TDN.Deployments.ProfileShared_EnclaveIsolation
set_option maxRecDepth 1000000
set_option maxHeartbeats 0

def responses := UniformDomainResponses.responseConfig config
  TDN.Deployments.ProfileShared_DataPlane.responseGateways uniformResponseOwners

def replyHeader : PacketPolicy.Packet :=
  { recordedState60.frame.packet with source := 167903498, destination := 167837962 }

lemma host_reply_route : responses.selectedRoute recordedState60.packetState replyHeader 196 := by
  refine ⟨⟨⟨196, 196, 0, 4294967295, 0, 0, 32766⟩, ?_, rfl, rfl⟩, by native_decide, _, rfl⟩
  change SelectedFibRoute TDN.Deployments.ProfileShared_DataPlane.routes
    ⟨196, 196, 0, 4294967295, 0, 0, 32766⟩ replyHeader
  unfold SelectedFibRoute FibRoute.matches
  native_decide
lemma host_reply_emit : (KernelResponses.lts (DeviceDatapath.lts recordedModel) responses).Tr
    (.routed recordedState60.packetState .echo replyHeader 196) .emit
    (.network (responses.emit recordedState60.packetState replyHeader 196)) := by
  apply KernelResponses.ReplyStep.emit
  · native_decide
  · native_decide
-- A delivered packet may generate and emit an actual permitted host reply.
example : (KernelResponses.lts (DeviceDatapath.lts recordedModel) responses).MTr
    (.network recordedState60.packetState) [.generate, .route, .emit]
    (.network (responses.emit recordedState60.packetState replyHeader 196)) := by
  apply Cslib.LTS.MTr.stepL
    (KernelResponses.ReplyStep.generate recordedState60.packetState .echo replyHeader
      (every_active_component_can_generate recordedState60.packetState (by native_decide)) (Or.inl rfl))
  apply Cslib.LTS.MTr.stepL (KernelResponses.ReplyStep.route _ _ _ _ host_reply_route)
  exact Cslib.LTS.MTr.stepL host_reply_emit Cslib.LTS.MTr.refl

-- Both imported inventories include the transport, firewall, bridge and host
-- owners in the checked cases. No source-domain constraint is assumed here.
example (state : TunnelForwardingState) (active : state.datapathStage ≠ .dropped) :
    responses.generates state := every_active_component_can_generate state active

example : recordedState31.packetState.frame.body.protectionLayers ≠ [] := by native_decide

example : (responses.emit recordedState31.packetState replyHeader 5).frame.body.protectionLayers = [] := rfl

example : ¬ responses.selectedRoute recordedState31.packetState replyHeader 5 := by
  rintro ⟨_, _, header, plain⟩
  have encrypted : recordedState31.packetState.frame.body.protectionLayers ≠ [] := by native_decide
  exact encrypted (by rw [plain]; rfl)
