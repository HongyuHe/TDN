import TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4_SampleTrace

open TDN DataPlaneForwarding TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4

example : DeviceDatapath.Step forwardingModel recordedState14.packetState .route recordedState15.packetState := by native_decide
example : ¬ DeviceDatapath.Step forwardingModel recordedState14.packetState .linkTransmit recordedState15.packetState := by native_decide
example : ¬ DeviceDatapath.Step forwardingModel recordedState15.packetState .linkTransmit
    {recordedState16.packetState with iface := 100000} := by native_decide
example : ¬ DeviceDatapath.Step forwardingModel recordedState13.packetState .encryptIPsec
    {recordedState14.packetState with frame := recordedState0.packetState.frame} := by native_decide

example : (DeviceDatapath.lts forwardingModel).MTr recordedState14.packetState
    [.route, .linkTransmit] recordedState16.packetState := recorded_outer_esp_egress

example (tables : DataPlaneModel) (iface next : Nat) :
    (MultiProtocolForwarding.ipsecOnly tables).physicalLink iface next ↔ tables.link iface next := Iff.rfl

example (tables : DataPlaneModel) (iface next : Nat) :
    (MultiProtocolForwarding.ipsecOnly tables).bridge iface next ↔ tables.bridge iface next := Iff.rfl

example (model : MultiProtocolForwarding.TunnelForwardingModel)
    (headers : MultiProtocolForwarding.HeaderProcessing) (frame : LayeredFrame.TunnelFrame)
    (header : PacketPolicy.Packet) (visible : frame.visibleHeader = some header) :
    (({model with headerProcessing := some headers}).forwardedFrame frame).outerHeader =
      some {header with hopLimit := header.hopLimit - 1} := by
  simp [MultiProtocolForwarding.TunnelForwardingModel.forwardedFrame, LayeredFrame.TunnelFrame.forwarded, visible]

example (model : MultiProtocolForwarding.TunnelForwardingModel) (frame : LayeredFrame.TunnelFrame) :
    ({model with headerProcessing := none}).forwardedFrame frame = frame := rfl

example (model : MultiProtocolForwarding.TunnelForwardingModel)
    (before after : MultiProtocolForwarding.TunnelForwardingState) (stage : before.datapathStage = .filtered) :
    ¬ DeviceDatapath.Step model before .route after := by
  intro step
  cases_datapath step <;> simp_all

example (model : MultiProtocolForwarding.TunnelForwardingModel)
    (before after : MultiProtocolForwarding.TunnelForwardingState) (stage : before.datapathStage = .ingress)
    (step : DeviceDatapath.Step model before .route after) :
    after.datapathStage = .routed ∧ ∃ route ∈ model.ip.routes, route.egress = after.iface := by
  cases_datapath step <;> simp_all
  rename_i route _ _ permission
  exact ⟨route, permission.1.1, rfl⟩

example (model : MultiProtocolForwarding.TunnelForwardingModel) {before after : MultiProtocolForwarding.TunnelForwardingState}
    (ingress : before.datapathStage = .ingress) : ¬ DeviceDatapath.Step model before .bridge after := by
  intro forwarded
  cases_datapath forwarded <;> simp_all
