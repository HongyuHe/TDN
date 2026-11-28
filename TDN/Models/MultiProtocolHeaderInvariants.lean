import TDN.Models.MultiProtocolForwarding

namespace TDN.LayeredFrame

lemma HeaderIdentity.decrement {actual nominal : PacketPolicy.Packet}
    (identity : HeaderIdentity actual nominal) :
    HeaderIdentity { actual with hopLimit := actual.hopLimit - 1 } nominal := by
  refine ⟨?_, Nat.le_trans (Nat.sub_le _ _) identity.2⟩
  change { actual with hopLimit := nominal.hopLimit } = nominal
  exact identity.1

lemma EncapStack.well_formed_visible {body : EncapStack} {active : Option PacketPolicy.Packet}
    {hidden : List (Option PacketPolicy.Packet)}
    (coherent : body.HeadersWellFormed active hidden) (nominal : PacketPolicy.Packet)
    (visible : body.visibleHeader = some nominal) :
    HeaderIdentity (active.getD nominal) nominal := by
  cases body <;> simp_all [EncapStack.HeadersWellFormed, EncapStack.visibleHeader]

lemma EncapStack.well_formed_set_active {body : EncapStack} {active : Option PacketPolicy.Packet}
    {hidden : List (Option PacketPolicy.Packet)}
    (coherent : body.HeadersWellFormed active hidden)
    (nominal actual : PacketPolicy.Packet) (visible : body.visibleHeader = some nominal)
    (identity : HeaderIdentity actual nominal) :
    body.HeadersWellFormed (some actual) hidden := by
  cases body <;> simp_all [EncapStack.HeadersWellFormed, EncapStack.visibleHeader]

lemma TunnelFrame.well_formed_visible {frame : TunnelFrame} (coherent : frame.HeadersWellFormed)
    (actual : PacketPolicy.Packet) (visible : frame.visibleHeader = some actual) :
    ∃ nominal, frame.body.visibleHeader = some nominal ∧ HeaderIdentity actual nominal := by
  cases nominal : frame.body.visibleHeader with
  | none => simp [TunnelFrame.visibleHeader, nominal] at visible
  | some header =>
    have same : frame.outerHeader.getD header = actual := by
      simpa [TunnelFrame.visibleHeader, nominal] using visible
    refine ⟨header, rfl, ?_⟩
    rw [← same]
    exact EncapStack.well_formed_visible coherent header nominal

lemma TunnelFrame.forwarded_headers {frame : TunnelFrame} (coherent : frame.HeadersWellFormed) :
    frame.forwarded.HeadersWellFormed := by
  cases visible : frame.visibleHeader with
  | none => simpa [TunnelFrame.forwarded, visible] using coherent
  | some actual =>
    obtain ⟨nominal, bodyVisible, identity⟩ := frame.well_formed_visible coherent actual visible
    simpa [TunnelFrame.HeadersWellFormed, TunnelFrame.forwarded, visible] using
      EncapStack.well_formed_set_active coherent nominal
        { actual with hopLimit := actual.hopLimit - 1 } bodyVisible identity.decrement

lemma TunnelFrame.push_ipsec_headers {frame : TunnelFrame} (coherent : frame.HeadersWellFormed)
    (association : DataPlaneForwarding.EspSaTuple) (hopLimit : Nat) (bound : hopLimit ≤ 255) :
    (frame.pushHeader (.ipsec association frame.body)
      (some { mkOuterHeader association.sender association.receiver "esp" 0 0 with
        hopLimit := hopLimit })).HeadersWellFormed := by
  refine ⟨⟨rfl, bound⟩, frame.outerHeader, frame.innerHeaders, rfl, coherent⟩

lemma TunnelFrame.push_l2_tunnel_headers {frame : TunnelFrame} (coherent : frame.HeadersWellFormed)
    (endpoint : EthernetTunnelHeader) (hopLimit : Nat) (bound : hopLimit ≤ 255) :
    (frame.pushHeader (.l2Tunnel endpoint frame.body)
      (some { mkOuterHeader endpoint.source endpoint.destination endpoint.networkProtocol
        endpoint.sourcePort endpoint.destinationPort with hopLimit := hopLimit })).HeadersWellFormed := by
  refine ⟨⟨rfl, bound⟩, frame.outerHeader, frame.innerHeaders, rfl, coherent⟩

lemma TunnelFrame.push_macsec_headers {frame : TunnelFrame} (coherent : frame.HeadersWellFormed)
    (association : MacsecAssociation) :
    (frame.pushHeader (.macsecEncrypted association frame.body) none).HeadersWellFormed :=
  ⟨rfl, frame.outerHeader, frame.innerHeaders, rfl, coherent⟩

lemma TunnelFrame.push_macsec_pdu_headers {frame : TunnelFrame} (coherent : frame.HeadersWellFormed)
    (association : MacsecAssociation) (encryptFrames : Bool) (confidentialityOffset : Nat) :
    (frame.pushHeader (.macsecWithOptions association encryptFrames confidentialityOffset frame.body) none).HeadersWellFormed :=
  ⟨rfl, frame.outerHeader, frame.innerHeaders, rfl, coherent⟩

lemma TunnelFrame.pop_macsec_pdu_headers {frame : TunnelFrame} (coherent : frame.HeadersWellFormed)
    (association : MacsecAssociation) (encryptFrames : Bool) (confidentialityOffset : Nat)
    (body : EncapStack) (shape : frame.body = .macsecWithOptions association encryptFrames confidentialityOffset body) :
    (frame.popHeader body).HeadersWellFormed := by
  change frame.body.HeadersWellFormed frame.outerHeader frame.innerHeaders at coherent
  rw [shape] at coherent
  obtain ⟨_, inner, rest, hidden, coherent⟩ := coherent
  simpa [TunnelFrame.HeadersWellFormed, TunnelFrame.popHeader, hidden] using coherent

lemma TunnelFrame.pop_ipsec_headers {frame : TunnelFrame} (coherent : frame.HeadersWellFormed)
    (association : DataPlaneForwarding.EspSaTuple) (body : EncapStack) (shape : frame.body = .ipsec association body) :
    (frame.popHeader body).HeadersWellFormed := by
  change frame.body.HeadersWellFormed frame.outerHeader frame.innerHeaders at coherent
  rw [shape] at coherent
  obtain ⟨_, inner, rest, hidden, coherent⟩ := coherent
  simpa [TunnelFrame.HeadersWellFormed, TunnelFrame.popHeader, hidden] using coherent

lemma TunnelFrame.pop_macsec_headers {frame : TunnelFrame} (coherent : frame.HeadersWellFormed)
    (association : MacsecAssociation) (body : EncapStack) (shape : frame.body = .macsecEncrypted association body) :
    (frame.popHeader body).HeadersWellFormed := by
  change frame.body.HeadersWellFormed frame.outerHeader frame.innerHeaders at coherent
  rw [shape] at coherent
  obtain ⟨_, inner, rest, hidden, coherent⟩ := coherent
  simpa [TunnelFrame.HeadersWellFormed, TunnelFrame.popHeader, hidden] using coherent

lemma TunnelFrame.pop_l2_tunnel_headers {frame : TunnelFrame} (coherent : frame.HeadersWellFormed)
    (endpoint : EthernetTunnelHeader) (body : EncapStack) (shape : frame.body = .l2Tunnel endpoint body) :
    (frame.popHeader body).HeadersWellFormed := by
  change frame.body.HeadersWellFormed frame.outerHeader frame.innerHeaders at coherent
  rw [shape] at coherent
  obtain ⟨_, inner, rest, hidden, coherent⟩ := coherent
  simpa [TunnelFrame.HeadersWellFormed, TunnelFrame.popHeader, hidden] using coherent

lemma unwrap_l2_tunnel_has_body {localAddress remote sourcePort destinationPort localSession : Nat}
    {before after : EncapStack} {protocol networkProtocol : String}
    (unwrapped : unwrapL2Tunnel localAddress remote sourcePort destinationPort localSession
      before protocol networkProtocol = some after) :
    ∃ endpoint, before = .l2Tunnel endpoint after := by
  cases before <;> simp only [unwrapL2Tunnel] at unwrapped
  all_goals try cases unwrapped
  case l2Tunnel endpoint body =>
    split at unwrapped
    · cases unwrapped
      exact ⟨endpoint, rfl⟩
    · cases unwrapped

end TDN.LayeredFrame

namespace TDN.MultiProtocolForwarding
open LayeredFrame

def HeaderBounds (processing : HeaderProcessing) : Prop :=
  ∀ iface, processing.ipsecHopLimit iface ≤ 255 ∧ processing.l2TunnelHopLimit iface ≤ 255

lemma _root_.TDN.DeviceDatapath.receive_preserves_headers {c : TunnelForwardingModel} (processing : HeaderProcessing)
    (mode : c.headerProcessing = some processing) (bounds : HeaderBounds processing)
    {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (execution : (action, after) ∈ DeviceDatapath.receive c before) (coherent : before.frame.HeadersWellFormed) :
    after.frame.HeadersWellFormed := by
  cases_component execution using DeviceDatapath.cases_receive
  case receive => exact coherent

lemma _root_.TDN.IpRouting.steps_preserves_headers {c : TunnelForwardingModel} (processing : HeaderProcessing)
    (mode : c.headerProcessing = some processing) (bounds : HeaderBounds processing)
    {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (execution : (action, after) ∈ IpRouting.steps c before) (coherent : before.frame.HeadersWellFormed) :
    after.frame.HeadersWellFormed := by
  cases_component execution using IpRouting.cases_steps
  case routeDecision =>
    simpa [TunnelForwardingModel.forwardedFrame, mode] using TunnelFrame.forwarded_headers coherent
  case routeLocalOutputDecision => exact coherent
  case routeOuterPacketDecision => exact coherent

lemma _root_.TDN.NetfilterAcl.steps_preserves_headers {c : TunnelForwardingModel} (processing : HeaderProcessing)
    (mode : c.headerProcessing = some processing) (bounds : HeaderBounds processing)
    {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (execution : (action, after) ∈ NetfilterAcl.steps c before) (coherent : before.frame.HeadersWellFormed) :
    after.frame.HeadersWellFormed := by
  cases_component execution using NetfilterAcl.cases_steps
  case forwardFilterDecision => exact coherent
  case outputFilterDecision => exact coherent
  case inputFilterDecision => exact coherent

lemma _root_.TDN.IpsecXfrm.steps_preserves_headers {c : TunnelForwardingModel} (processing : HeaderProcessing)
    (mode : c.headerProcessing = some processing) (bounds : HeaderBounds processing)
    {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (execution : (action, after) ∈ IpsecXfrm.steps c before) (coherent : before.frame.HeadersWellFormed) :
    after.frame.HeadersWellFormed := by
  cases_component execution using IpsecXfrm.cases_steps
  case encryptIPsecDecision _ policy association _ _ _ =>
    simpa [TunnelForwardingModel.ipsecFrame, mode] using
      TunnelFrame.push_ipsec_headers coherent (policy.saTuple association) _
        (bounds before.iface).1
  case forwardWithoutEncapDecision => exact coherent
  case decryptIPsecDecision policy association body header datapathStage encrypted _ _ _ =>
    simpa [TunnelForwardingModel.restoredFrame, mode] using
      TunnelFrame.pop_ipsec_headers coherent (policy.saTuple association) body encrypted

lemma _root_.TDN.MacsecSecY.steps_preserves_headers {c : TunnelForwardingModel} (processing : HeaderProcessing)
    (mode : c.headerProcessing = some processing) (bounds : HeaderBounds processing)
    {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (execution : (action, after) ∈ MacsecSecY.steps c before) (coherent : before.frame.HeadersWellFormed) :
    after.frame.HeadersWellFormed := by
  cases_component execution using MacsecSecY.cases_steps
  case encryptMACsec iface association _ _ _ _ =>
    simpa [TunnelForwardingModel.encryptedMacsecFrame, mode] using TunnelFrame.push_macsec_headers coherent association
  case protectMACsec iface association _ _ _ _ _ _ _ =>
    simpa [TunnelForwardingModel.macsecFrameWithOptions, mode] using
      TunnelFrame.push_macsec_pdu_headers coherent association iface.settings.encryptFrames iface.settings.confidentialityOffset
  case validateMACsec iface association transmitted encryptFrames confidentialityOffset body configured datapathStage physical framed _ _ =>
    simpa [TunnelForwardingModel.restoredFrame, mode] using
      TunnelFrame.pop_macsec_pdu_headers coherent transmitted encryptFrames confidentialityOffset body framed
  case unprotectedMACsec => exact coherent
  case decryptMACsec iface association transmitted body configured datapathStage physical encrypted _ _ =>
    simpa [TunnelForwardingModel.restoredFrame, mode] using
      TunnelFrame.pop_macsec_headers coherent transmitted body encrypted
  case uncheckedMACsec => exact coherent

lemma _root_.TDN.L2Tunnel.steps_preserves_headers {c : TunnelForwardingModel} (processing : HeaderProcessing)
    (mode : c.headerProcessing = some processing) (bounds : HeaderBounds processing)
    {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (execution : (action, after) ∈ L2Tunnel.steps c before) (coherent : before.frame.HeadersWellFormed) :
    after.frame.HeadersWellFormed := by
  cases_component execution using L2Tunnel.cases_steps
  case encapsulate iface _ _ _ =>
    simpa [TunnelForwardingModel.l2TunnelFrame, mode] using
      TunnelFrame.push_l2_tunnel_headers coherent iface.transmit _ (bounds iface.routingIface).2
  case decapsulate iface body configured datapathStage owner unwrapped =>
    obtain ⟨endpoint, shape⟩ := unwrap_l2_tunnel_has_body unwrapped
    simpa [TunnelForwardingModel.restoredFrame, mode] using
      TunnelFrame.pop_l2_tunnel_headers coherent endpoint body shape

lemma _root_.TDN.L2Bridge.steps_preserves_headers {c : TunnelForwardingModel} (processing : HeaderProcessing)
    (mode : c.headerProcessing = some processing) (bounds : HeaderBounds processing)
    {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (execution : (action, after) ∈ L2Bridge.steps c before) (coherent : before.frame.HeadersWellFormed) :
    after.frame.HeadersWellFormed := by
  cases_component execution using L2Bridge.cases_steps
  case bridge => exact coherent
  case bridgeOutput => exact coherent

lemma _root_.TDN.L2Bridge.transmit_preserves_headers {c : TunnelForwardingModel} (processing : HeaderProcessing)
    (mode : c.headerProcessing = some processing) (bounds : HeaderBounds processing)
    {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (execution : (action, after) ∈ L2Bridge.transmit c before) (coherent : before.frame.HeadersWellFormed) :
    after.frame.HeadersWellFormed := by
  cases_component execution using L2Bridge.cases_transmit
  case linkTransmit => exact coherent

lemma _root_.TDN.DeviceDatapath.deliver_preserves_headers {c : TunnelForwardingModel} (processing : HeaderProcessing)
    (mode : c.headerProcessing = some processing) (bounds : HeaderBounds processing)
    {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (execution : (action, after) ∈ DeviceDatapath.deliver c before) (coherent : before.frame.HeadersWellFormed) :
    after.frame.HeadersWellFormed := by
  cases_component execution using DeviceDatapath.cases_deliver
  case deliver => exact coherent
  case deliverEthernet => exact coherent

lemma step_preserves_headers {c : TunnelForwardingModel} (processing : HeaderProcessing)
    (mode : c.headerProcessing = some processing) (bounds : HeaderBounds processing)
    {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (step : DeviceDatapath.Step c before action after) (coherent : before.frame.HeadersWellFormed) :
    after.frame.HeadersWellFormed := by
  cases step with
  | receive member => exact DeviceDatapath.receive_preserves_headers processing mode bounds member coherent
  | routing member => exact IpRouting.steps_preserves_headers processing mode bounds member coherent
  | filter member => exact NetfilterAcl.steps_preserves_headers processing mode bounds member coherent
  | ipsec member => exact IpsecXfrm.steps_preserves_headers processing mode bounds member coherent
  | macsec member => exact MacsecSecY.steps_preserves_headers processing mode bounds member coherent
  | tunnel member => exact L2Tunnel.steps_preserves_headers processing mode bounds member coherent
  | bridge member => exact L2Bridge.steps_preserves_headers processing mode bounds member coherent
  | link member => exact L2Bridge.transmit_preserves_headers processing mode bounds member coherent
  | deliver member => exact DeviceDatapath.deliver_preserves_headers processing mode bounds member coherent
  | drop =>
    exact coherent

theorem all_traces_preserve_headers (c : TunnelForwardingModel) (processing : HeaderProcessing)
    (mode : c.headerProcessing = some processing) (bounds : HeaderBounds processing)
    {before after : TunnelForwardingState} {actions : List TunnelForwardingAction}
    (run : (DeviceDatapath.lts c).MTr before actions after) (coherent : before.frame.HeadersWellFormed) :
    after.frame.HeadersWellFormed := by
  have preserved : (DeviceDatapath.lts c).TrInv (fun state => state.frame.HeadersWellFormed) := by
    intro first action last step valid
    exact step_preserves_headers processing mode bounds (step) valid
  exact Cslib.LTS.mtrInv_of_trInv preserved before actions after run coherent

end TDN.MultiProtocolForwarding

namespace TDN.PacketSource

lemma field_byte_bound (bytes : List UInt8) (offset : Nat) :
    field bytes offset 1 ≤ 255 := by
  unfold field
  cases bytes.drop offset with
  | nil => decide
  | cons byte rest =>
    simp only [List.take_succ_cons, List.take_zero, unsigned,
      List.foldl_cons, List.foldl_nil, Nat.zero_mul, Nat.zero_add]
    have bound := byte.toNat_lt
    omega

lemma matched_network_hop_bound {packet : PacketPolicy.Packet} {bytes : List UInt8}
    {dataBytes : Nat} (matched : NetworkHeaderMatches packet bytes dataBytes) :
    packet.hopLimit ≤ 255 := by
  rcases matched with ipv4 | ipv6
  · obtain ⟨_, _, _, _, _, _, _, _, _, _, same, _⟩ := ipv4
    rw [← same]
    exact field_byte_bound bytes 8
  · obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, same⟩ := ipv6
    rw [same]
    exact field_byte_bound bytes 7

lemma decoded_source_headers (datagram : EncodedDatagram) (decoded : datagram.Decoded) :
    ({ payload := 0, originDomain := 0,
       body := datagram.body } : LayeredFrame.TunnelFrame).HeadersWellFormed := by
  cases shape : datagram.body with
  | datagram packet =>
    simp only [EncodedDatagram.Decoded, shape] at decoded
    exact ⟨⟨rfl, matched_network_hop_bound decoded.2.2.1⟩, rfl⟩
  | ethernet header => exact ⟨rfl, rfl⟩
  | ipsec => simp [EncodedDatagram.Decoded, shape] at decoded
  | macsecEncrypted => simp [EncodedDatagram.Decoded, shape] at decoded
  | macsecWithOptions => simp [EncodedDatagram.Decoded, shape] at decoded
  | l2Tunnel => simp [EncodedDatagram.Decoded, shape] at decoded

end TDN.PacketSource
