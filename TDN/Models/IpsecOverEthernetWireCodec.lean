import TDN.Models.InnermostPacketReconstruction

namespace TDN.IpsecFrameEncoding
open LayeredFrame PacketSource


def IPLinkHeader (packet : PacketPolicy.Packet) : EthernetHeader :=
  ⟨0, 0, if packet.source < 2^32 then 2048 else 34525, []⟩


def linkEncoding {Key : Type} (codec : Codec Key) (frame : LayeredFrame.TunnelFrame) : LinkAdmission.EthernetFrame :=
  let source := canonicalRoot frame
  match frame.visibleHeader with
  | some packet =>
      let header := IPLinkHeader packet
      ⟨header, encodeEthernetHeader header, (bareEmission codec source frame).Raw⟩
  | none =>
      let header := frame.body.originalEthernet.getD ⟨0, 0, 0, []⟩
      ⟨header, source.networkHeader, source.application⟩

lemma ip_link_header_decoded (packet : PacketPolicy.Packet) :
    EthernetHeaderMatches (IPLinkHeader packet) (encodeEthernetHeader (IPLinkHeader packet)) := by
  apply encoded_ethernet_header_matches
  · change 0 < 2^48; decide
  · change 0 < 2^48; decide
  · unfold IPLinkHeader
    split <;> decide
  · simp [IPLinkHeader]


theorem encoded_link_describes_reachable_ipsec_frame {Key : Type} (codec : Codec Key)
    (frame : LayeredFrame.TunnelFrame) (decoded : (canonicalRoot frame).Decoded)
    (shape : frame.body.IPsecOnly KnownIPv4SaTuple)
    (originalIP : frame.body.originalHeader = (canonicalRoot frame).body.originalHeader)
    (originalEthernet : frame.body.originalEthernet = (canonicalRoot frame).body.originalEthernet)
    (payload : frame.payload = LinkAdmission.payloadCode (canonicalRoot frame).application)
    (coherent : frame.HeadersWellFormed) (limit : Nat → Nat)
    (budget : MultiProtocolForwarding.BodySizeBudget limit frame.body) :
    (linkEncoding codec frame).Describes frame := by
  cases visible : frame.visibleHeader with
  | some actual =>
    have properties := bare_emission_ip_properties codec (canonicalRoot frame) decoded frame shape originalIP
      originalEthernet coherent limit budget actual visible
    obtain ⟨nominal, nominalVisible, identity⟩ := frame.well_formed_visible coherent actual visible
    simp only [LinkAdmission.EthernetFrame.Describes, visible, linkEncoding]
    refine ⟨ip_link_header_decoded actual, ?_, ?_⟩
    · unfold IPLinkHeader
      split <;> rfl
    · cases body : frame.body with
      | datagram header =>
        have same : nominal = header := by simpa only [body, EncapStack.visibleHeader, Option.some.injEq] using nominalVisible.symm
        subst nominal
        have sourceBody := source_ip_body_from_original (canonicalRoot frame) decoded header
          (by simpa only [body, EncapStack.originalHeader] using originalIP)
        have sourceDecoded := decoded
        rw [EncodedDatagram.Decoded, sourceBody] at sourceDecoded
        have actualSame : frame.outerHeader.getD header = actual := by
          simpa only [TunnelFrame.visibleHeader, body, EncapStack.visibleHeader, Option.some.injEq] using visible
        refine ⟨leafNetwork (canonicalRoot frame) header actual, (canonicalRoot frame).transportHeader,
          (canonicalRoot frame).application, ?_, ?_, ?_, ?_⟩
        · simp only [bareEmission, body, actualSame, EncodedDatagram.Raw, EncodedDatagram.Data, List.append_assoc]
        · simpa only [bareEmission, body, actualSame, EncodedDatagram.Data, List.length_append] using properties.2.1
        · intro original plain
          have actualPayload : actual.payloadBytes = some (canonicalRoot frame).application := by
            rw [identity.actual_is_nominal_with_hop]
            exact sourceDecoded.1
          exact ⟨actualPayload, payload⟩
        · exact Or.inl (forwarded_transport_header_matches (canonicalRoot frame) header actual sourceBody decoded identity)
      | ipsec association contents =>
        have actualSame : frame.outerHeader.getD (mkOuterHeader association.sender association.receiver "esp" 0 0) = actual := by
          simpa only [TunnelFrame.visibleHeader, body, EncapStack.visibleHeader, Option.some.injEq] using visible
        refine ⟨(bareEmission codec (canonicalRoot frame) frame).networkHeader, [],
          protectedData codec (canonicalRoot frame) association contents frame.innerHeaders, ?_, ?_, ?_, ?_⟩
        · simp only [bareEmission, body, EncodedDatagram.Raw, EncodedDatagram.Data, List.nil_append, List.append_nil]
        · simpa only [bareEmission, body, EncodedDatagram.Data, List.nil_append, List.length_nil, Nat.zero_add] using properties.2.1
        · intro original plain
          cases plain
        · refine Or.inr ⟨?_, rfl, ?_⟩
          · have same : nominal = mkOuterHeader association.sender association.receiver "esp" 0 0 := by
              simpa only [body, EncapStack.visibleHeader, Option.some.injEq] using nominalVisible.symm
            rw [identity.actual_is_nominal_with_hop, same]
            rfl
          · unfold protectedData
            rw [ESPWire.encoded_esp_length codec.primitive _ _ _ _ _ _ (codec.parameters association).ivLength]
            unfold PacketLength.alignedWireLength
            omega
      | ethernet header => simp [body, EncapStack.visibleHeader] at nominalVisible
      | macsecEncrypted association contents => simp [body, EncapStack.IPsecOnly] at shape
      | macsecWithOptions association encryptFrames confidentialityOffset contents => simp [body, EncapStack.IPsecOnly] at shape
      | l2Tunnel endpoint contents => simp [body, EncapStack.IPsecOnly] at shape
  | none =>
    cases body : frame.body with
    | datagram header => simp [TunnelFrame.visibleHeader, body, EncapStack.visibleHeader] at visible
    | ipsec association contents => simp [TunnelFrame.visibleHeader, body, EncapStack.visibleHeader] at visible
    | macsecEncrypted association contents => simp [body, EncapStack.IPsecOnly] at shape
    | macsecWithOptions association encryptFrames confidentialityOffset contents => simp [body, EncapStack.IPsecOnly] at shape
    | l2Tunnel endpoint contents => simp [body, EncapStack.IPsecOnly] at shape
    | ethernet header =>
      have sourceBody : (canonicalRoot frame).body = .ethernet header := by
        cases sourceCase : (canonicalRoot frame).body with
        | ethernet nominal =>
          have same : header = nominal := by simpa only [body, sourceCase, EncapStack.originalEthernet,
            Option.some.injEq] using originalEthernet
          simpa only [same] using sourceCase
        | datagram nominal => simp [body, sourceCase, EncapStack.originalEthernet] at originalEthernet
        | ipsec association contents => simp [EncodedDatagram.Decoded, sourceCase] at decoded
        | macsecEncrypted association contents => simp [EncodedDatagram.Decoded, sourceCase] at decoded
        | macsecWithOptions association encryptFrames confidentialityOffset contents => simp [EncodedDatagram.Decoded, sourceCase] at decoded
        | l2Tunnel endpoint contents => simp [EncodedDatagram.Decoded, sourceCase] at decoded
      rw [EncodedDatagram.Decoded, sourceBody] at decoded
      simp only [LinkAdmission.EthernetFrame.Describes, visible, linkEncoding, body, EncapStack.originalEthernet,
        Option.getD_some, LinkAdmission.EthernetFrame.DescribesBody, LinkAdmission.EthernetFrame.Decoded]
      exact ⟨⟨decoded.2, True.intro⟩, fun original plain => payload⟩

end TDN.IpsecFrameEncoding
