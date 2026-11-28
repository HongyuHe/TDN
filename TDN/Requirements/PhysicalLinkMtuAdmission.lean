import TDN.Requirements.AllZoneCrossingLinksCovered

namespace TDN.Requirements.Msc
open MultiProtocolForwarding

lemma device_wire_is_admitted_by_recorded_directional_programs (configuration : TunnelForwardingModel)
    (before after : MultiProtocolForwarding.TunnelForwardingState) (encoded : LinkAdmission.EthernetFrame)
    (wire : DeviceDatapath.Step configuration before .linkTransmit after)
    (beforeEncoding : configuration.linkEncoding before.iface before.frame = some encoded)
    (afterEncoding : configuration.linkEncoding after.iface after.frame = some encoded)
    (describes : encoded.Describes before.frame)
    (outbound : LinkAdmission.Admitted configuration.linkPolicies before.iface true
      (encoded.Packet "" (configuration.ip.interfaceName before.iface)))
    (inbound : LinkAdmission.Admitted configuration.linkPolicies after.iface false
      (encoded.Packet (configuration.ip.interfaceName after.iface) "")) :
    configuration.wireAllowed before.iface after.iface before.frame = true := by
  have sameFrame : after.frame = before.frame := by cases_datapath wire; rfl
  apply decide_eq_true
  rw [sameFrame] at afterEncoding
  refine ⟨fun _ => ⟨encoded, beforeEncoding, describes, outbound⟩,
    fun _ => ⟨encoded, afterEncoding, describes, ?_⟩,
    fun _ => beforeEncoding.trans afterEncoding.symm⟩
  simpa using inbound

end TDN.Requirements.Msc
