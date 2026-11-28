import TDN.Models.IpEnclaveForwarding
import TDN.Models.MultiProtocolByteFlows

namespace TDN.MultiProtocolForwarding
open LayeredFrame

lemma plain_assembly_preserves_enclave (tables : DataPlaneForwarding.DataPlaneModel) (stack : Nat → List Nat)
    (allowed : Nat → Prop) {before after : TunnelForwardingState} (assembly : PlainByteAssembly before after)
    (safe : EnclaveInvariant tables stack allowed before) : EnclaveInvariant tables stack allowed after := by
  obtain ⟨received, result, iface, empty, plain⟩ := assembly
  simp only [EnclaveInvariant, received] at safe
  have zero : stack after.iface = [] := iface ▸ safe.1.symm.trans empty
  have noLayers : after.frame.body.protectionLayers = [] := by
    rcases plain with ⟨header, h⟩ | ⟨header, h⟩ <;> simp [h, EncapStack.protectionLayers]
  simpa only [EnclaveInvariant, result] using And.intro (noLayers.trans zero.symm) (iface ▸ safe.2 : allowed after.iface)

end TDN.MultiProtocolForwarding
