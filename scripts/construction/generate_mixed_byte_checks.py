"""Apply shared byte-protection proofs and retain all accepted useful mixed paths."""
from pathlib import Path
import re

ROOT = Path(".")
OUTPUT = ROOT / "TDN/Deployments/SnapshotHybridIpsecMacsecByteProtection.lean"

def main():
    checks = [ROOT / "TDN/Deployments/TunnelMatrix_EncapStackChecks.lean",
              ROOT / "TDN/Deployments/SnapshotBridgedMacsecChecks.lean"]
    namespaces = [name for path in checks for name in
                  re.findall(r"^namespace (TDN\.Deployments\.\w+)$", path.read_text(), re.M)]
    assert len(namespaces) == 7
    text = ["import TDN.Requirements.HybridIpsecMacsecByteProtection",
            "import TDN.Deployments.TunnelMatrix_EncapStackChecks",
            "import TDN.Deployments.SnapshotBridgedMacsecChecks",
            "import TDN.Deployments.SnapshotHybridIpsecMacsecDeliverySuite", ""]
    for namespace in namespaces:
        text.append(f"""namespace {namespace}
open MultiProtocolForwarding

theorem every_hybrid_ipsec_macsec_byte_keeps_stack {{Byte : Type}}
    {{after : List (ByteFlows.PacketBytes MultiProtocolForwarding.TunnelForwardingState Byte)}}
    {{actions : List (ByteFlows.ByteFlowAction MultiProtocolForwarding.TunnelForwardingAction)}}
    (run : (ByteFlow.lts config (Requirements.MultiProtocolByteOrigin redSources)).MTr [] actions after) :
    ByteFlows.Safe (fun _ => EncapStackConsistent config expectedEncapStack) after :=
  Requirements.multi_protocol_bytes_keep_protection config expectedEncapStack redSources mixed_local_conditions
    red_sources_checked run

theorem every_hybrid_ipsec_macsec_black_byte_has_actual_layer_order {{Byte : Type}}
    {{after : List (ByteFlows.PacketBytes MultiProtocolForwarding.TunnelForwardingState Byte)}}
    {{actions : List (ByteFlows.ByteFlowAction MultiProtocolForwarding.TunnelForwardingAction)}}
    (run : (ByteFlow.lts config (Requirements.MultiProtocolByteOrigin redSources)).MTr [] actions after)
    (packet : ByteFlows.PacketBytes MultiProtocolForwarding.TunnelForwardingState Byte) (member : packet ∈ after)
    (ready : packet.state.datapathStage = .egressReady) (black : packet.state.iface ∈ blackIfaces)
    (byte : Byte) (contains : byte ∈ packet.bytes) :
    packet.state.frame.body.protectionLayers = [2, 1] ∧
    ∃ start labels, Requirements.MultiProtocolByteOrigin redSources start byte ∧
      (payloadByteOriginPath config).MTr start labels packet.state ∧
      ByteOrderedEncryptions config 1 2 start labels packet.state :=
  Requirements.every_mixed_black_byte_has_ordered_encryptions config expectedEncapStack redSources blackIfaces
    mixed_local_conditions red_sources_checked black_ifaces_checked
    (fun iface => outer_iface_shapes _ (DataPlaneForwarding.iface_at_member_or_default ifaces iface))
    run packet member ready black byte contains

end {namespace}
""")
    suite = (ROOT / "TDN/Deployments/SnapshotHybridIpsecMacsecDeliverySuite.lean").read_text()
    modules = re.findall(r"^import (TDN\.Deployments\.TunnelMatrix_\w+)$", suite, re.M)
    assert len(modules) == 18
    verified_paths = 0
    for module in modules:
        source = (ROOT / (module.replace(".", "/") + ".lean")).read_text()
        namespace = re.search(r"^namespace (\S+)", source, re.M)[1]
        delivery = re.search(r"theorem positive_mixed_delivery .* usefulActions (usefulState\d+) :=", source)
        if delivery is None:
            continue
        final = delivery[1]
        verified_paths += 1
        text.append(f"""namespace {namespace}
open MultiProtocolForwarding

theorem positive_three_byte_delivery :
    (ByteFlow.lts config (Requirements.MultiProtocolByteOrigin redSources)).MTr []
      (ByteFlows.ByteFlowAction.inject :: usefulActions.map ByteFlows.ByteFlowAction.network)
      [⟨{final}, ([1, 2, 3] : List Nat)⟩] := by
  have injection :
      ByteFlows.ByteFlowStep (DeviceDatapath.lts config) (Requirements.MultiProtocolByteOrigin redSources) PlainByteAssembly
        [] .inject [⟨usefulState0, ([1, 2, 3] : List Nat)⟩] :=
    .inject (fun _ _ => useful_red_origin)
  exact .stepL injection (ByteFlows.network_trace_on_one_carrier (DeviceDatapath.lts config)
    (Requirements.MultiProtocolByteOrigin redSources) PlainByteAssembly [1, 2, 3] positive_mixed_delivery)

end {namespace}
""")
    OUTPUT.write_text("\n".join(text))
    print({"configurations": len(namespaces), "positive_byte_paths": verified_paths, "output": str(OUTPUT)})

if __name__ == "__main__":
    main()
