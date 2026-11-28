import TDN.Requirements.DoubleEncryptionOnBlackLinks
import TDN.Deployments.DualStack_RedV6_GrayV6_BlackV4
import TDN.Deployments.DualStack_RedV6_GrayV4_BlackV6
import TDN.Deployments.DualStack_RedV6_GrayV4_BlackV4
import TDN.Deployments.DualStack_RedV4_GrayV6_BlackV6
import TDN.Deployments.DualStack_RedV4_GrayV6_BlackV4
import TDN.Deployments.DualStack_RedV4_GrayV4_BlackV6
import TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4
import TDN.Deployments.ProfileShared_DataPlane
import TDN.Deployments.ProfileBaseline_DataPlane
import TDN.Deployments.DualStack_RedV6_GrayV6_BlackV6

namespace TDN.Deployments.ProfileShared_DataPlane
open DataPlaneForwarding
set_option maxRecDepth 1000000

lemma outer_iface_shapes : ∀ iface ∈ ({} : IfaceData) :: ifaces,
    iface.stack.head? = some 2 → iface.stack = [2, 1] := by
  unfold ifaces
  native_decide
theorem actual_inner_encryption_precedes_outer {start finish : MultiProtocolForwarding.TunnelForwardingState}
    {actions : List MultiProtocolForwarding.TunnelForwardingAction} (origin : Requirements.MultiProtocolRedOrigin redSources start)
    (run : (DeviceDatapath.lts forwardingModel).MTr start actions finish)
    (ready : finish.datapathStage = .egressReady) (black : finish.iface ∈ blackIfaces) :
    MultiProtocolForwarding.OrderedEncryptions forwardingModel 1 2 start actions finish :=
  Requirements.multi_protocol_black_transmission_has_ordered_encryptions forwardingModel expectedEncapStack redSources blackIfaces
    forwarding_conditions sources_checked black_ifaces_checked
    (fun iface => outer_iface_shapes _ (iface_at_member_or_default ifaces iface))
    origin run ready black

theorem fragmented_transmission_has_both_layers {Header Byte : Type} [DecidableEq Header]
    (encode : MultiProtocolForwarding.TunnelForwardingState → Fragmentation.PayloadDatagram Header Byte)
    {start finish : Fragmentation.SegmentedState MultiProtocolForwarding.TunnelForwardingState Header Byte}
    {actions : List (Option MultiProtocolForwarding.TunnelForwardingAction)}
    (origin : Requirements.MultiProtocolRedOrigin redSources start.logical)
    (run : (Fragmentation.segmented (DeviceDatapath.lts forwardingModel) encode).MTr start actions finish)
    (ready : finish.logical.datapathStage = .egressReady) (black : finish.logical.iface ∈ blackIfaces) :
    finish.logical.frame.body.protectionLayers = [2, 1] :=
  Requirements.fragmented_black_transmission_keeps_layers forwardingModel expectedEncapStack redSources blackIfaces encode
    forwarding_conditions sources_checked black_ifaces_checked origin run ready black

end TDN.Deployments.ProfileShared_DataPlane

namespace TDN.Deployments.ProfileBaseline_DataPlane
open DataPlaneForwarding
set_option maxRecDepth 1000000

lemma outer_iface_shapes : ∀ iface ∈ ({} : IfaceData) :: ifaces,
    iface.stack.head? = some 2 → iface.stack = [2, 1] := by
  unfold ifaces
  native_decide
theorem actual_inner_encryption_precedes_outer {start finish : MultiProtocolForwarding.TunnelForwardingState}
    {actions : List MultiProtocolForwarding.TunnelForwardingAction} (origin : Requirements.MultiProtocolRedOrigin redSources start)
    (run : (DeviceDatapath.lts forwardingModel).MTr start actions finish)
    (ready : finish.datapathStage = .egressReady) (black : finish.iface ∈ blackIfaces) :
    MultiProtocolForwarding.OrderedEncryptions forwardingModel 1 2 start actions finish :=
  Requirements.multi_protocol_black_transmission_has_ordered_encryptions forwardingModel expectedEncapStack redSources blackIfaces
    forwarding_conditions sources_checked black_ifaces_checked
    (fun iface => outer_iface_shapes _ (iface_at_member_or_default ifaces iface))
    origin run ready black

theorem fragmented_transmission_has_both_layers {Header Byte : Type} [DecidableEq Header]
    (encode : MultiProtocolForwarding.TunnelForwardingState → Fragmentation.PayloadDatagram Header Byte)
    {start finish : Fragmentation.SegmentedState MultiProtocolForwarding.TunnelForwardingState Header Byte}
    {actions : List (Option MultiProtocolForwarding.TunnelForwardingAction)}
    (origin : Requirements.MultiProtocolRedOrigin redSources start.logical)
    (run : (Fragmentation.segmented (DeviceDatapath.lts forwardingModel) encode).MTr start actions finish)
    (ready : finish.logical.datapathStage = .egressReady) (black : finish.logical.iface ∈ blackIfaces) :
    finish.logical.frame.body.protectionLayers = [2, 1] :=
  Requirements.fragmented_black_transmission_keeps_layers forwardingModel expectedEncapStack redSources blackIfaces encode
    forwarding_conditions sources_checked black_ifaces_checked origin run ready black

end TDN.Deployments.ProfileBaseline_DataPlane

namespace TDN.Deployments.DualStack_RedV6_GrayV6_BlackV6
open DataPlaneForwarding
set_option maxRecDepth 1000000

lemma outer_iface_shapes : ∀ iface ∈ ({} : IfaceData) :: ifaces,
    iface.stack.head? = some 2 → iface.stack = [2, 1] := by
  unfold ifaces
  native_decide
theorem actual_inner_encryption_precedes_outer {start finish : MultiProtocolForwarding.TunnelForwardingState}
    {actions : List MultiProtocolForwarding.TunnelForwardingAction} (origin : Requirements.MultiProtocolRedOrigin redSources start)
    (run : (DeviceDatapath.lts forwardingModel).MTr start actions finish)
    (ready : finish.datapathStage = .egressReady) (black : finish.iface ∈ blackIfaces) :
    MultiProtocolForwarding.OrderedEncryptions forwardingModel 1 2 start actions finish :=
  Requirements.multi_protocol_black_transmission_has_ordered_encryptions forwardingModel expectedEncapStack redSources blackIfaces
    forwarding_conditions sources_checked black_ifaces_checked
    (fun iface => outer_iface_shapes _ (iface_at_member_or_default ifaces iface))
    origin run ready black

theorem fragmented_transmission_has_both_layers {Header Byte : Type} [DecidableEq Header]
    (encode : MultiProtocolForwarding.TunnelForwardingState → Fragmentation.PayloadDatagram Header Byte)
    {start finish : Fragmentation.SegmentedState MultiProtocolForwarding.TunnelForwardingState Header Byte}
    {actions : List (Option MultiProtocolForwarding.TunnelForwardingAction)}
    (origin : Requirements.MultiProtocolRedOrigin redSources start.logical)
    (run : (Fragmentation.segmented (DeviceDatapath.lts forwardingModel) encode).MTr start actions finish)
    (ready : finish.logical.datapathStage = .egressReady) (black : finish.logical.iface ∈ blackIfaces) :
    finish.logical.frame.body.protectionLayers = [2, 1] :=
  Requirements.fragmented_black_transmission_keeps_layers forwardingModel expectedEncapStack redSources blackIfaces encode
    forwarding_conditions sources_checked black_ifaces_checked origin run ready black

end TDN.Deployments.DualStack_RedV6_GrayV6_BlackV6

namespace TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4
open DataPlaneForwarding
set_option maxRecDepth 1000000

lemma outer_iface_shapes : ∀ iface ∈ ({} : IfaceData) :: ifaces,
    iface.stack.head? = some 2 → iface.stack = [2, 1] := by
  unfold ifaces
  native_decide
theorem actual_inner_encryption_precedes_outer {start finish : MultiProtocolForwarding.TunnelForwardingState}
    {actions : List MultiProtocolForwarding.TunnelForwardingAction} (origin : Requirements.MultiProtocolRedOrigin redSources start)
    (run : (DeviceDatapath.lts forwardingModel).MTr start actions finish)
    (ready : finish.datapathStage = .egressReady) (black : finish.iface ∈ blackIfaces) :
    MultiProtocolForwarding.OrderedEncryptions forwardingModel 1 2 start actions finish :=
  Requirements.multi_protocol_black_transmission_has_ordered_encryptions forwardingModel expectedEncapStack redSources blackIfaces
    forwarding_conditions sources_checked black_ifaces_checked
    (fun iface => outer_iface_shapes _ (iface_at_member_or_default ifaces iface))
    origin run ready black

theorem fragmented_transmission_has_both_layers {Header Byte : Type} [DecidableEq Header]
    (encode : MultiProtocolForwarding.TunnelForwardingState → Fragmentation.PayloadDatagram Header Byte)
    {start finish : Fragmentation.SegmentedState MultiProtocolForwarding.TunnelForwardingState Header Byte}
    {actions : List (Option MultiProtocolForwarding.TunnelForwardingAction)}
    (origin : Requirements.MultiProtocolRedOrigin redSources start.logical)
    (run : (Fragmentation.segmented (DeviceDatapath.lts forwardingModel) encode).MTr start actions finish)
    (ready : finish.logical.datapathStage = .egressReady) (black : finish.logical.iface ∈ blackIfaces) :
    finish.logical.frame.body.protectionLayers = [2, 1] :=
  Requirements.fragmented_black_transmission_keeps_layers forwardingModel expectedEncapStack redSources blackIfaces encode
    forwarding_conditions sources_checked black_ifaces_checked origin run ready black

end TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4

namespace TDN.Deployments.DualStack_RedV4_GrayV4_BlackV6
open DataPlaneForwarding
set_option maxRecDepth 1000000

lemma outer_iface_shapes : ∀ iface ∈ ({} : IfaceData) :: ifaces,
    iface.stack.head? = some 2 → iface.stack = [2, 1] := by
  unfold ifaces
  native_decide
theorem actual_inner_encryption_precedes_outer {start finish : MultiProtocolForwarding.TunnelForwardingState}
    {actions : List MultiProtocolForwarding.TunnelForwardingAction} (origin : Requirements.MultiProtocolRedOrigin redSources start)
    (run : (DeviceDatapath.lts forwardingModel).MTr start actions finish)
    (ready : finish.datapathStage = .egressReady) (black : finish.iface ∈ blackIfaces) :
    MultiProtocolForwarding.OrderedEncryptions forwardingModel 1 2 start actions finish :=
  Requirements.multi_protocol_black_transmission_has_ordered_encryptions forwardingModel expectedEncapStack redSources blackIfaces
    forwarding_conditions sources_checked black_ifaces_checked
    (fun iface => outer_iface_shapes _ (iface_at_member_or_default ifaces iface))
    origin run ready black

theorem fragmented_transmission_has_both_layers {Header Byte : Type} [DecidableEq Header]
    (encode : MultiProtocolForwarding.TunnelForwardingState → Fragmentation.PayloadDatagram Header Byte)
    {start finish : Fragmentation.SegmentedState MultiProtocolForwarding.TunnelForwardingState Header Byte}
    {actions : List (Option MultiProtocolForwarding.TunnelForwardingAction)}
    (origin : Requirements.MultiProtocolRedOrigin redSources start.logical)
    (run : (Fragmentation.segmented (DeviceDatapath.lts forwardingModel) encode).MTr start actions finish)
    (ready : finish.logical.datapathStage = .egressReady) (black : finish.logical.iface ∈ blackIfaces) :
    finish.logical.frame.body.protectionLayers = [2, 1] :=
  Requirements.fragmented_black_transmission_keeps_layers forwardingModel expectedEncapStack redSources blackIfaces encode
    forwarding_conditions sources_checked black_ifaces_checked origin run ready black

end TDN.Deployments.DualStack_RedV4_GrayV4_BlackV6

namespace TDN.Deployments.DualStack_RedV4_GrayV6_BlackV4
open DataPlaneForwarding
set_option maxRecDepth 1000000

lemma outer_iface_shapes : ∀ iface ∈ ({} : IfaceData) :: ifaces,
    iface.stack.head? = some 2 → iface.stack = [2, 1] := by
  unfold ifaces
  native_decide
theorem actual_inner_encryption_precedes_outer {start finish : MultiProtocolForwarding.TunnelForwardingState}
    {actions : List MultiProtocolForwarding.TunnelForwardingAction} (origin : Requirements.MultiProtocolRedOrigin redSources start)
    (run : (DeviceDatapath.lts forwardingModel).MTr start actions finish)
    (ready : finish.datapathStage = .egressReady) (black : finish.iface ∈ blackIfaces) :
    MultiProtocolForwarding.OrderedEncryptions forwardingModel 1 2 start actions finish :=
  Requirements.multi_protocol_black_transmission_has_ordered_encryptions forwardingModel expectedEncapStack redSources blackIfaces
    forwarding_conditions sources_checked black_ifaces_checked
    (fun iface => outer_iface_shapes _ (iface_at_member_or_default ifaces iface))
    origin run ready black

theorem fragmented_transmission_has_both_layers {Header Byte : Type} [DecidableEq Header]
    (encode : MultiProtocolForwarding.TunnelForwardingState → Fragmentation.PayloadDatagram Header Byte)
    {start finish : Fragmentation.SegmentedState MultiProtocolForwarding.TunnelForwardingState Header Byte}
    {actions : List (Option MultiProtocolForwarding.TunnelForwardingAction)}
    (origin : Requirements.MultiProtocolRedOrigin redSources start.logical)
    (run : (Fragmentation.segmented (DeviceDatapath.lts forwardingModel) encode).MTr start actions finish)
    (ready : finish.logical.datapathStage = .egressReady) (black : finish.logical.iface ∈ blackIfaces) :
    finish.logical.frame.body.protectionLayers = [2, 1] :=
  Requirements.fragmented_black_transmission_keeps_layers forwardingModel expectedEncapStack redSources blackIfaces encode
    forwarding_conditions sources_checked black_ifaces_checked origin run ready black

end TDN.Deployments.DualStack_RedV4_GrayV6_BlackV4

namespace TDN.Deployments.DualStack_RedV4_GrayV6_BlackV6
open DataPlaneForwarding
set_option maxRecDepth 1000000

lemma outer_iface_shapes : ∀ iface ∈ ({} : IfaceData) :: ifaces,
    iface.stack.head? = some 2 → iface.stack = [2, 1] := by
  unfold ifaces
  native_decide
theorem actual_inner_encryption_precedes_outer {start finish : MultiProtocolForwarding.TunnelForwardingState}
    {actions : List MultiProtocolForwarding.TunnelForwardingAction} (origin : Requirements.MultiProtocolRedOrigin redSources start)
    (run : (DeviceDatapath.lts forwardingModel).MTr start actions finish)
    (ready : finish.datapathStage = .egressReady) (black : finish.iface ∈ blackIfaces) :
    MultiProtocolForwarding.OrderedEncryptions forwardingModel 1 2 start actions finish :=
  Requirements.multi_protocol_black_transmission_has_ordered_encryptions forwardingModel expectedEncapStack redSources blackIfaces
    forwarding_conditions sources_checked black_ifaces_checked
    (fun iface => outer_iface_shapes _ (iface_at_member_or_default ifaces iface))
    origin run ready black

theorem fragmented_transmission_has_both_layers {Header Byte : Type} [DecidableEq Header]
    (encode : MultiProtocolForwarding.TunnelForwardingState → Fragmentation.PayloadDatagram Header Byte)
    {start finish : Fragmentation.SegmentedState MultiProtocolForwarding.TunnelForwardingState Header Byte}
    {actions : List (Option MultiProtocolForwarding.TunnelForwardingAction)}
    (origin : Requirements.MultiProtocolRedOrigin redSources start.logical)
    (run : (Fragmentation.segmented (DeviceDatapath.lts forwardingModel) encode).MTr start actions finish)
    (ready : finish.logical.datapathStage = .egressReady) (black : finish.logical.iface ∈ blackIfaces) :
    finish.logical.frame.body.protectionLayers = [2, 1] :=
  Requirements.fragmented_black_transmission_keeps_layers forwardingModel expectedEncapStack redSources blackIfaces encode
    forwarding_conditions sources_checked black_ifaces_checked origin run ready black

end TDN.Deployments.DualStack_RedV4_GrayV6_BlackV6

namespace TDN.Deployments.DualStack_RedV6_GrayV4_BlackV4
open DataPlaneForwarding
set_option maxRecDepth 1000000

lemma outer_iface_shapes : ∀ iface ∈ ({} : IfaceData) :: ifaces,
    iface.stack.head? = some 2 → iface.stack = [2, 1] := by
  unfold ifaces
  native_decide
theorem actual_inner_encryption_precedes_outer {start finish : MultiProtocolForwarding.TunnelForwardingState}
    {actions : List MultiProtocolForwarding.TunnelForwardingAction} (origin : Requirements.MultiProtocolRedOrigin redSources start)
    (run : (DeviceDatapath.lts forwardingModel).MTr start actions finish)
    (ready : finish.datapathStage = .egressReady) (black : finish.iface ∈ blackIfaces) :
    MultiProtocolForwarding.OrderedEncryptions forwardingModel 1 2 start actions finish :=
  Requirements.multi_protocol_black_transmission_has_ordered_encryptions forwardingModel expectedEncapStack redSources blackIfaces
    forwarding_conditions sources_checked black_ifaces_checked
    (fun iface => outer_iface_shapes _ (iface_at_member_or_default ifaces iface))
    origin run ready black

theorem fragmented_transmission_has_both_layers {Header Byte : Type} [DecidableEq Header]
    (encode : MultiProtocolForwarding.TunnelForwardingState → Fragmentation.PayloadDatagram Header Byte)
    {start finish : Fragmentation.SegmentedState MultiProtocolForwarding.TunnelForwardingState Header Byte}
    {actions : List (Option MultiProtocolForwarding.TunnelForwardingAction)}
    (origin : Requirements.MultiProtocolRedOrigin redSources start.logical)
    (run : (Fragmentation.segmented (DeviceDatapath.lts forwardingModel) encode).MTr start actions finish)
    (ready : finish.logical.datapathStage = .egressReady) (black : finish.logical.iface ∈ blackIfaces) :
    finish.logical.frame.body.protectionLayers = [2, 1] :=
  Requirements.fragmented_black_transmission_keeps_layers forwardingModel expectedEncapStack redSources blackIfaces encode
    forwarding_conditions sources_checked black_ifaces_checked origin run ready black

end TDN.Deployments.DualStack_RedV6_GrayV4_BlackV4

namespace TDN.Deployments.DualStack_RedV6_GrayV4_BlackV6
open DataPlaneForwarding
set_option maxRecDepth 1000000

lemma outer_iface_shapes : ∀ iface ∈ ({} : IfaceData) :: ifaces,
    iface.stack.head? = some 2 → iface.stack = [2, 1] := by
  unfold ifaces
  native_decide
theorem actual_inner_encryption_precedes_outer {start finish : MultiProtocolForwarding.TunnelForwardingState}
    {actions : List MultiProtocolForwarding.TunnelForwardingAction} (origin : Requirements.MultiProtocolRedOrigin redSources start)
    (run : (DeviceDatapath.lts forwardingModel).MTr start actions finish)
    (ready : finish.datapathStage = .egressReady) (black : finish.iface ∈ blackIfaces) :
    MultiProtocolForwarding.OrderedEncryptions forwardingModel 1 2 start actions finish :=
  Requirements.multi_protocol_black_transmission_has_ordered_encryptions forwardingModel expectedEncapStack redSources blackIfaces
    forwarding_conditions sources_checked black_ifaces_checked
    (fun iface => outer_iface_shapes _ (iface_at_member_or_default ifaces iface))
    origin run ready black

theorem fragmented_transmission_has_both_layers {Header Byte : Type} [DecidableEq Header]
    (encode : MultiProtocolForwarding.TunnelForwardingState → Fragmentation.PayloadDatagram Header Byte)
    {start finish : Fragmentation.SegmentedState MultiProtocolForwarding.TunnelForwardingState Header Byte}
    {actions : List (Option MultiProtocolForwarding.TunnelForwardingAction)}
    (origin : Requirements.MultiProtocolRedOrigin redSources start.logical)
    (run : (Fragmentation.segmented (DeviceDatapath.lts forwardingModel) encode).MTr start actions finish)
    (ready : finish.logical.datapathStage = .egressReady) (black : finish.logical.iface ∈ blackIfaces) :
    finish.logical.frame.body.protectionLayers = [2, 1] :=
  Requirements.fragmented_black_transmission_keeps_layers forwardingModel expectedEncapStack redSources blackIfaces encode
    forwarding_conditions sources_checked black_ifaces_checked origin run ready black

end TDN.Deployments.DualStack_RedV6_GrayV4_BlackV6

namespace TDN.Deployments.DualStack_RedV6_GrayV6_BlackV4
open DataPlaneForwarding
set_option maxRecDepth 1000000

lemma outer_iface_shapes : ∀ iface ∈ ({} : IfaceData) :: ifaces,
    iface.stack.head? = some 2 → iface.stack = [2, 1] := by
  unfold ifaces
  native_decide
theorem actual_inner_encryption_precedes_outer {start finish : MultiProtocolForwarding.TunnelForwardingState}
    {actions : List MultiProtocolForwarding.TunnelForwardingAction} (origin : Requirements.MultiProtocolRedOrigin redSources start)
    (run : (DeviceDatapath.lts forwardingModel).MTr start actions finish)
    (ready : finish.datapathStage = .egressReady) (black : finish.iface ∈ blackIfaces) :
    MultiProtocolForwarding.OrderedEncryptions forwardingModel 1 2 start actions finish :=
  Requirements.multi_protocol_black_transmission_has_ordered_encryptions forwardingModel expectedEncapStack redSources blackIfaces
    forwarding_conditions sources_checked black_ifaces_checked
    (fun iface => outer_iface_shapes _ (iface_at_member_or_default ifaces iface))
    origin run ready black

theorem fragmented_transmission_has_both_layers {Header Byte : Type} [DecidableEq Header]
    (encode : MultiProtocolForwarding.TunnelForwardingState → Fragmentation.PayloadDatagram Header Byte)
    {start finish : Fragmentation.SegmentedState MultiProtocolForwarding.TunnelForwardingState Header Byte}
    {actions : List (Option MultiProtocolForwarding.TunnelForwardingAction)}
    (origin : Requirements.MultiProtocolRedOrigin redSources start.logical)
    (run : (Fragmentation.segmented (DeviceDatapath.lts forwardingModel) encode).MTr start actions finish)
    (ready : finish.logical.datapathStage = .egressReady) (black : finish.logical.iface ∈ blackIfaces) :
    finish.logical.frame.body.protectionLayers = [2, 1] :=
  Requirements.fragmented_black_transmission_keeps_layers forwardingModel expectedEncapStack redSources blackIfaces encode
    forwarding_conditions sources_checked black_ifaces_checked origin run ready black

end TDN.Deployments.DualStack_RedV6_GrayV6_BlackV4
