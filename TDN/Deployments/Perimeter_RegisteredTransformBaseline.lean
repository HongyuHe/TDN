import TDN.Models.Datapath.TraceReplay
import TDN.Deployments.DeviceCheckDefaults
import TDN.Import.CompiledDecide
import TDN.Deployments.Perimeter_EncapsulationTestVectors
import TDN.Deployments.Perimeter_BaselineData

set_option synthInstance.maxSize 16384

namespace TDN.Deployments.Perimeter_RegisteredTransformBaseline
open Compliance Requirements Requirements.Msc OuterToGray_DeviceModel Perimeter_EncapsulationTestVectors

set_option maxRecDepth 1000000

load_network_records inner : ProtectedForwardCase from "../../data/evidence/continuation/Perimeter_RegisteredTransformBaseline.json" ["inner"]
load_network_records outer : ProtectedForwardCase from "../../data/evidence/continuation/Perimeter_RegisteredTransformBaseline.json" ["outer"]

lemma interface_ids_unique : InterfaceIDsUnique Perimeter_Baseline.records.interfaces := by
  native_decide

lemma outer_checks (base : MscNetwork) : outer.Checks Perimeter_Baseline.records (Perimeter_Baseline.deployment base) := by
  close_check_with emptyDeploymentForChecks; native_decide

theorem device_inner_http_reaches_protected_gray_egress :
    (DeviceDatapath.lts Perimeter_Baseline.records.configuration).MTr inner.forward.entry
      [.receive, .route, .forwardFilter, .encryptIPsec, .route]
      (inner.egressReady Perimeter_Baseline.records) := by
  exact RecordedPath.execution_of_check
    (net := DeviceDatapath.lts Perimeter_Baseline.records.configuration)
    (path := [(.receive, inner.forward.entered),
      (.route, inner.forward.routed Perimeter_Baseline.records),
      (.forwardFilter, inner.filtered Perimeter_Baseline.records),
      (.encryptIPsec, inner.encrypted Perimeter_Baseline.records),
      (.route, inner.egressReady Perimeter_Baseline.records)]) (by native_decide)

lemma inner_wire_has_no_link_encoding :
    Perimeter_Baseline.records.configuration.linkEncoding
      (inner.egressReady Perimeter_Baseline.records).iface
      (inner.egressReady Perimeter_Baseline.records).frame = none := by
  native_decide

lemma inner_wire_is_rejected :
    ¬ DeviceDatapath.Step Perimeter_Baseline.records.configuration
      (inner.egressReady Perimeter_Baseline.records) .linkTransmit
      (inner.wired Perimeter_Baseline.records) := by
  native_decide

theorem device_outer_esp_reaches_protected_black_wire (base : MscNetwork) :
    (Perimeter_Baseline.deployment base).DeviceBoundaryAccepts outer.forward.interface.id .outbound
      ((Perimeter_Baseline.deployment base).Observe (outer.packet Perimeter_Baseline.records)) :=
  (checked_case_reaches_configured_wire_header outer Perimeter_Baseline.records (Perimeter_Baseline.deployment base) rfl rfl rfl
    interface_ids_unique (outer_checks base)).2.2.2.2

end TDN.Deployments.Perimeter_RegisteredTransformBaseline
