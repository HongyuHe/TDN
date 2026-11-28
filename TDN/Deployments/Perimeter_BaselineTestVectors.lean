import TDN.Deployments.DeviceCheckDefaults
import TDN.Deployments.Perimeter_BaselineData
import TDN.Deployments.Perimeter_ForwardingTestVectors

set_option synthInstance.maxSize 16384

namespace TDN.Deployments.Perimeter_Baseline
open Compliance Requirements Requirements.Msc OuterToGray_DeviceModel Perimeter_DeviceModel Perimeter_ForwardingTestVectors

set_option maxRecDepth 1000000

load_network_records redHTTP : ForwardCase from "../../data/evidence/continuation/BoundaryApplicationBaseline.json" ["redHTTP"]
load_network_records redWrongPort : ForwardCase from "../../data/evidence/continuation/BoundaryApplicationBaseline.json" ["redWrongPort"]
load_network_records firewallInside : ForwardCase from "../../data/evidence/continuation/BoundaryApplicationBaseline.json" ["firewallInside"]
load_network_records firewallOutsideOutput : ForwardCase from "../../data/evidence/continuation/BoundaryApplicationBaseline.json" ["firewallOutsideOutput"]
load_network_records firewallOutsideInput : ForwardCase from "../../data/evidence/continuation/BoundaryApplicationBaseline.json" ["firewallOutsideInput"]
load_network_records firewallWrongSource : ForwardCase from "../../data/evidence/continuation/BoundaryApplicationBaseline.json" ["firewallWrongSource"]

lemma local_hook_checks (base : MscNetwork) :
    ForwardHookChecks redHTTP records (deployment base) .inbound ∧
      ForwardHookChecks redWrongPort records (deployment base) .inbound ∧
      ForwardHookChecks firewallInside records (deployment base) .inbound ∧
      ForwardHookChecks firewallOutsideOutput records (deployment base) .outbound ∧
      ForwardHookChecks firewallOutsideInput records (deployment base) .inbound ∧
      ForwardHookChecks firewallWrongSource records (deployment base) .inbound := by
  close_check_with emptyDeploymentForChecks; native_decide

lemma red_http_ordered_allowance (base : MscNetwork) :
    ∀ policy ∈ (deployment base).policies, policy.interface = redHTTP.interface.id →
      policy.direction = .inbound → policy.hook = .forward →
        Filter.evaluate (policy.rules.map PacketPolicy.PacketAclRule.toFilter)
          policy.defaultVerdict (redHTTP.packet records) = .allow := by
  close_check_with emptyDeploymentForChecks; native_decide

lemma firewall_inside_ordered_allowance (base : MscNetwork) :
    ∀ policy ∈ (deployment base).policies, policy.interface = firewallInside.interface.id →
      policy.direction = .inbound → policy.hook = .forward →
        Filter.evaluate (policy.rules.map PacketPolicy.PacketAclRule.toFilter)
          policy.defaultVerdict (firewallInside.packet records) = .allow := by
  close_check_with emptyDeploymentForChecks; native_decide

lemma firewall_outside_output_ordered_allowance (base : MscNetwork) :
    ∀ policy ∈ (deployment base).policies, policy.interface = firewallOutsideOutput.interface.id →
      policy.direction = .outbound → policy.hook = .forward →
        Filter.evaluate (policy.rules.map PacketPolicy.PacketAclRule.toFilter)
          policy.defaultVerdict (firewallOutsideOutput.packet records) = .allow := by
  close_check_with emptyDeploymentForChecks; native_decide

lemma firewall_outside_input_ordered_allowance (base : MscNetwork) :
    ∀ policy ∈ (deployment base).policies, policy.interface = firewallOutsideInput.interface.id →
      policy.direction = .inbound → policy.hook = .forward →
        Filter.evaluate (policy.rules.map PacketPolicy.PacketAclRule.toFilter)
          policy.defaultVerdict (firewallOutsideInput.packet records) = .allow := by
  close_check_with emptyDeploymentForChecks; native_decide

lemma red_wrong_port_ordered_denial (base : MscNetwork) :
    ∀ policy ∈ (deployment base).policies, policy.interface = redWrongPort.interface.id →
      policy.direction = .inbound → policy.hook = .forward →
        Filter.evaluate (policy.rules.map PacketPolicy.PacketAclRule.toFilter)
          policy.defaultVerdict (redWrongPort.packet records) = .deny := by
  close_check_with emptyDeploymentForChecks; native_decide

lemma firewall_wrong_source_ordered_denial (base : MscNetwork) :
    ∀ policy ∈ (deployment base).policies, policy.interface = firewallWrongSource.interface.id →
      policy.direction = .inbound → policy.hook = .forward →
        Filter.evaluate (policy.rules.map PacketPolicy.PacketAclRule.toFilter)
          policy.defaultVerdict (firewallWrongSource.packet records) = .deny := by
  close_check_with emptyDeploymentForChecks; native_decide

end TDN.Deployments.Perimeter_Baseline
