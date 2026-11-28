import TDN.Requirements.SharedEnterpriseGraySpec

namespace TDN.Requirements.Msc
open Compliance

inductive CompanionCP where
  | mobileAccess | campusWLAN
  deriving DecidableEq

structure CompanionFirewall where
  package : CompanionCP
  innerFirewall : String
  innerEndpoints : List String
  redNetworks : List String
  externalInterfaces : List String
  internalInterfaces : List String
  sourceFilterRecommendationSelected : Bool

def CompanionFirewall.AttachmentPaths (configuration : CompanionFirewall)
    (net : MscNetwork) : Prop :=
  net.RedAttachmentsWellFormed ∧
  (∀ network ∈ configuration.redNetworks,
    (∃ red ∈ net.networks, red.id = network ∧
      ∃ endpoint ∈ configuration.innerEndpoints, endpoint ∈ red.innerComponents) ∧
    ∃ target, net.RedAttachmentDevice network target) ∧
  (∀ endpoint ∈ configuration.innerEndpoints,
    ∃ red ∈ net.networks, red.id ∈ configuration.redNetworks ∧ endpoint ∈ red.innerComponents) ∧
  (∀ endpoint ∈ configuration.innerEndpoints, ∀ red ∈ net.networks,
    red.id ∈ configuration.redNetworks → endpoint ∈ red.innerComponents →
    ∀ target, net.RedAttachmentDevice red.id target →
      Relation.ReflTransGen net.DeviceAdjacent endpoint target) ∧
  (∀ endpoint ∈ configuration.innerEndpoints, ∀ network ∈ configuration.redNetworks,
    ∀ target, net.RedAttachmentDevice network target →
    ¬ Waypointing.ReachableWithoutWaypoint net.DeviceAdjacent (fun node => node = configuration.innerFirewall)
        endpoint target)

def CompanionFirewall.Bound (configuration : CompanionFirewall) (net : MscNetwork) : Prop :=
  configuration.innerEndpoints ≠ [] ∧ configuration.redNetworks ≠ [] ∧
  configuration.externalInterfaces ≠ [] ∧ configuration.internalInterfaces ≠ [] ∧
  net.IsDevice configuration.innerFirewall .innerFirewall ∧
  (∀ endpoint ∈ configuration.innerEndpoints,
    net.IsLayer endpoint .inner) ∧
  (∀ network ∈ configuration.redNetworks,
    ∃ red ∈ net.networks, red.id = network) ∧
  (∀ interface ∈ net.interfaces, interface.device = configuration.innerFirewall →
    interface.id ∈ configuration.externalInterfaces ++ configuration.internalInterfaces) ∧
  (∀ id ∈ configuration.externalInterfaces, ∃ interface ∈ net.interfaces,
    interface.id = id ∧ interface.device = configuration.innerFirewall ∧ interface.zone = .red) ∧
  (∀ id ∈ configuration.internalInterfaces, ∃ interface ∈ net.interfaces,
    interface.id = id ∧ interface.device = configuration.innerFirewall ∧ interface.zone = .red) ∧
  configuration.AttachmentPaths net

def CompanionFirewall.ACL (configuration : CompanionFirewall) (net : MscNetwork) : Prop :=
  ∀ interface ∈ net.interfaces, interface.id ∈ configuration.externalInterfaces →
    net.PolicyCoverage interface ∧
    ∀ direction traffic, net.PermitsOnInterface interface.id direction traffic →
      (direction = .inbound →
        ∃ endpoint ∈ configuration.innerEndpoints, traffic.sourceDevice = some endpoint) ∧
      (direction = .outbound →
        ∃ endpoint ∈ configuration.innerEndpoints, traffic.destinationDevice = some endpoint)

def CompanionFirewall.Eligibility (configuration : CompanionFirewall)
    (net : MscNetwork) (records : TechnicalDutyRecords) : Prop :=
  ∀ firewall ∈ records.components, firewall.component = configuration.innerFirewall →
    records.external.Confirms
      (match configuration.package with
      | .mobileAccess => .companionMAFirewallEligibility
      | .campusWLAN => .companionWLANFirewallEligibility)
      (.product firewall.component firewall.product firewall.version .innerFirewall) ∧
    records.external.Confirms .companionFirewallPhysicalSeparation
      (.component configuration.innerFirewall) ∧
    ∀ other ∈ net.devices,
      other.id ≠ configuration.innerFirewall →
      (other.layer.isSome = true ∨ other.kind ∈ [.grayFirewall, .outerFirewall]) →
      ∀ component ∈ records.components, component.component = other.id →
        firewall.physicalDevice ≠ component.physicalDevice

def CompanionFirewall.GeneralSharedConfiguration (configuration : CompanionFirewall)
    (records : TechnicalDutyRecords) (net : MscNetwork) : Prop :=
  ∀ record ∈ records.components, record.component = configuration.innerFirewall →
    DefaultAndDNSConfiguration record ∧
      TimeConfigurationForClient records.time net
        ⟨configuration.innerFirewall, .companionFirewall⟩ .red

def CompanionFirewall.Requirements (configuration : CompanionFirewall)
    (net : MscNetwork) (records : TechnicalDutyRecords) : Prop :=
  configuration.Bound net ∧ configuration.ACL net ∧
  configuration.Eligibility net records ∧ configuration.GeneralSharedConfiguration records net ∧
  ∃ firewall ∈ net.devices, firewall.kind = .grayFirewall

end TDN.Requirements.Msc
