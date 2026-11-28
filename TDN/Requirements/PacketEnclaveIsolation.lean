import TDN.Models.IpEnclaveForwarding
import TDN.Requirements.MultiProtocolPacketDefinitions
import TDN.Models.TableDrivenEnclaveChecks

namespace TDN.Requirements

def enclave_delivery_on_ipsec_network (tables : DataPlaneForwarding.DataPlaneModel) (sources : List Nat) : Prop :=
  ∀ start finish actions source recipient, MultiProtocolRedOrigin sources start →
    tables.ifaceSecurityDomain start.iface = some source →
    MultiProtocolForwarding.ForwardsAlongTrace (MultiProtocolForwarding.ipsecOnly tables) start actions finish →
    finish.datapathStage = .delivered → tables.ifaceSecurityDomain finish.iface = some recipient → source = recipient

structure EnclaveInterfaceChecks (tables : DataPlaneForwarding.DataPlaneModel) (sources : List Nat) (domain : Nat) where
  stack : Nat → List Nat
  allowed : Nat → Prop
  steps : DataPlaneForwarding.LocalDomainConditions tables stack allowed
  starts : ∀ iface ∈ sources, tables.ifaceSecurityDomain iface = some domain →
    stack iface = [] ∧ tables.canOriginateTraffic iface ∧ allowed iface
  recipients : ∀ iface, allowed iface → tables.ifaceSecurityDomain iface = none ∨
    tables.ifaceSecurityDomain iface = some domain

theorem enclave_delivery_of_checked_interfaces {tables : DataPlaneForwarding.DataPlaneModel}
    {sources : List Nat} {domains : List Nat}
    (covered : ∀ iface ∈ sources, tables.ifaceSecurityDomain iface ∈ domains.map some)
    (checks : ∀ domain ∈ domains, Nonempty (EnclaveInterfaceChecks tables sources domain)) :
    enclave_delivery_on_ipsec_network tables sources := by
  intro start finish actions source recipient origin assigned run delivered received
  obtain ⟨member, entry, clear, initial⟩ := origin
  have domainMember : source ∈ domains := by
    simpa [assigned] using covered start.iface member
  obtain ⟨check⟩ := checks source domainMember
  have permitted := MultiProtocolForwarding.ipsec_delivery_stays_in_enclave tables check.stack check.allowed
    check.steps run initial entry clear (check.starts _ member assigned) delivered
  rcases check.recipients _ permitted with absent | same
  · simp [received] at absent
  · exact Option.some.inj (same.symm.trans received)

lemma equal_domains_have_equal_full_labels {Label : Type} (fullLabel : Nat → Label)
    {source destination : Nat} (same : source = destination) :
    fullLabel source = fullLabel destination :=
  congrArg fullLabel same

end TDN.Requirements
