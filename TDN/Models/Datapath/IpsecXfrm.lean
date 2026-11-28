import TDN.Models.IpForwardingTables

namespace TDN.DataPlaneForwarding

instance (sa : InstalledSa) (policy : IpsecPolicy) : Decidable (saMatchesPolicy sa policy) := by
  unfold saMatchesPolicy
  infer_instance

@[simp] abbrev DataPlaneModel.canBypassIpsec (tables : DataPlaneModel) (iface : Nat)
    (header : PacketPolicy.Packet) : Prop :=
  lookupSpdPolicies (tables.egressPolicies iface) header = []

end TDN.DataPlaneForwarding

namespace TDN.IpsecXfrm
open DataPlaneForwarding

def associations (policies : List IpsecPolicy) (installed : List InstalledSa) :
    List (IpsecPolicy × InstalledSa) :=
  policies.flatMap fun policy =>
    (installed.filter fun sa => decide (saMatchesPolicy sa policy)).map (policy, ·)

@[simp] theorem mem_associations {policies : List IpsecPolicy} {installed : List InstalledSa}
    {policy : IpsecPolicy} {sa : InstalledSa} :
    (policy, sa) ∈ associations policies installed ↔
    policy ∈ policies ∧ sa ∈ installed ∧ saMatchesPolicy sa policy := by
  simp [associations]

def outbound (tables : DataPlaneModel) (iface : Nat) (header : PacketPolicy.Packet) :
    List (IpsecPolicy × InstalledSa) :=
  associations (lookupSpdPolicies (tables.egressPolicies iface) header) (tables.egressSAs iface)

def inbound (tables : DataPlaneModel) (iface : Nat) (header : PacketPolicy.Packet) :
    List (IpsecPolicy × InstalledSa) :=
  associations ((tables.ingressPolicies iface).filter (·.matches header)) (tables.ingressSAs iface)

@[simp] theorem mem_outbound {tables : DataPlaneModel} {iface : Nat} {header : PacketPolicy.Packet}
    {policy : IpsecPolicy} {sa : InstalledSa} :
    (policy, sa) ∈ outbound tables iface header ↔
    policy ∈ lookupSpdPolicies (tables.egressPolicies iface) header ∧ sa ∈ tables.egressSAs iface ∧
    saMatchesPolicy sa policy := mem_associations

@[simp] theorem mem_inbound {tables : DataPlaneModel} {iface : Nat} {header : PacketPolicy.Packet}
    {policy : IpsecPolicy} {sa : InstalledSa} :
    (policy, sa) ∈ inbound tables iface header ↔
    policy ∈ tables.ingressPolicies iface ∧ sa ∈ tables.ingressSAs iface ∧
    saMatchesPolicy sa policy ∧ policy.matches header = true := by
  simp [inbound, and_comm, and_left_comm, and_assoc]

end TDN.IpsecXfrm
