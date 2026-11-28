import TDN.Models.MultiProtocolBoundaryDecryption
import TDN.Models.TableDrivenMultiProtocolDataPlane

namespace TDN.MultiProtocolForwarding
open LayeredFrame

def ignoresTracking : PacketPolicy.MatchCondition → Bool
  | .connectionStates _ | .l3PacketBytesRange _ _ | .ethernetHeaderBytes _ | .ipsecUDPFraming | .ipsecUDPFramingWithOptions | .ipsecUDPReplyFramingWithOptions => false
  | _ => true

lemma atom_holds_ignores_tracking (atom : PacketPolicy.MatchCondition) (packet : PacketPolicy.Packet)
    (tracking : String) (l3PacketBytes : Option Nat) (independent : ignoresTracking atom = true) :
    atom.matchesPacket { packet with connectionState := tracking, l3PacketBytes := l3PacketBytes } ↔ atom.matchesPacket packet := by
  cases atom <;> simp_all only [ignoresTracking, Bool.false_eq_true, PacketPolicy.MatchCondition.matchesPacket, PacketPolicy.Packet.MKAFraming]

def l2TunnelRecordPacket (device : DataPlaneForwarding.DeviceData) (entry : DataPlaneForwarding.IfaceData)
    (tracking : String) (l3PacketBytes : Option Nat) (iface : L2TunnelIface) : PacketPolicy.Packet :=
  { l2TunnelReceiveHeader iface with
    ingress := entry.name, egress := entry.name,
    matchedInboundPolicyIds := [],
    matchedOutboundPolicyIds := (DataPlaneForwarding.lookupSpdPolicies device.egressPolicies
      (l2TunnelReceiveHeader iface)).map DataPlaneForwarding.IpsecPolicy.id,
    connectionState := tracking, l3PacketBytes := l3PacketBytes }

def TableDrivenL2TunnelInputChecks (devices : List DataPlaneForwarding.DeviceData)
    (ifaces : List DataPlaneForwarding.IfaceData) (l2Tunnels : List L2TunnelIface) (tag : Nat) : Prop :=
  ∀ l2Tunnel ∈ l2Tunnels, ∀ entry ∈ ({} : DataPlaneForwarding.IfaceData) :: ifaces,
    entry.owner = (DataPlaneForwarding.ifaceAt ifaces l2Tunnel.routingIface).owner →
    tag ∈ entry.stack →
    tag ∈ (DataPlaneForwarding.ifaceAt ifaces l2Tunnel.virtualIface).stack ∨
    ((DataPlaneForwarding.deviceAt devices entry.owner).inputDefaultPolicy = .deny ∧
      ∀ rule ∈ (DataPlaneForwarding.deviceAt devices entry.owner).inputRules,
        rule.verdict = .allow → ∃ atom ∈ rule.matchConditions, ignoresTracking atom = true ∧
          ¬ atom.matchesPacket (l2TunnelRecordPacket (DataPlaneForwarding.deviceAt devices entry.owner)
            entry "" none l2Tunnel))

instance (devices : List DataPlaneForwarding.DeviceData) (ifaces : List DataPlaneForwarding.IfaceData)
    (l2Tunnels : List L2TunnelIface) (tag : Nat) :
    Decidable (TableDrivenL2TunnelInputChecks devices ifaces l2Tunnels tag) := by
  unfold TableDrivenL2TunnelInputChecks
  infer_instance

theorem table_driven_l2_tunnel_input_checks_sound (devices : List DataPlaneForwarding.DeviceData)
    (ifaces : List DataPlaneForwarding.IfaceData) (routes : List DataPlaneForwarding.FibRoute)
    (links bridges : List (Nat × Nat)) (macsecPorts : List MacsecSecY) (l2Tunnels : List L2TunnelIface)
    (tag : Nat) (checked : TableDrivenL2TunnelInputChecks devices ifaces l2Tunnels tag) :
    L2TunnelInputCheck (dataPlaneModelFromRecords devices ifaces routes links bridges macsecPorts l2Tunnels)
      (DataPlaneForwarding.expectedEncapStackFromRecords ifaces) tag := by
  intro l2Tunnel configured entry tracking l3PacketBytes owner outside accepted
  rcases checked l2Tunnel configured (DataPlaneForwarding.ifaceAt ifaces entry)
      (DataPlaneForwarding.iface_at_member_or_default ifaces entry) owner outside with inside | ⟨fallback, rules⟩
  · exact inside
  · change PacketPolicy.AclAllows (DataPlaneForwarding.deviceAt devices (DataPlaneForwarding.ifaceAt ifaces entry).owner).inputRules
      (DataPlaneForwarding.deviceAt devices (DataPlaneForwarding.ifaceAt ifaces entry).owner).inputDefaultPolicy
      (l2TunnelRecordPacket (DataPlaneForwarding.deviceAt devices (DataPlaneForwarding.ifaceAt ifaces entry).owner)
        (DataPlaneForwarding.ifaceAt ifaces entry) tracking l3PacketBytes l2Tunnel) at accepted
    rw [fallback] at accepted
    obtain ⟨filtered, member, matched, allow⟩ := Filter.allowed_has_matching_allow _ _ accepted
    obtain ⟨rule, inRules, rfl⟩ := List.mem_map.mp member
    obtain ⟨atom, atomMember, independent, rejected⟩ := rules rule inRules allow
    have holds := PacketPolicy.matching_condition matched atomMember
    exact False.elim (rejected ((atom_holds_ignores_tracking atom
      (l2TunnelRecordPacket (DataPlaneForwarding.deviceAt devices (DataPlaneForwarding.ifaceAt ifaces entry).owner)
        (DataPlaneForwarding.ifaceAt ifaces entry) "" none l2Tunnel) tracking l3PacketBytes independent).mp holds))

end TDN.MultiProtocolForwarding
