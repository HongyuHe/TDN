import TDN.Requirements.MscRequirements

namespace TDN.Requirements.Msc
open Compliance

def associatedIPTunnelView (tunnel : Tunnel) : Tunnel :=
  if tunnel.protocol = .ipsec then { tunnel with hasAssociatedIPTunnel := true } else tunnel

def deploymentWithAssociatedIPTunnels (net : MscNetwork) : MscNetwork :=
  { net with architecture.tunnels := net.tunnels.map associatedIPTunnelView }

@[simp] lemma associated_ip_tunnel_view_id (tunnel : Tunnel) :
    (associatedIPTunnelView tunnel).id = tunnel.id := by
  unfold associatedIPTunnelView
  split <;> rfl

@[simp] lemma associated_ip_tunnel_view_mechanism (tunnel : Tunnel) :
    (associatedIPTunnelView tunnel).protocol = tunnel.protocol := by
  unfold associatedIPTunnelView
  split <;> rfl

@[simp] lemma associated_ip_tunnel_view_layer (tunnel : Tunnel) :
    (associatedIPTunnelView tunnel).layer = tunnel.layer := by
  unfold associatedIPTunnelView
  split <;> rfl

@[simp] lemma associated_ip_tunnel_view_sender (tunnel : Tunnel) :
    (associatedIPTunnelView tunnel).sender = tunnel.sender := by
  unfold associatedIPTunnelView
  split <;> rfl

@[simp] lemma associated_ip_tunnel_view_receiver (tunnel : Tunnel) :
    (associatedIPTunnelView tunnel).receiver = tunnel.receiver := by
  unfold associatedIPTunnelView
  split <;> rfl

@[simp] lemma associated_ip_tunnel_view_key_context (tunnel : Tunnel) :
    (associatedIPTunnelView tunnel).keyContext = tunnel.keyContext := by
  unfold associatedIPTunnelView
  split <;> rfl

lemma macsec_peers_preserved_by_ip_tunnel_view (net : MscNetwork)
    (peers : net.architecture.MacsecPeersRecorded) :
    (deploymentWithAssociatedIPTunnels net).architecture.MacsecPeersRecorded := by
  intro tunnel member mechanism
  obtain ⟨original, stored, rfl⟩ := List.mem_map.mp member
  simpa only [deploymentWithAssociatedIPTunnels, MscNetwork.processing, associated_ip_tunnel_view_id,
    associated_ip_tunnel_view_sender, associated_ip_tunnel_view_receiver] using
      peers original stored (by simpa only [associated_ip_tunnel_view_mechanism] using mechanism)

lemma well_formed_with_associated_ip_tunnels (net : MscNetwork) (wellFormed : net.WellFormed) :
    (deploymentWithAssociatedIPTunnels net).WellFormed := by
  obtain ⟨⟨innerRefs, tunnelRefs⟩, deviceIDs, interfaceIDs, tunnelIDs⟩ := wellFormed
  refine ⟨⟨innerRefs, ?_⟩, deviceIDs, interfaceIDs, ?_⟩
  · intro tunnel member
    obtain ⟨original, stored, rfl⟩ := List.mem_map.mp member
    simpa only [deploymentWithAssociatedIPTunnels, associated_ip_tunnel_view_sender, associated_ip_tunnel_view_receiver] using
      tunnelRefs original stored
  · intro first firstMember second secondMember same
    obtain ⟨originalFirst, storedFirst, rfl⟩ := List.mem_map.mp firstMember
    obtain ⟨originalSecond, storedSecond, rfl⟩ := List.mem_map.mp secondMember
    have identity := tunnelIDs originalFirst storedFirst originalSecond storedSecond
      (by simpa only [associated_ip_tunnel_view_id] using same)
    rw [identity]

theorem coverage_with_associated_ip_tunnels {S A : Type} (model : ForwardingModel S A)
    (net : MscNetwork) (covered : model.AlignWith net) :
    model.AlignWith (deploymentWithAssociatedIPTunnels net) := by
  refine ⟨covered.snapshot,
    ⟨macsec_peers_preserved_by_ip_tunnel_view net covered.alignment.mkaPeers, covered.alignment.l2TunnelEndpoints,
      covered.alignment.redNetworks, ?_, covered.alignment.sourceEntries, ?_, ?_⟩⟩
  · intro tunnel member
    obtain ⟨original, stored, rfl⟩ := List.mem_map.mp member
    change net.intendedPeer (associatedIPTunnelView original).sender (associatedIPTunnelView original).receiver
    simpa only [associated_ip_tunnel_view_sender, associated_ip_tunnel_view_receiver] using covered.alignment.peers original stored
  · intro iface configured association installed
    obtain ⟨tunnel, stored, identity, mechanism, key, sender, receivers⟩ := covered.alignment.macsecTunnels iface configured association installed
    refine ⟨associatedIPTunnelView tunnel, List.mem_map.mpr ⟨tunnel, stored, rfl⟩, ?_⟩
    simpa only [associated_ip_tunnel_view_id, associated_ip_tunnel_view_mechanism,
      associated_ip_tunnel_view_key_context, associated_ip_tunnel_view_sender, associated_ip_tunnel_view_receiver]
      using And.intro identity ⟨mechanism, key, sender, receivers⟩
  · intro iface association policy installed bound
    obtain ⟨tunnel, stored, identity, mechanism, sender, receiver⟩ := covered.alignment.ipsecTunnels iface association policy installed bound
    refine ⟨associatedIPTunnelView tunnel, List.mem_map.mpr ⟨tunnel, stored, rfl⟩, ?_⟩
    simpa only [associated_ip_tunnel_view_id, associated_ip_tunnel_view_mechanism,
      associated_ip_tunnel_view_sender, associated_ip_tunnel_view_receiver] using
        And.intro identity ⟨mechanism, sender, receiver⟩

end TDN.Requirements.Msc
