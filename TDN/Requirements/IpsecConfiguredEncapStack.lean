import TDN.Requirements.IpsecLayerBoundaryChecks

namespace TDN.Requirements.Msc
open Compliance MultiProtocolForwarding LayeredFrame

def protectionLayerTag : EncryptionLayer → Nat
  | .inner => 1
  | .outer => 2

def EspSaHasConfiguredLayer {S A : Type} (binding : DeviceExecutionBinding S A)
    (net : MscNetwork) (association : DataPlaneForwarding.EspSaTuple) : Prop :=
  ∃ tunnel ∈ net.tunnels, tunnel.id = binding.ipsecTunnel association ∧
    protectionLayerTag tunnel.layer = association.tag

def IPsecBodyHasConfiguredLayers {S A : Type} (binding : DeviceExecutionBinding S A)
    (net : MscNetwork) : EncapStack → Prop
  | .datagram _ | .ethernet _ => True
  | .ipsec association body =>
      EspSaHasConfiguredLayer binding net association ∧ IPsecBodyHasConfiguredLayers binding net body
  | .macsecEncrypted _ _ | .macsecWithOptions _ _ _ _ | .l2Tunnel _ _ => False

structure IpsecEncapLayerChecks {S A : Type} (binding : DeviceExecutionBinding S A) (net : MscNetwork) : Prop where
  noMACsec : binding.configuration.macsecPorts = []
  noL2Tunnels : binding.configuration.l2Tunnels = []
  installedLayers : ∀ iface policy association,
    policy ∈ binding.configuration.ip.egressPolicies iface →
    association ∈ binding.configuration.ip.egressSAs iface →
    DataPlaneForwarding.saMatchesPolicy association policy →
    EspSaHasConfiguredLayer binding net (policy.saTuple association)
  uniqueLayers : ∀ first ∈ net.tunnels, ∀ second ∈ net.tunnels,
    first.id = second.id → first.layer = second.layer

lemma ipsec_step_preserves_configured_layers {S A : Type} (binding : DeviceExecutionBinding S A)
    (net : MscNetwork) (checks : IpsecEncapLayerChecks binding net)
    {before after : MultiProtocolForwarding.TunnelForwardingState} {operation : MultiProtocolForwarding.TunnelForwardingAction}
    (step : DeviceDatapath.Step binding.configuration before operation after)
    (valid : IPsecBodyHasConfiguredLayers binding net before.frame.body) :
    IPsecBodyHasConfiguredLayers binding net after.frame.body := by
  cases_datapath step
  all_goals try simpa only [TunnelForwardingModel.forwarded_frame_body] using valid
  case encryptIPsecDecision _ policy association stage visible permission =>
    obtain ⟨selected, installed, bound⟩ := permission
    have configured := (List.mem_filter.mp selected).1
    have layer := checks.installedLayers before.iface policy association configured installed bound
    cases mode : binding.configuration.headerProcessing <;>
      simpa only [TunnelForwardingModel.ipsecFrame, mode, TunnelFrame.pushHeader, IPsecBodyHasConfiguredLayers] using And.intro layer valid
  case decryptIPsecDecision policy association body header stage encrypted visible permission tracking =>
    obtain ⟨configured, installed, bound, selected⟩ := permission
    rw [encrypted] at valid
    simpa only [TunnelForwardingModel.restored_frame_body] using valid.2
  all_goals simp_all only [checks.noMACsec, checks.noL2Tunnels, List.not_mem_nil]

lemma empty_ipsec_stack_has_no_named_layers {S A : Type} (binding : DeviceExecutionBinding S A)
    (net : MscNetwork) (body : EncapStack) (valid : IPsecBodyHasConfiguredLayers binding net body)
    (empty : body.protectionLayers = []) : binding.LayerIds body = [] := by
  cases body <;> simp_all [IPsecBodyHasConfiguredLayers, EncapStack.protectionLayers, DeviceExecutionBinding.LayerIds]

lemma single_inner_ipsec_stack_has_configured_name {S A : Type} (binding : DeviceExecutionBinding S A)
    (net : MscNetwork) (body : EncapStack) (valid : IPsecBodyHasConfiguredLayers binding net body)
    (single : body.protectionLayers = [1]) :
    ∃ tunnel ∈ net.tunnels, tunnel.layer = .inner ∧ binding.LayerIds body = [tunnel.id] := by
  cases body with
  | datagram header | ethernet header => simp [EncapStack.protectionLayers] at single
  | macsecEncrypted association body | macsecWithOptions association encryptFrames offset body | l2Tunnel endpoint body => exact False.elim valid
  | ipsec association body =>
    have same : association.tag = 1 ∧ body.protectionLayers = [] := by
      simpa only [EncapStack.protectionLayers, List.cons.injEq, List.nil_append] using single
    obtain ⟨tunnel, member, name, tag⟩ := valid.1
    have layer : tunnel.layer = .inner := by
      cases selected : tunnel.layer <;> simp_all [protectionLayerTag]
    refine ⟨tunnel, member, layer, ?_⟩
    simp only [DeviceExecutionBinding.LayerIds, empty_ipsec_stack_has_no_named_layers binding net body valid.2 same.2, name]

lemma single_inner_ipsec_stack_has_no_outer_name {S A : Type} (binding : DeviceExecutionBinding S A)
    (net : MscNetwork) (checks : IpsecEncapLayerChecks binding net) (body : EncapStack)
    (valid : IPsecBodyHasConfiguredLayers binding net body) (single : body.protectionLayers = [1])
    (outer : Tunnel) (member : outer ∈ net.tunnels) (layer : outer.layer = .outer) :
    outer.id ∉ binding.LayerIds body := by
  obtain ⟨inner, stored, selected, names⟩ := single_inner_ipsec_stack_has_configured_name binding net body valid single
  rw [names]
  intro present
  have same := List.mem_singleton.mp present
  have layers := checks.uniqueLayers outer member inner stored same
  simp [layer, selected] at layers

end TDN.Requirements.Msc
