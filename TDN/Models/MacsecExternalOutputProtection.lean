import TDN.Models.MultiProtocolForwarding

namespace TDN.MultiProtocolForwarding
open LayeredFrame

structure MacsecOutputChecks (config : TunnelForwardingModel) : Prop where
  secure : ∀ iface ∈ config.macsecPorts,
    iface.settings.protectFrames = true ∧ iface.settings.encryptFrames = true ∧
      iface.settings.confidentialityOffset = 0
  uniquePhysical : ∀ first ∈ config.macsecPorts, ∀ second ∈ config.macsecPorts,
    first.commonPort = second.commonPort → first = second
  routedOutputs : ∀ route ∈ config.ip.routes, ∀ iface ∈ config.macsecPorts,
    route.egress ≠ iface.commonPort
  bridgeOutputs : ∀ first second, config.bridge first second →
    ∀ iface ∈ config.macsecPorts, second ≠ iface.commonPort

def MACsecOutputProtected (config : TunnelForwardingModel) (state : TunnelForwardingState) : Prop :=
  ((state.datapathStage = .routed ∨ state.datapathStage = .outputRouted ∨
      state.datapathStage = .filtered ∨ state.datapathStage = .encapsulated) →
    ∀ iface ∈ config.macsecPorts, state.iface ≠ iface.commonPort) ∧
  (state.datapathStage = .egressReady →
    ∀ iface ∈ config.macsecPorts, state.iface = iface.commonPort →
      ∃ association body, iface.transmitAssociation = some association ∧
        state.frame.body = .macsecEncrypted association body)

lemma step_preserves_macsec_output_protection {config : TunnelForwardingModel}
    (checks : MacsecOutputChecks config) {before after : TunnelForwardingState} {action : TunnelForwardingAction}
    (step : DeviceDatapath.Step config before action after) (safe : MACsecOutputProtected config before) :
    MACsecOutputProtected config after := by
  obtain ⟨processing, output⟩ := safe
  cases_datapath step
  case routeDecision _ route stage visible permission | routeLocalOutputDecision _ route stage visible permission =>
    obtain ⟨selected, entry⟩ := permission
    exact ⟨fun _ iface member => checks.routedOutputs route selected.1 iface member,
      by simp [MACsecOutputProtected]⟩
  case routeOuterPacketDecision _ route stage visible permission =>
    obtain ⟨selected, entry⟩ := permission
    refine ⟨by simp, fun _ iface member same => ?_⟩
    exact False.elim (checks.routedOutputs route selected.1 iface member same)
  case forwardFilterDecision _ stage visible permission =>
    have accepted := permission
    exact ⟨fun _ => processing (Or.inl stage), by simp⟩
  case outputFilterDecision _ stage visible permission =>
    have accepted := permission
    exact ⟨fun _ => processing (Or.inr (Or.inl stage)), by simp⟩
  case encryptIPsecDecision _ policy association stage visible permission =>
    obtain ⟨selected, installed, bound⟩ := permission
    exact ⟨fun _ => processing (Or.inr (Or.inr (Or.inl stage))), by simp⟩
  case forwardWithoutEncapDecision _ stage visible permission =>
    have noPolicy := permission
    refine ⟨by simp, fun _ iface member same => ?_⟩
    exact False.elim ((processing (Or.inr (Or.inr (Or.inl stage))) iface member) same)
  case bridge next stage member | bridgeOutput next stage member =>
    refine ⟨by simp, fun _ iface present same => ?_⟩
    exact False.elim (checks.bridgeOutputs _ _ member iface present same)
  case encryptMACsec iface association configured stage logical emits =>
    refine ⟨?_, ?_⟩
    · intro forbidden
      simp [stage] at forbidden
    · intro _ other member same
      have equal : iface = other := checks.uniquePhysical iface configured other member same
      subst other
      exact ⟨association, before.frame.body, emits.1, TunnelForwardingModel.macsec_frame_body config before.frame association⟩
  case unprotectedMACsec iface configured stage logical enabled unprotected =>
    simp [(checks.secure iface configured).1] at unprotected
  case protectMACsec iface association configured stage logical enabled protection installed limited =>
    obtain ⟨_, encrypt, zero⟩ := checks.secure iface configured
    rcases limited with impossible | impossible
    · simp [encrypt] at impossible
    · exact False.elim (impossible zero)
  case decryptMACsec iface association transmitted body configured stage _ _ _ _ =>
    simp [MACsecOutputProtected, stage]
  case validateMACsec iface association transmitted encryptFrames confidentialityOffset body configured stage _ _ _ _ =>
    simp [MACsecOutputProtected, stage]
  case uncheckedMACsec iface configured stage _ _ =>
    simp [MACsecOutputProtected, stage]
  case receive | decryptIPsecDecision | inputFilterDecision | deliver | deliverEthernet | linkTransmit | encapsulate | decapsulate | drop =>
    simp [MACsecOutputProtected]

lemma link_transmit_uses_ready_output {config : TunnelForwardingModel} {before after : TunnelForwardingState}
    (step : DeviceDatapath.Step config before .linkTransmit after) :
    before.datapathStage = .egressReady ∧ config.physicalLink before.iface after.iface := by
  cases_datapath step
  case linkTransmit next ready linked => exact ⟨ready, linked⟩

theorem forwarding_preserves_macsec_output_protection (config : TunnelForwardingModel)
    (checks : MacsecOutputChecks config) {start finish : TunnelForwardingState} {actions : List TunnelForwardingAction}
    (run : ForwardsAlongTrace config start actions finish)
    (initial : MACsecOutputProtected config start) : MACsecOutputProtected config finish := by
  have preserved : (DeviceDatapath.lts config).TrInv (MACsecOutputProtected config) :=
    fun _ _ _ step safe => step_preserves_macsec_output_protection checks (step) safe
  exact Cslib.LTS.mtrInv_of_trInv preserved start actions finish run initial

structure MacsecWireChecks (config : TunnelForwardingModel) : Prop where
  output : MacsecOutputChecks config
  logicalSeparation : ∀ first ∈ config.macsecPorts, ∀ second ∈ config.macsecPorts,
    first.controlledPort ≠ second.commonPort
  linkSources : ∀ first second, config.physicalLink first second →
    ∀ receiver ∈ config.macsecPorts, receiver.commonPort = second →
    ∃ sender ∈ config.macsecPorts, sender.commonPort = first
  noL2Tunnels : config.l2Tunnels = []

def PhysicalMACsecFrames (config : TunnelForwardingModel) (state : TunnelForwardingState) : Prop :=
  ∀ iface ∈ config.macsecPorts, state.iface = iface.commonPort →
    ∃ sender ∈ config.macsecPorts, ∃ association body,
      sender.transmitAssociation = some association ∧ state.frame.body = .macsecEncrypted association body

lemma step_preserves_physical_macsec_frames {config : TunnelForwardingModel} (checks : MacsecWireChecks config)
    {before after : TunnelForwardingState} {action : TunnelForwardingAction} (step : DeviceDatapath.Step config before action after)
    (output : MACsecOutputProtected config before) (framed : PhysicalMACsecFrames config before) :
    PhysicalMACsecFrames config after := by
  cases_datapath step
  case routeDecision _ route stage visible permission | routeLocalOutputDecision _ route stage visible permission | routeOuterPacketDecision _ route stage visible permission =>
    obtain ⟨selected, entry⟩ := permission
    intro iface member same
    exact False.elim (checks.output.routedOutputs route selected.1 iface member same)
  case bridge next stage linked | bridgeOutput next stage linked =>
    intro iface member same
    exact False.elim (checks.output.bridgeOutputs _ _ linked iface member same)
  case encryptIPsecDecision _ policy association stage _ _ =>
    intro iface member same
    exact False.elim (output.1 (Or.inr (Or.inr (Or.inl stage))) iface member same)
  case decryptIPsecDecision policy association body header stage encrypted _ _ _ =>
    intro iface member same
    obtain ⟨sender, configured, mac, contents, installed, protectedBody⟩ := framed iface member same
    rw [protectedBody] at encrypted
    cases encrypted
  case encryptMACsec iface association configured _ _ _ =>
    intro other member same
    exact ⟨iface, configured, association, before.frame.body, ‹fullMACsecTransmit _ _ _›.1,
      TunnelForwardingModel.macsec_frame_body _ _ _⟩
  case unprotectedMACsec iface configured stage logical enabled unprotected =>
    simp [(checks.output.secure iface configured).1] at unprotected
  case protectMACsec iface association configured stage logical enabled protection installed limited =>
    obtain ⟨_, encrypt, zero⟩ := checks.output.secure iface configured
    rcases limited with impossible | impossible
    · simp [encrypt] at impossible
    · exact False.elim (impossible zero)
  case decryptMACsec iface association transmitted body configured _ _ _ _ _ | validateMACsec iface association transmitted encryptFrames confidentialityOffset body configured _ _ _ _ _ | uncheckedMACsec iface configured _ _ _ =>
    intro other member same
    exact False.elim (checks.logicalSeparation iface configured other member same)
  case linkTransmit next stage linked =>
    intro receiver member same
    obtain ⟨sender, configured, physical⟩ := checks.linkSources _ _ linked receiver member same.symm
    exact framed sender configured physical.symm
  case encapsulate iface configured _ _ | decapsulate iface body configured _ _ _ =>
    simp [checks.noL2Tunnels] at configured
  case receive | forwardFilterDecision | outputFilterDecision | forwardWithoutEncapDecision | inputFilterDecision | deliver | deliverEthernet | drop => exact framed

end TDN.MultiProtocolForwarding
