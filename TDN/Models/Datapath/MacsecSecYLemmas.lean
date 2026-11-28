import TDN.Models.Datapath.MacsecSecY

namespace TDN.MacsecSecY
open MultiProtocolForwarding LayeredFrame

@[local simp] private theorem no_list_result {α : Type} : (failure : List α) = [] := rfl
@[local simp] private theorem guard_witness (p : Prop) [Decidable p] :
    (∃ n : Unit, n ∈ (if p then [()] else [])) ↔ p := by
  by_cases h : p <;> simp [h]

theorem mem_encrypt {c : TunnelForwardingModel} {s : TunnelForwardingState}
    (iface : MacsecSecY) (association : MacsecAssociation)
      (configured : iface ∈ c.macsecPorts) (datapathStage : s.datapathStage = .egressReady)
      (logical : s.iface = iface.controlledPort)
      (emits : fullMACsecTransmit iface association s.frame.body)
     :
    (.encryptMACsec, { s with isInitialEntry := false, iface := iface.commonPort, frame := c.encryptedMacsecFrame s.frame association }) ∈ steps c s := by
  simp only [MacsecSecY.steps, datapathStage, List.mem_flatMap]
  refine ⟨iface,configured,?_⟩
  obtain ⟨installed,output⟩ := emits
  cases en : iface.settings.controlledPortEnabled <;> cases pr : iface.settings.protectFrames <;>
    simp [LinkProtection.transmit, en, pr] at output
  cases enc : iface.settings.encryptFrames <;> cases off : iface.settings.confidentialityOffset <;>
    simp_all [MacsecSecY.tx, LinkProtection.transmit, en, pr, installed, enc, off, datapathStage]

theorem mem_unprotected {c : TunnelForwardingModel} {s : TunnelForwardingState}
    (iface : MacsecSecY)
      (configured : iface ∈ c.macsecPorts) (datapathStage : s.datapathStage = .egressReady)
      (logical : s.iface = iface.controlledPort)
      (enabled : iface.settings.controlledPortEnabled = true)
      (unprotected : iface.settings.protectFrames = false)
     :
    (.forwardWithoutEncap, { s with isInitialEntry := false, iface := iface.commonPort }) ∈ steps c s := by
  simp only [MacsecSecY.steps, datapathStage, List.mem_flatMap]
  exact ⟨iface,configured,by simp [MacsecSecY.tx, logical, enabled, unprotected, datapathStage]⟩

theorem mem_protect {c : TunnelForwardingModel} {s : TunnelForwardingState}
    (iface : MacsecSecY) (association : MacsecAssociation)
      (configured : iface ∈ c.macsecPorts) (datapathStage : s.datapathStage = .egressReady)
      (logical : s.iface = iface.controlledPort)
      (enabled : iface.settings.controlledPortEnabled = true)
      (protection : iface.settings.protectFrames = true)
      (installed : iface.transmitAssociation = some association)
      (limited : iface.settings.encryptFrames = false ∨ iface.settings.confidentialityOffset ≠ 0)
     :
    (.protectMACsec, { s with isInitialEntry := false, iface := iface.commonPort, frame := c.macsecFrameWithOptions s.frame association iface.settings.encryptFrames iface.settings.confidentialityOffset }) ∈ steps c s := by
  simp only [MacsecSecY.steps, datapathStage, List.mem_flatMap]
  refine ⟨iface,configured,?_⟩
  cases enc : iface.settings.encryptFrames <;> cases off : iface.settings.confidentialityOffset <;>
    simp_all [MacsecSecY.tx, LinkProtection.transmit, logical, enabled, protection, installed, enc, off]

theorem mem_decrypt {c : TunnelForwardingModel} {s : TunnelForwardingState}
    (iface : MacsecSecY) (association transmitted : MacsecAssociation) (body : EncapStack)
      (configured : iface ∈ c.macsecPorts) (datapathStage : s.datapathStage = .received)
      (physical : s.iface = iface.commonPort)
      (encrypted : s.frame.body = .macsecEncrypted transmitted body)
      (installed : association ∈ iface.receiveAssociations)
      (spi : SameMACWireIdentity transmitted association)
    (admitted : c.LinkAdmitted s.iface false s.frame) :
    (.decryptMACsec, { s with isInitialEntry := false, iface := iface.controlledPort, frame := c.restoredFrame s.frame body, authenticatedInboundPolicies := [] }) ∈ steps c s := by
  simp only [MacsecSecY.steps, datapathStage, List.mem_flatMap]
  refine ⟨iface,configured,?_⟩
  have found : ∃ a ∈ iface.receiveAssociations, SameMACWireIdentity transmitted a := ⟨association,installed,spi⟩
  have allowed := physical ▸ admitted
  simp [MacsecSecY.rx, MacsecSecY.protectedBody, physical, encrypted, allowed, found, datapathStage]

theorem mem_validate {c : TunnelForwardingModel} {s : TunnelForwardingState}
    (iface : MacsecSecY)
      (association transmitted : MacsecAssociation) (encryptFrames : Bool)
      (confidentialityOffset : Nat) (body : EncapStack)
      (configured : iface ∈ c.macsecPorts) (datapathStage : s.datapathStage = .received)
      (physical : s.iface = iface.commonPort)
      (framed : s.frame.body = .macsecWithOptions transmitted encryptFrames confidentialityOffset body)
      (installed : association ∈ iface.receiveAssociations)
      (spi : SameMACWireIdentity transmitted association)
    (admitted : c.LinkAdmitted s.iface false s.frame) :
    (.validateMACsec, { s with isInitialEntry := false, iface := iface.controlledPort, frame := c.restoredFrame s.frame body, authenticatedInboundPolicies := [] }) ∈ steps c s := by
  simp only [MacsecSecY.steps, datapathStage, List.mem_flatMap]
  refine ⟨iface,configured,?_⟩
  have found : ∃ a ∈ iface.receiveAssociations, SameMACWireIdentity transmitted a := ⟨association,installed,spi⟩
  have allowed := physical ▸ admitted
  simp [MacsecSecY.rx, MacsecSecY.protectedBody, physical, framed, allowed, found, datapathStage]

theorem mem_unchecked {c : TunnelForwardingModel} {s : TunnelForwardingState}
    (iface : MacsecSecY)
      (configured : iface ∈ c.macsecPorts) (datapathStage : s.datapathStage = .received)
      (physical : s.iface = iface.commonPort) (unchecked : iface.isStrictValidation = false)
     :
    (.forwardWithoutEncap, { s with isInitialEntry := false, iface := iface.controlledPort, authenticatedInboundPolicies := [] }) ∈ steps c s := by
  simp only [MacsecSecY.steps, datapathStage, List.mem_flatMap]
  refine ⟨iface,configured,?_⟩
  simp [MacsecSecY.rx, physical, unchecked, datapathStage]


theorem cases_tx {c : TunnelForwardingModel} {s t : TunnelForwardingState} {a : TunnelForwardingAction} {port : MultiProtocolForwarding.MacsecSecY} (configured : port ∈ c.macsecPorts)
    (stage : s.datapathStage = .egressReady) {goal : Prop}
    (h : (a,t) ∈ MacsecSecY.tx c s port)
    (encryptMACsec : ∀ (iface : MacsecSecY) (association : MacsecAssociation)
      (configured : iface ∈ c.macsecPorts) (datapathStage : s.datapathStage = .egressReady)
      (logical : s.iface = iface.controlledPort)
      (emits : fullMACsecTransmit iface association s.frame.body), a = .encryptMACsec → t = { s with isInitialEntry := false, iface := iface.commonPort, frame := c.encryptedMacsecFrame s.frame association } → goal)
    (unprotectedMACsec : ∀ (iface : MacsecSecY)
      (configured : iface ∈ c.macsecPorts) (datapathStage : s.datapathStage = .egressReady)
      (logical : s.iface = iface.controlledPort)
      (enabled : iface.settings.controlledPortEnabled = true)
      (unprotected : iface.settings.protectFrames = false), a = .forwardWithoutEncap → t = { s with isInitialEntry := false, iface := iface.commonPort } → goal)
    (protectMACsec : ∀ (iface : MacsecSecY) (association : MacsecAssociation)
      (configured : iface ∈ c.macsecPorts) (datapathStage : s.datapathStage = .egressReady)
      (logical : s.iface = iface.controlledPort)
      (enabled : iface.settings.controlledPortEnabled = true)
      (protection : iface.settings.protectFrames = true)
      (installed : iface.transmitAssociation = some association)
      (limited : iface.settings.encryptFrames = false ∨ iface.settings.confidentialityOffset ≠ 0), a = .protectMACsec → t = { s with isInitialEntry := false, iface := iface.commonPort, frame := c.macsecFrameWithOptions s.frame association iface.settings.encryptFrames iface.settings.confidentialityOffset } → goal) : goal := by
  by_cases logical : s.iface = port.controlledPort
  · cases en : port.settings.controlledPortEnabled <;> cases pr : port.settings.protectFrames <;>
      simp [MacsecSecY.tx, logical, en, pr] at h
    · obtain ⟨rfl,rfl⟩ := h
      exact unprotectedMACsec port configured stage logical en pr rfl rfl
    · cases installed : port.transmitAssociation <;> simp [installed, LinkProtection.transmit, en, pr] at h
      rename_i sa
      cases enc : port.settings.encryptFrames <;> cases off : port.settings.confidentialityOffset <;> simp [enc, off] at h
      all_goals obtain ⟨rfl,rfl⟩ := h
      · simpa only [enc, off] using protectMACsec port sa configured stage logical en pr installed (Or.inl enc) rfl (by simp [enc, off])
      · simpa only [enc, off] using protectMACsec port sa configured stage logical en pr installed (Or.inl enc) rfl (by simp [enc, off])
      · exact encryptMACsec port sa configured stage logical
          ⟨installed, by simp [LinkProtection.transmit, en, pr, enc, off]⟩ rfl rfl
      · simpa only [enc, off] using protectMACsec port sa configured stage logical en pr installed (Or.inr (by simp [off])) rfl (by simp [enc, off])
  · simp [MacsecSecY.tx, logical] at h


theorem cases_rx {c : TunnelForwardingModel} {s t : TunnelForwardingState} {a : TunnelForwardingAction} {port : MultiProtocolForwarding.MacsecSecY} (configured : port ∈ c.macsecPorts)
    (stage : s.datapathStage = .received) {goal : Prop}
    (h : (a,t) ∈ MacsecSecY.rx c s port)
    (decryptMACsec : ∀ (iface : MacsecSecY) (association transmitted : MacsecAssociation) (body : EncapStack)
      (configured : iface ∈ c.macsecPorts) (datapathStage : s.datapathStage = .received)
      (physical : s.iface = iface.commonPort)
      (encrypted : s.frame.body = .macsecEncrypted transmitted body)
      (installed : association ∈ iface.receiveAssociations)
      (spi : SameMACWireIdentity transmitted association), a = .decryptMACsec → t = { s with isInitialEntry := false, iface := iface.controlledPort, frame := c.restoredFrame s.frame body, authenticatedInboundPolicies := [] } → goal)
    (validateMACsec : ∀ (iface : MacsecSecY)
      (association transmitted : MacsecAssociation) (encryptFrames : Bool)
      (confidentialityOffset : Nat) (body : EncapStack)
      (configured : iface ∈ c.macsecPorts) (datapathStage : s.datapathStage = .received)
      (physical : s.iface = iface.commonPort)
      (framed : s.frame.body = .macsecWithOptions transmitted encryptFrames confidentialityOffset body)
      (installed : association ∈ iface.receiveAssociations)
      (spi : SameMACWireIdentity transmitted association), a = .validateMACsec → t = { s with isInitialEntry := false, iface := iface.controlledPort, frame := c.restoredFrame s.frame body, authenticatedInboundPolicies := [] } → goal)
    (uncheckedMACsec : ∀ (iface : MacsecSecY)
      (configured : iface ∈ c.macsecPorts) (datapathStage : s.datapathStage = .received)
      (physical : s.iface = iface.commonPort) (unchecked : iface.isStrictValidation = false), a = .forwardWithoutEncap → t = { s with isInitialEntry := false, iface := iface.controlledPort, authenticatedInboundPolicies := [] } → goal) : goal := by
  by_cases physical : s.iface = port.commonPort
  · have unchecked (unverified : port.isStrictValidation = false)
        (label : a = .forwardWithoutEncap)
        (finish : t = {s with isInitialEntry := false, iface := port.controlledPort, authenticatedInboundPolicies := []}) :
        goal := uncheckedMACsec port configured stage physical unverified label finish
    unfold MacsecSecY.rx at h
    rw [if_neg (not_not_intro physical), List.mem_append] at h
    rcases h with verified | pass
    · cases body : s.frame.body <;> simp [MacsecSecY.protectedBody, body] at verified
      all_goals
        obtain ⟨⟨_, sa, installed, identity⟩, rfl, rfl⟩ := verified
        first
        | exact decryptMACsec port sa _ _ configured stage physical body installed identity rfl rfl
        | exact validateMACsec port sa _ _ _ _ configured stage physical body installed identity rfl rfl
    · cases strict : port.isStrictValidation <;> simp [strict] at pass
      exact unchecked strict pass.1 pass.2
  · simp [MacsecSecY.rx, physical] at h


theorem cases_steps {c : TunnelForwardingModel} {s t : TunnelForwardingState}
    {a : TunnelForwardingAction} {goal : Prop}
    (h : (a,t) ∈ MacsecSecY.steps c s)
    (encryptMACsec : ∀ (iface : MacsecSecY) (association : MacsecAssociation)
      (configured : iface ∈ c.macsecPorts) (datapathStage : s.datapathStage = .egressReady)
      (logical : s.iface = iface.controlledPort)
      (emits : fullMACsecTransmit iface association s.frame.body), a = .encryptMACsec → t = { s with isInitialEntry := false, iface := iface.commonPort, frame := c.encryptedMacsecFrame s.frame association } → goal)
    (unprotectedMACsec : ∀ (iface : MacsecSecY)
      (configured : iface ∈ c.macsecPorts) (datapathStage : s.datapathStage = .egressReady)
      (logical : s.iface = iface.controlledPort)
      (enabled : iface.settings.controlledPortEnabled = true)
      (unprotected : iface.settings.protectFrames = false), a = .forwardWithoutEncap → t = { s with isInitialEntry := false, iface := iface.commonPort } → goal)
    (protectMACsec : ∀ (iface : MacsecSecY) (association : MacsecAssociation)
      (configured : iface ∈ c.macsecPorts) (datapathStage : s.datapathStage = .egressReady)
      (logical : s.iface = iface.controlledPort)
      (enabled : iface.settings.controlledPortEnabled = true)
      (protection : iface.settings.protectFrames = true)
      (installed : iface.transmitAssociation = some association)
      (limited : iface.settings.encryptFrames = false ∨ iface.settings.confidentialityOffset ≠ 0), a = .protectMACsec → t = { s with isInitialEntry := false, iface := iface.commonPort, frame := c.macsecFrameWithOptions s.frame association iface.settings.encryptFrames iface.settings.confidentialityOffset } → goal)
    (decryptMACsec : ∀ (iface : MacsecSecY) (association transmitted : MacsecAssociation) (body : EncapStack)
      (configured : iface ∈ c.macsecPorts) (datapathStage : s.datapathStage = .received)
      (physical : s.iface = iface.commonPort)
      (encrypted : s.frame.body = .macsecEncrypted transmitted body)
      (installed : association ∈ iface.receiveAssociations)
      (spi : SameMACWireIdentity transmitted association), a = .decryptMACsec → t = { s with isInitialEntry := false, iface := iface.controlledPort, frame := c.restoredFrame s.frame body, authenticatedInboundPolicies := [] } → goal)
    (validateMACsec : ∀ (iface : MacsecSecY)
      (association transmitted : MacsecAssociation) (encryptFrames : Bool)
      (confidentialityOffset : Nat) (body : EncapStack)
      (configured : iface ∈ c.macsecPorts) (datapathStage : s.datapathStage = .received)
      (physical : s.iface = iface.commonPort)
      (framed : s.frame.body = .macsecWithOptions transmitted encryptFrames confidentialityOffset body)
      (installed : association ∈ iface.receiveAssociations)
      (spi : SameMACWireIdentity transmitted association), a = .validateMACsec → t = { s with isInitialEntry := false, iface := iface.controlledPort, frame := c.restoredFrame s.frame body, authenticatedInboundPolicies := [] } → goal)
    (uncheckedMACsec : ∀ (iface : MacsecSecY)
      (configured : iface ∈ c.macsecPorts) (datapathStage : s.datapathStage = .received)
      (physical : s.iface = iface.commonPort) (unchecked : iface.isStrictValidation = false), a = .forwardWithoutEncap → t = { s with isInitialEntry := false, iface := iface.controlledPort, authenticatedInboundPolicies := [] } → goal) : goal := by
  cases stage : s.datapathStage <;> simp [MacsecSecY.steps, stage, List.mem_flatMap] at h
  · obtain ⟨port, configured, member⟩ := h
    exact cases_rx configured stage member decryptMACsec validateMACsec uncheckedMACsec
  · obtain ⟨port, configured, member⟩ := h
    exact cases_tx configured stage member encryptMACsec unprotectedMACsec protectMACsec


end TDN.MacsecSecY
