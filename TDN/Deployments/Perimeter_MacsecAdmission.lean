import TDN.Deployments.Perimeter_MacsecSource
import TDN.Deployments.Perimeter_MacsecCounterexamples
import TDN.Requirements.PhysicalLinkMtuAdmission

namespace TDN.Deployments.BoundaryMacsec
open Compliance Requirements Requirements.Msc MultiProtocolForwarding

lemma captured_physical_encodings :
    ∀ records ∈ [protectedCase, unprotectedAllowed],
      records.configuration.linkEncoding records.physicalReady.iface records.physicalReady.frame =
        some records.physicalFrame ∧
      records.configuration.linkEncoding records.wired.iface records.wired.frame = some records.physicalFrame := by
  native_decide

lemma permitted_native_wire_admission (records : Records)
    (wire : DeviceDatapath.Step records.configuration records.physicalReady .linkTransmit records.wired)
    (describes : records.physicalFrame.Describes records.physicalReady.frame)
    (encoding : records.configuration.linkEncoding records.physicalReady.iface records.physicalReady.frame =
      some records.physicalFrame ∧
      records.configuration.linkEncoding records.wired.iface records.wired.frame = some records.physicalFrame)
    (checks : PhysicalChecks records) :
    records.configuration.wireAllowed records.physicalReady.iface records.wired.iface records.physicalReady.frame = true := by
  apply device_wire_is_admitted_by_recorded_directional_programs records.configuration
    records.physicalReady records.wired records.physicalFrame wire encoding.1 encoding.2 describes
  · exact checks.2.2.2.2.2.2.2.2.2.2.2.2.1
  · exact checks.2.2.2.2.2.2.2.2.2.2.2.2.2

theorem captured_protected_wire_passes_both_directional_programs :
    protectedCase.configuration.wireAllowed protectedCase.physicalReady.iface protectedCase.wired.iface protectedCase.physicalReady.frame = true :=
  permitted_native_wire_admission protectedCase protected_native_macsec_and_wire_steps.2
    captured_frames_describe_actual_native_output.1 (captured_physical_encodings protectedCase (by simp))
    captured_permitted_physical_programs_and_bindings.1

theorem captured_protect_off_wire_passes_both_directional_programs :
    unprotectedAllowed.configuration.wireAllowed unprotectedAllowed.physicalReady.iface unprotectedAllowed.wired.iface unprotectedAllowed.physicalReady.frame = true :=
  permitted_native_wire_admission unprotectedAllowed protect_off_native_macsec_and_wire_steps.2
    captured_frames_describe_actual_native_output.2.1 (captured_physical_encodings unprotectedAllowed (by simp))
    captured_permitted_physical_programs_and_bindings.2

theorem physical_egress_drop_prevents_an_admitted_native_wire_step :
    ¬ DeviceDatapath.Step unprotectedDenied.configuration unprotectedDenied.physicalReady .linkTransmit unprotectedDenied.wired := by
  intro step
  have admission := of_decide_eq_true step.wire_allowed
  have path : unprotectedDenied.configuration.LinkPath unprotectedDenied.physicalReady.iface :=
    Or.inl ⟨unprotectedDenied.sourceCase.mac, by native_decide, rfl⟩
  obtain ⟨encoded, encoding, _, allowed⟩ := admission.1 path
  have actual : unprotectedDenied.configuration.linkEncoding unprotectedDenied.physicalReady.iface
      unprotectedDenied.physicalReady.frame = some unprotectedDenied.physicalFrame := rfl
  have same : encoded = unprotectedDenied.physicalFrame := Option.some.inj (encoding.symm.trans actual)
  subst encoded
  have rejects : ¬ LinkAdmission.Admitted unprotectedDenied.configuration.linkPolicies
      unprotectedDenied.sourceCase.mac.commonPort true (unprotectedDenied.packet .outbound) := by
    native_decide
  exact rejects allowed

end TDN.Deployments.BoundaryMacsec
