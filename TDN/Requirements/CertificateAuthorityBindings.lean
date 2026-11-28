import TDN.Requirements.MscNetworkRequirements

namespace TDN.Requirements.Msc
open Compliance

structure CertificateAuthoritySetting where
  component : String
  authority : String
  isCertificateAuthenticated : Bool
  isPreSharedCAKAuthenticated : Bool
  authorityIsCA : Bool
  authorityKeyCertSign : Bool

def CertificateAuthoritySetting.Check (setting : CertificateAuthoritySetting) : Prop :=
  (setting.isCertificateAuthenticated = true →
    setting.authorityIsCA = true ∧ setting.authorityKeyCertSign = true ∧ setting.authority ≠ "") ∧
  setting.isPreSharedCAKAuthenticated = false

def CertificateAuthoritySetting.authorityDevice (setting : CertificateAuthoritySetting) : Device :=
  { id := setting.authority,
    kind := if setting.authorityIsCA && setting.authorityKeyCertSign then .certificationAuthority else .other,
    site := "logical-ca-reference", layer := none, isInfrastructure := false,
    level := { classification := "public-ca-metadata", compartments := {}, dissemination := {}, otherControls := {} } }

def certificateAuthorityView (settings : List CertificateAuthoritySetting) (net : MscNetwork) : MscNetwork :=
  (MscNetwork.ofRecords (net.devices ++ settings.map CertificateAuthoritySetting.authorityDevice) net.interfaces
    { net.snapshot.toSnapshotObservations with
      isCertificateAuthenticated := fun component =>
      ((settings.find? (fun setting => setting.component == component)).map
        CertificateAuthoritySetting.isCertificateAuthenticated).getD false,
      isPreSharedCAKAuthenticated := fun component =>
      ((settings.find? (fun setting => setting.component == component)).map
        CertificateAuthoritySetting.isPreSharedCAKAuthenticated).getD false }
    { net.architecture.toMscPolicy with
      keyManagementCA := fun component authority => ∃ setting ∈ settings,
      setting.component = component ∧ setting.authority = authority })

lemma checked_certificate_settings_supply_services (settings : List CertificateAuthoritySetting)
    (net : MscNetwork) (checked : ∀ setting ∈ settings, setting.Check) :
    AuthenticationServices (certificateAuthorityView settings net) := by
  constructor
  · intro component member authenticated
    change ((settings.find? (fun setting => setting.component == component.id)).map
      CertificateAuthoritySetting.isCertificateAuthenticated).getD false = true at authenticated
    cases found : settings.find? (fun setting => setting.component == component.id) with
    | none => simp [found] at authenticated
    | some setting =>
      have stored := List.mem_of_find?_eq_some found
      have name : setting.component = component.id := beq_iff_eq.mp (List.find?_some (p := fun setting : CertificateAuthoritySetting => setting.component == component.id) found)
      have enabled : setting.isCertificateAuthenticated = true := by simpa [found] using authenticated
      have supported := (checked setting stored).1 enabled
      refine ⟨setting.authorityDevice, List.mem_append_right _ (List.mem_map.mpr ⟨setting, stored, rfl⟩), ?_, ?_⟩
      · simp [CertificateAuthoritySetting.authorityDevice, supported.1, supported.2.1]
      · exact ⟨setting, stored, name, rfl⟩
  · intro component member authenticated
    change ((settings.find? (fun setting => setting.component == component.id)).map
      CertificateAuthoritySetting.isPreSharedCAKAuthenticated).getD false = true at authenticated
    cases found : settings.find? (fun setting => setting.component == component.id) with
    | none => simp [found] at authenticated
    | some setting =>
      have disabled := (checked setting (List.mem_of_find?_eq_some found)).2
      simp [found, disabled] at authenticated

end TDN.Requirements.Msc
