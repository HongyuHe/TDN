import TDN.Requirements.NamespaceLocalIpOwnership

namespace TDN.Deployments.NamespaceLocalIpChecks
open Compliance Requirements

def localIface (owner : String) : Interface :=
  { id := owner ++ ":lo", device := owner, zone := .deviceLocal, address := none,
    namespaceAddresses := [2130706433], isPhysical := false, isManagementNetwork := false,
    mtu := some 65536 }

def grayIface (owner : String) : Interface :=
  { id := owner ++ ":gray", device := owner, zone := .gray, address := some 174326018,
    namespaceAddresses := [174326018], isPhysical := true, isManagementNetwork := false,
    mtu := some 1400 }

theorem same_loopback_address_in_two_namespaces :
    namespaceLocalAddress [localIface "A", localIface "B"] "A" 2130706433 ∧
    namespaceLocalAddress [localIface "A", localIface "B"] "B" 2130706433 := by
  native_decide
theorem another_namespace_does_not_authorize_local_source :
    ¬ namespaceLocalAddress [localIface "A"] "B" 2130706433 := by
  native_decide
def grayDevice : Device :=
  { id := "G", site := "A", kind := .transitGrayRouter, layer := none,
    level := ⟨"secret", ∅, ∅, ∅⟩, isInfrastructure := false }

def grayRouter (base : MscNetwork) : MscNetwork :=
  (MscNetwork.ofRecords [grayDevice] [localIface "G", grayIface "G"]
    base.snapshot.toSnapshotObservations
    base.architecture.toMscPolicy)

theorem gray_router_with_loopback_is_recognized (base : MscNetwork) :
    (grayRouter base).TransitGray "G" := by
  simp [MscNetwork.TransitGray, grayRouter, grayDevice, localIface, grayIface]

def mixedRouter (base : MscNetwork) (zone : Zone) : MscNetwork :=
  (MscNetwork.ofRecords ((grayRouter base).devices) [localIface "G", grayIface "G", { grayIface "G" with id := "G:other", zone := zone }]
    (grayRouter base).snapshot.toSnapshotObservations
    (grayRouter base).architecture.toMscPolicy)

theorem red_interface_excludes_ordinary_gray (base : MscNetwork) :
    ¬ (mixedRouter base .red).TransitGray "G" := by
  simp [MscNetwork.TransitGray, mixedRouter, grayRouter, grayDevice, localIface, grayIface]

theorem black_interface_excludes_ordinary_gray (base : MscNetwork) :
    ¬ (mixedRouter base .black).TransitGray "G" := by
  simp [MscNetwork.TransitGray, mixedRouter, grayRouter, grayDevice, localIface, grayIface]


def priorProjectedLocalAddress (interfaces : List Interface) (owner : String) (address : Nat) : Prop :=
  ∃ interface ∈ interfaces, interface.device = owner ∧ interface.address = some address

lemma prior_projection_omits_recorded_loopback :
    ¬ priorProjectedLocalAddress [localIface "A"] "A" 2130706433 := by
  unfold priorProjectedLocalAddress
  native_decide
lemma corrected_projection_recognizes_recorded_loopback :
    namespaceLocalAddress [localIface "A"] "A" 2130706433 := by
  native_decide
def priorLocalZoneProjection : Interface := { localIface "A" with zone := .red }

lemma prior_local_zone_creates_false_red_source_obligation :
    ¬ ((none : Option String) = some "A/red-network" ↔
      ∃ interface ∈ [priorLocalZoneProjection], interface.id = "A:lo" ∧ interface.zone = .red ∧
        interface.isManagementNetwork = false ∧ interface.device ∈ (["A"] : List String)) := by
  native_decide
lemma corrected_local_zone_is_not_a_red_attachment : (localIface "A").zone ≠ .red := by
  native_decide
end TDN.Deployments.NamespaceLocalIpChecks

