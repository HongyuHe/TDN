import TDN.Deployments.OuterToGray_DeviceModel
import TDN.Requirements.NormalizePerimeterAclRules
import TDN.Requirements.ExtractConfiguredTunnelPeers
import TDN.Requirements.PerimeterControlProtocolRules

namespace TDN.Deployments.Perimeter_DeviceModel
open Compliance Requirements Requirements.Msc OuterToGray_DeviceModel

structure FirewallBinding where
  firewall : String
  outer : String
  deriving DecidableEq

def redServiceLookup (endpoints : List RedServiceEndpoint) (inner : String)
    (address port : Nat) : Prop :=
  ∃ endpoint ∈ endpoints, endpoint.inner = inner ∧ endpoint.address = address ∧ endpoint.port = port

instance (endpoints : List RedServiceEndpoint) (inner : String) (address port : Nat) :
    Decidable (redServiceLookup endpoints inner address port) := by
  unfold redServiceLookup
  infer_instance

def registeredDeployment (records : Records) (services : List ServiceRegistration)
    (endpoints : List RedServiceEndpoint) (base : MscNetwork)
    (controls : List BoundaryControlFlow := []) : MscNetwork :=
  let net := records.deployment base
  MscNetwork.ofRecords net.devices net.interfaces
    { net.snapshot.toSnapshotObservations with services := services }
    { net.architecture.toMscPolicy with
      redService := redServiceLookup endpoints
      policyApproved := BoundaryControlApproval controls }

instance (records : Records) (services : List ServiceRegistration)
    (endpoints : List RedServiceEndpoint) (base : MscNetwork) (controls : List BoundaryControlFlow) (inner : String) (address port : Nat) :
    Decidable ((registeredDeployment records services endpoints base controls).redService inner address port) := by
  change Decidable (redServiceLookup endpoints inner address port)
  infer_instance

instance (records : Records) (services : List ServiceRegistration)
    (endpoints : List RedServiceEndpoint) (base : MscNetwork) (controls : List BoundaryControlFlow) :
    DecidableRel (registeredDeployment records services endpoints base controls).intendedPeer := by
  intro source destination
  change Decidable (∃ tunnel ∈ records.tunnels, tunnel.sender = source ∧ tunnel.receiver = destination)
  infer_instance

lemma every_declared_red_endpoint_is_bound (records : Records)
    (services : List ServiceRegistration) (endpoints : List RedServiceEndpoint) (base : MscNetwork)
    (controls : List BoundaryControlFlow := []) :
    ∀ endpoint ∈ endpoints, endpoint.Bound (registeredDeployment records services endpoints base controls) := by
  intro endpoint member
  exact ⟨endpoint, member, rfl, rfl, rfl⟩

def localOuter (bindings : List FirewallBinding) (firewall : String) : String :=
  ((bindings.find? (fun binding => binding.firewall == firewall)).map FirewallBinding.outer).getD
    "unlisted-local-Outer"

end TDN.Deployments.Perimeter_DeviceModel
