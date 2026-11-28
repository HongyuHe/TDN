import TDN.Models.TableDrivenDataPlane

namespace TDN.DataPlaneForwarding

def ProducedSaTuple (c : DataPlaneModel) (token : EspSaTuple) : Prop :=
  ∃ iface association, association ∈ c.egressPolicies iface ∧
    ∃ state, state ∈ c.egressSAs iface ∧ saMatchesPolicy state association ∧
      token = association.saTuple state

def SameWireAssociation (a b : InstalledSa) : Prop :=
  a.spi = b.spi ∧ a.sender = b.sender ∧ a.receiver = b.receiver

def PeerTagAgreement (c : DataPlaneModel) : Prop :=
  ∀ sender outgoing, outgoing ∈ c.egressPolicies sender →
    ∀ sendState, sendState ∈ c.egressSAs sender → saMatchesPolicy sendState outgoing →
    ∀ receiver incoming, incoming ∈ c.ingressPolicies receiver →
    ∀ receiveState, receiveState ∈ c.ingressSAs receiver →
      saMatchesPolicy receiveState incoming → SameWireAssociation sendState receiveState →
      outgoing.tag = incoming.tag

def WireMatchesSaTuple (token : EspSaTuple) (state : InstalledSa) : Prop :=
  token.spi = state.spi ∧ token.sender = state.sender ∧ token.receiver = state.receiver

theorem wire_match_determines_annotated_sa_tuple {c : DataPlaneModel}
    (agreement : PeerTagAgreement c) {token : EspSaTuple} (produced : ProducedSaTuple c token)
    (receiver : Nat) (incoming : IpsecPolicy) (configured : incoming ∈ c.ingressPolicies receiver)
    (state : InstalledSa) (installed : state ∈ c.ingressSAs receiver)
    (bound : saMatchesPolicy state incoming) (wire : WireMatchesSaTuple token state) :
    token = incoming.saTuple state := by
  obtain ⟨sender, outgoing, member, sendState, existsState, boundSend, equal⟩ := produced
  subst token
  have same : SameWireAssociation sendState state := wire
  have tags := agreement sender outgoing member sendState existsState boundSend
    receiver incoming configured state installed bound same
  cases outgoing
  cases incoming
  cases sendState
  cases state
  simp_all [IpsecPolicy.saTuple, SameWireAssociation]

def TableDrivenPeerTagAgreement (devices : List DeviceData) : Prop :=
  ∀ sending ∈ ({} : DeviceData) :: devices, ∀ outgoing ∈ sending.egressPolicies,
    ∀ sendState ∈ sending.states, saMatchesPolicy sendState outgoing →
    ∀ receiving ∈ ({} : DeviceData) :: devices, ∀ incoming ∈ receiving.ingressPolicies,
    ∀ receiveState ∈ receiving.states, saMatchesPolicy receiveState incoming →
      SameWireAssociation sendState receiveState → outgoing.tag = incoming.tag

instance (devices : List DeviceData) : Decidable (TableDrivenPeerTagAgreement devices) := by
  unfold TableDrivenPeerTagAgreement saMatchesPolicy SameWireAssociation
  infer_instance

theorem table_driven_peer_tag_agreement_sound (devices : List DeviceData) (ifaces : List IfaceData)
    (routes : List FibRoute) (links switches : List (Nat × Nat))
    (checked : TableDrivenPeerTagAgreement devices) :
    PeerTagAgreement (dataPlaneModelFromRecords devices ifaces routes links switches) := by
  intro sender outgoing member sendState installed bound receiver incoming configured receiveState present boundReceive same
  exact checked _ (device_at_member_or_default devices (ifaceAt ifaces sender).owner)
    outgoing member sendState installed bound
    _ (device_at_member_or_default devices (ifaceAt ifaces receiver).owner)
    incoming configured receiveState present boundReceive same

end TDN.DataPlaneForwarding
