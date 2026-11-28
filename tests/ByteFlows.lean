import TDN.Deployments.SnapshotByteReplyChecks
import TDN.Models.BlockRepliesToLocalCiphertext
import TDN.Deployments.SnapshotByteEnclaveIsolation
import TDN.Deployments.ProfileShared_IsolationTrace
open TDN DataPlaneForwarding MultiProtocolForwarding
open TDN.Deployments.ProfileShared_EnclaveIsolation

abbrev B := ReassemblyOrigins.ByteOrigin Nat Nat Nat
def body : List B := [⟨65, 1, 1⟩, ⟨66, 1, 1⟩]
def ByteFlowTest.lts : Cslib.LTS (List (ByteFlows.PacketBytes TunnelForwardingState B)) (ByteFlows.ByteFlowAction TunnelForwardingAction) := ByteFlows.lts (DeviceDatapath.lts recordedModel) (Requirements.RedByteOrigin config redSources)
  PlainByteAssembly

lemma origin_bytes : ∀ byte ∈ body, Requirements.RedByteOrigin config redSources recordedState0.packetState byte := by
  intro byte member
  have origin : Requirements.MultiProtocolRedOrigin redSources recordedState0.packetState :=
    ⟨by native_decide, rfl, rfl, Or.inl ⟨rfl, _, rfl⟩⟩
  rcases List.mem_cons.mp member with rfl | rest
  · exact ⟨origin, by native_decide, rfl⟩
  · have same : byte = ⟨66, 1, 1⟩ := by simpa [body] using rest
    subst byte
    exact ⟨origin, by native_decide, rfl⟩

example : ∃ actions, ByteFlowTest.lts.MTr [] actions [⟨recordedState4.packetState, body⟩] := by
  have inject : ByteFlowTest.lts.Tr [] .inject [⟨recordedState0.packetState, body⟩] :=
    ByteFlows.ByteFlowStep.inject origin_bytes
  have prefixRun := ByteFlows.network_trace_on_one_carrier (DeviceDatapath.lts recordedModel)
    (Requirements.RedByteOrigin config redSources) PlainByteAssembly body recorded_source_to_first_link
  have splitStep : ByteFlowTest.lts.Tr [⟨recordedState4.packetState, body⟩] .split
      [⟨recordedState4.packetState, [⟨65, 1, 1⟩]⟩, ⟨recordedState4.packetState, [⟨66, 1, 1⟩]⟩] :=
    ByteFlows.ByteFlowStep.split (network := DeviceDatapath.lts recordedModel)
      (origin := Requirements.RedByteOrigin (Byte := Nat) config redSources)
      (canAssemble := PlainByteAssembly) (state := recordedState4.packetState) (bytes := body)
      (earlier := []) (later := [])
      (chunks := [[⟨65, 1, 1⟩], [⟨66, 1, 1⟩]]) rfl
  have compatible : PlainByteAssembly recordedState4.packetState recordedState4.packetState := by
    exact ⟨rfl, rfl, rfl, rfl, Or.inl ⟨_, rfl⟩⟩
  have assemblyStep : ByteFlowTest.lts.Tr
      [⟨recordedState4.packetState, [⟨65, 1, 1⟩]⟩, ⟨recordedState4.packetState, [⟨66, 1, 1⟩]⟩] .assemble
      [⟨recordedState4.packetState, body⟩] := by
    apply ByteFlows.ByteFlowStep.assemble (network := DeviceDatapath.lts recordedModel)
      (origin := Requirements.RedByteOrigin (Byte := Nat) config redSources)
      (canAssemble := PlainByteAssembly) (after := recordedState4.packetState)
      (earlier := []) (later := [])
      (packets := [⟨recordedState4.packetState, [⟨65, 1, 1⟩]⟩, ⟨recordedState4.packetState, [⟨66, 1, 1⟩]⟩])
    · simp
    · intro packet member
      simp only [List.mem_cons, List.not_mem_nil, or_false] at member
      rcases member with rfl | rfl <;> exact compatible
  exact ⟨_, .stepL inject (Cslib.LTS.MTr.comp _ prefixRun (.stepL splitStep (.stepL assemblyStep .refl)))⟩

-- Ciphertext is never converted into plaintext by the plaintext assembly operation.
example : ¬ PlainByteAssembly recordedState10.packetState recordedState4.packetState := by
  intro h
  have layers := h.2.2.2.1
  have encrypted : recordedState10.packetState.frame.body.protectionLayers ≠ [] := by native_decide
  exact encrypted layers

-- Assembly itself does not inspect domain or packet-identity annotations.
def noMoves : Cslib.LTS Unit Unit := ⟨fun _ _ _ => False⟩
def source (_s : Unit) (b : B) : Prop := b.domain = 1
def atSamePlace (_ _ : Unit) : Prop := True

example : (ByteFlows.lts noMoves source atSamePlace).Tr
    [⟨(), [⟨65, 1, 101⟩]⟩, ⟨(), [⟨66, 1, 202⟩]⟩] .assemble
    [⟨(), [⟨65, 1, 101⟩, ⟨66, 1, 202⟩]⟩] := by
  exact ByteFlows.ByteFlowStep.assemble (network := noMoves) (origin := source) (canAssemble := atSamePlace)
    (earlier := []) (later := [])
    (packets := [⟨(), [⟨65, 1, 101⟩]⟩, ⟨(), [⟨66, 1, 202⟩]⟩])
    (by simp) (by intros; trivial)

-- The useful path remains available in the combined gateway-response/byte-flow model.
example : ∃ actions, (ResponseByteFlows.lts (DeviceDatapath.lts recordedModel)
    (Requirements.nativeKernelResponses config TDN.Deployments.ProfileShared_DataPlane.responseGateways)
    (Requirements.RedByteOrigin config redSources) PlainByteAssembly).MTr [] actions
      [⟨.network recordedState4.packetState, body⟩] := by
  have path := EncryptedResponseGuards.network_trace_in_response_system (DeviceDatapath.lts recordedModel)
    (Requirements.nativeKernelResponses config TDN.Deployments.ProfileShared_DataPlane.responseGateways)
    recorded_source_to_first_link
  have lifted := ByteFlows.network_trace_on_one_carrier
    (KernelResponses.lts (DeviceDatapath.lts recordedModel)
      (Requirements.nativeKernelResponses config TDN.Deployments.ProfileShared_DataPlane.responseGateways))
    (ResponseByteFlows.source (Requirements.RedByteOrigin config redSources))
    (ResponseByteFlows.assembly PlainByteAssembly) body path
  exact ⟨_, Cslib.LTS.MTr.stepL (ByteFlows.ByteFlowStep.inject origin_bytes) lifted⟩

-- Packet-list order cannot prevent selection of interleaved fragments for assembly.
example : (ByteFlows.lts noMoves source atSamePlace).Tr
    [⟨(), [⟨65, 1, 101⟩]⟩, ⟨(), [⟨90, 1, 999⟩]⟩, ⟨(), [⟨66, 1, 202⟩]⟩] .permute
    [⟨(), [⟨65, 1, 101⟩]⟩, ⟨(), [⟨66, 1, 202⟩]⟩, ⟨(), [⟨90, 1, 999⟩]⟩] := by
  exact ByteFlows.ByteFlowStep.permute (List.Perm.cons _ (List.Perm.swap _ _ []))

-- A copied prefix remains pending while the original packet can continue.
example : ByteFlowTest.lts.Tr [⟨recordedState4.packetState, body⟩] .copy
    [⟨recordedState4.packetState, body⟩, ⟨recordedState4.packetState, [⟨65, 1, 1⟩]⟩] := by
  apply ByteFlows.ByteFlowStep.copy (packet := ⟨recordedState4.packetState, body⟩)
  · simp
  · intro byte member
    simp only [List.mem_singleton] at member
    subst byte
    simp [body]
