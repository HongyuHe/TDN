import TDN.Import.CompiledDecide
import TDN.Requirements.MscComplianceSchema

/-! A closed representative for deployment fields that a concrete check does not use.
`close_check_with` checks definitional equality with the original parameterized goal.
Changing a field that affects the obligation therefore fails rather than specializing it. -/

namespace TDN.Deployments

open Compliance

def emptyInventoryForChecks : PacketProcessing.Inventory :=
  { ifaces := [], ifaceName := fun _ => "", componentName := fun _ => "",
    mkaPeers := [], macsecTunnel := fun _ => "",
    configuration :=
      { ip :=
          { routes := [], forwardRules := fun _ => [], inputRules := fun _ => [],
            outputRules := fun _ => [], forwardDefaultPolicy := fun _ => .deny,
            inputDefaultPolicy := fun _ => .deny, outputDefaultPolicy := fun _ => .deny,
            egressPolicies := fun _ => [], ingressPolicies := fun _ => [],
            egressSAs := fun _ => [], ingressSAs := fun _ => [],
            interfaceName := fun _ => "", owner := fun _ => 0,
            links := [], bridges := [],
            decideLocalAddress := fun _ _ => inferInstance,
            localAddress := fun _ _ => False, ifaceSecurityDomain := fun _ => none,
            canOriginateTraffic := fun _ => False },
        macsecPorts := [], l2Tunnels := [] } }

def emptyDeploymentForChecks : Compliance.MscNetwork :=
  (MscNetwork.ofRecords [] []
    { storedVPNKey := fun _ _ => False,
      isCertificateAuthenticated := fun _ => false,
      isPreSharedCAKAuthenticated := fun _ => false,
      processing := emptyInventoryForChecks }
    { tunnels := [],
      networks := [],
      centralManagementSite := none,
      networkAttachment := fun _ _ _ => False,
      keyManagementCA := fun _ _ => False,
      keyManagementGenerator := fun _ _ => False,
      innerUsesOuter := fun _ _ => False,
      intendedPeer := fun _ _ => False,
      policyApproved := fun _ _ => False,
      aoApproved := fun _ _ => False,
      reachableSource := fun _ _ => False,
      redService := fun _ _ _ => False,
      grayManagementService := fun _ _ => False,
      standaloneEncapsulator := fun _ => False,
      authority := ⟨fun _ => False, fun _ => False, fun _ => False, fun _ => False,
      fun _ => False, fun _ => False, fun _ => False⟩ })

end TDN.Deployments
