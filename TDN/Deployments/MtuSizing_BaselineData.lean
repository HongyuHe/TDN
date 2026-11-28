import TDN.Deployments.MtuSizing_Records

namespace TDN.Deployments.MtuSizing_Baseline
open Compliance Requirements OuterToGray_DeviceModel MtuSizing_Records

set_option maxRecDepth 1000000

load_network_records capturedRoutes : CapturedRoutingRecords from "../../data/evidence/continuation/MtuSizing_Baseline.json" ["records"]

abbrev records := capturedRoutes.toRecords

load_network_records installations : List PublicSaRecord from "../../data/evidence/continuation/MtuSizing_Baseline.json" ["installations"]
load_network_records networks : List RedNetworkIdentity from "../../data/evidence/continuation/MtuSizing_Baseline.json" ["networks"]
load_network_records entries : List SourceEntry from "../../data/evidence/continuation/MtuSizing_Baseline.json" ["sourceEntries"]
load_network_records roles : List SizingRole from "../../data/evidence/continuation/MtuSizing_Baseline.json" ["sizingRoles"]
load_network_records attachments : List RedNetworkAttachment from "../../data/evidence/continuation/MtuSizing_Baseline.json" ["redNetworkAttachments"]
load_network_records epoch : String from "../../data/evidence/continuation/MtuSizing_Baseline.json" ["epoch"]

load_network_records linkPolicies : List (Nat × LinkAdmission.IfacePolicy) from "../../data/evidence/continuation/MtuSizing_Baseline.json" ["linkPolicies"]
load_network_records services : List ServiceRegistration from "../../data/evidence/continuation/MtuSizing_Baseline.json" ["services"]

load_network_records flows : List SourceFlow from "../../data/evidence/continuation/MtuSizing_Baseline.json" ["sourceFlows"]

end TDN.Deployments.MtuSizing_Baseline
