import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scanner import EUComplianceScanner


class FakeClient:
    def __init__(self):
        self.auth = "config"
        self.profile = "DEFAULT"
        self.tenancy = "ocid1.tenancy.oc1..example"
        self.region = "eu-frankfurt-1"

    def query(self, args, timeout=90, region_override=None):
        key = tuple(args)
        mapping = {
            ("iam", "compartment", "list", "--compartment-id", self.tenancy, "--all"): [
                {"id": "ocid1.compartment.oc1..one", "lifecycle-state": "ACTIVE"}
            ],
            ("iam", "user", "list", "--compartment-id", self.tenancy, "--all"): [
                {"id": "u1", "is-mfa-activated": True}
            ],
            ("iam", "policy", "list", "--compartment-id", self.tenancy, "--all"): [],
            ("iam", "region-subscription", "list", "--tenancy-id", self.tenancy): [
                {"region-name": "eu-frankfurt-1"},
                {"region-name": "eu-amsterdam-1"}
            ],
            ("iam", "authentication-policy", "get", "--compartment-id", self.tenancy): {
                "password-policy": {"minimum-password-length": 14}
            },
            ("audit", "configuration", "get", "--compartment-id", self.tenancy): {
                "retention-period-days": 365
            },
            ("cloud-guard", "configuration", "get"): {"status": "ENABLED"},
            ("log-analytics", "namespace", "list"): [{"namespace-name": "demo"}]
        }
        if key in mapping:
            return mapping[key]
        if len(args) >= 3 and args[:3] == ["kms", "vault", "list"]:
            return [{"id": "vault1"}]
        if len(args) >= 3 and args[:3] == ["bastion", "bastion", "list"]:
            return [{"id": "b1"}]
        if len(args) >= 3 and args[:3] == ["monitoring", "alarm", "list"]:
            return [{"id": "alarm1"}]
        if len(args) >= 3 and args[:3] == ["logging", "log-group", "list"]:
            return [{"id": "lg1"}]
        if len(args) >= 3 and args[:3] == ["sch", "service-connector", "list"]:
            return [{"id": "sch1"}]
        if len(args) >= 3 and args[:3] == ["apigateway", "gateway", "list"]:
            return [{"id": "gw1"}]
        if len(args) >= 3 and args[:3] == ["waas", "waas-policy", "list"]:
            return [{"id": "waf1"}]
        if len(args) >= 3 and args[:3] == ["data-safe", "target-database", "list"]:
            return [{"id": "ds1"}]
        if len(args) >= 5 and args[:5] == ["vulnerability-scanning", "host", "scan", "target", "list"]:
            return [{"id": "vss1"}]
        if len(args) >= 5 and args[:5] == ["vulnerability-scanning", "container", "scan", "target", "list"]:
            return []
        if len(args) >= 4 and args[:4] == ["disaster-recovery", "dr-protection-group", "list"]:
            return [{"id": "dr1"}]
        if len(args) >= 3 and args[:3] == ["os", "bucket", "list"]:
            return [{"name": "private-bucket", "public-access-type": "NoPublicAccess", "versioning": "Enabled"}]
        if len(args) >= 3 and args[:3] == ["data-science", "project", "list"]:
            return [{"id": "proj1", "defined-tags": {"AIGov": {"Owner": "team"}}}]
        return []


def test_scanner_builds_framework_scores_and_sovereignty_block():
    scanner = EUComplianceScanner(FakeClient())
    results = scanner.run()

    assert results["framework"] == "EU_REGULATORY_READINESS"
    assert results["score"] >= 80
    assert results["framework_scores"]["gdpr"]["total"] > 0
    assert results["framework_scores"]["nis2"]["total"] >= results["framework_scores"]["nis"]["total"]
    assert results["sovereignty"]["current_region"] == "eu-frankfurt-1"
    assert results["sovereignty"]["eu_residency_ready"] is True
    assert results["nis_delta"]
    assert results["oci_capability_map"]
    assert results["article_coverage"]["gdpr"]
    assert any(article["ref"] == "Art.33" for article in results["article_coverage"]["gdpr"])
    assert any(item["framework_title"] == "GDPR" for item in results["reporting_obligations"])
    assert any(service["service"] == "OCI IAM" for service in results["service_detail_map"])
