#!/usr/bin/env python3
"""
OCI EU regulatory readiness scanner.

This scanner focuses on OCI capabilities that help demonstrate alignment with:
  - GDPR
  - NIS
  - NIS2
  - DORA
  - EU AI Act

It is a capability and control readiness scanner, not legal advice.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

VERSION = "0.1.0"
CONFIG_DIR = Path(__file__).parent / "config"
FRAMEWORK_IDS = ("gdpr", "nis", "nis2", "dora", "eu_ai_act")


def _load_json(name: str) -> dict[str, Any]:
    return json.loads((CONFIG_DIR / name).read_text(encoding="utf-8"))


FRAMEWORK_CATALOG = _load_json("framework_catalog.json")
OCI_CAPABILITY_MAP = _load_json("oci_capability_map.json")
ARTICLE_CATALOG = _load_json("article_catalog.json")


def _is_europe_region(region_name: str) -> bool:
    value = (region_name or "").lower()
    return value.startswith("eu-") or value.startswith("uk-")


@dataclass
class Check:
    check_id: str
    title: str
    domain: str
    compliant: bool
    severity: str = "medium"
    detail: str = ""
    findings: int = 0
    total: int = 1
    automation: str = "automated"
    frameworks: dict[str, list[str]] | None = None
    oci_services: list[str] | None = None
    guidance: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "check_id": self.check_id,
            "title": self.title,
            "domain": self.domain,
            "compliant": "Yes" if self.compliant else "No",
            "severity": self.severity,
            "detail": self.detail,
            "findings": self.findings,
            "total": self.total,
            "automation": self.automation,
            "frameworks": self.frameworks or {},
            "oci_services": self.oci_services or [],
            "guidance": self.guidance,
        }


class OCIClient:
    """Minimal OCI CLI wrapper."""

    def __init__(
        self,
        auth: str = "config",
        profile: str = "DEFAULT",
        tenancy: str = "",
        region: str = "",
        region_scope: str = "subscribed",
        max_compartments: int = 0,
    ):
        self.auth = auth
        self.profile = profile
        self.tenancy = tenancy
        self.region = region
        self.region_scope = region_scope
        self.max_compartments = max(0, max_compartments)
        self.query_failures: list[dict[str, str]] = []
        self._scan_regions_cache: list[str] | None = None
        self.cli = self._find_cli()

    @staticmethod
    def _find_cli() -> str:
        for candidate in ("/home/opc/.local/bin/oci", "/usr/local/bin/oci", "/usr/bin/oci"):
            if Path(candidate).exists():
                return candidate
        import shutil

        found = shutil.which("oci")
        if found:
            return found
        raise RuntimeError("OCI CLI not found. Install with: pip install oci-cli")

    def query(self, args: list[str], timeout: int = 90, region_override: str | None = None) -> list | dict | str:
        cmd = [self.cli] + args
        if self.auth == "instance_principal":
            cmd += ["--auth", "instance_principal"]
        else:
            cmd += ["--profile", self.profile]
        effective_region = self.region if region_override is None else region_override
        if effective_region:
            cmd += ["--region", effective_region]
        cmd += ["--output", "json"]

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            if result.returncode == 0 and result.stdout.strip():
                payload = json.loads(result.stdout)
                return payload.get("data", payload)
            if result.returncode != 0:
                self._record_failure(args, effective_region, result.stderr)
        except (subprocess.TimeoutExpired, json.JSONDecodeError):
            self._record_failure(args, effective_region, "OCI CLI timed out or returned invalid JSON")
            return []
        except Exception as exc:
            self._record_failure(args, effective_region, str(exc))
            return []
        return []

    def _record_failure(self, args: list[str], region: str, error: str) -> None:
        self.query_failures.append(
            {
                "command": " ".join(args[:4]),
                "region": region or self.region or "",
                "error": (error or "").strip()[:300],
            }
        )
        if len(self.query_failures) > 100:
            self.query_failures.pop(0)

    @property
    def scan_regions(self) -> list[str]:
        if self._scan_regions_cache is not None:
            return self._scan_regions_cache
        if self.region_scope == "current":
            self._scan_regions_cache = [self.region] if self.region else [""]
            return self._scan_regions_cache

        regions = []
        subscriptions = self.query(["iam", "region-subscription", "list", "--tenancy-id", self.tenancy])
        if isinstance(subscriptions, list):
            for item in subscriptions:
                name = item.get("region-name") or item.get("regionName") or item.get("region_name")
                status = (item.get("status") or item.get("lifecycle-state") or "").upper()
                if name and status in ("", "READY", "ACTIVE"):
                    regions.append(name)
        if not regions and self.region:
            regions = [self.region]
        if not regions:
            regions = [""]
        self._scan_regions_cache = sorted(set(regions))
        return self._scan_regions_cache


class EUComplianceScanner:
    def __init__(self, client: OCIClient):
        self.oci = client
        self.tenancy = client.tenancy
        self.results: list[Check] = []
        self._compartments: list[str] | None = None
        self._users: list[dict] | None = None
        self._policies: list[dict] | None = None
        self._region_subscriptions: list[dict] | None = None
        self._auth_policy: dict | None = None
        self._vaults: list[dict] | None = None
        self._bastions: list[dict] | None = None
        self._alarms: list[dict] | None = None
        self._log_groups: list[dict] | None = None
        self._service_connectors: list[dict] | None = None
        self._api_gateways: list[dict] | None = None
        self._waf_policies: list[dict] | None = None
        self._data_safe_targets: list[dict] | None = None
        self._vss_targets: list[dict] | None = None
        self._cloud_guard_cfg: dict | None = None
        self._full_stack_dr: list[dict] | None = None
        self._buckets: list[dict] | None = None
        self._ai_projects: list[dict] | None = None

    def add(self, check_id: str, title: str, domain: str, compliant: bool, **kwargs: Any) -> None:
        self.results.append(Check(check_id, title, domain, compliant, **kwargs))

    @property
    def compartments(self) -> list[str]:
        if self._compartments is None:
            items = self.oci.query(["iam", "compartment", "list", "--compartment-id", self.tenancy, "--all"])
            ids = [self.tenancy]
            if isinstance(items, list):
                ids.extend(
                    item["id"]
                    for item in items
                    if item.get("lifecycle-state") == "ACTIVE" and item.get("id")
                )
            self._compartments = ids
        return self._compartments

    @property
    def users(self) -> list[dict]:
        if self._users is None:
            items = self.oci.query(["iam", "user", "list", "--compartment-id", self.tenancy, "--all"])
            self._users = items if isinstance(items, list) else []
        return self._users

    @property
    def policies(self) -> list[dict]:
        if self._policies is None:
            items = self.oci.query(["iam", "policy", "list", "--compartment-id", self.tenancy, "--all"])
            self._policies = items if isinstance(items, list) else []
        return self._policies

    @property
    def region_subscriptions(self) -> list[dict]:
        if self._region_subscriptions is None:
            items = self.oci.query(["iam", "region-subscription", "list", "--tenancy-id", self.tenancy])
            self._region_subscriptions = items if isinstance(items, list) else []
        return self._region_subscriptions

    @property
    def authentication_policy(self) -> dict:
        if self._auth_policy is None:
            item = self.oci.query(["iam", "authentication-policy", "get", "--compartment-id", self.tenancy])
            self._auth_policy = item if isinstance(item, dict) else {}
        return self._auth_policy

    def _query_across_compartments(self, args: list[str], max_compartments: int | None = None) -> list[dict]:
        all_items: list[dict] = []
        compartments = self.compartments
        explicit_limit = getattr(self.oci, "max_compartments", 0)
        if explicit_limit > 0:
            compartments = compartments[:explicit_limit]
        for region in getattr(self.oci, "scan_regions", [""]):
            for compartment_id in compartments:
                items = self.oci.query(
                    args + ["--compartment-id", compartment_id, "--all"],
                    region_override=region,
                )
                if isinstance(items, list):
                    all_items.extend(items)
        return all_items

    @property
    def vaults(self) -> list[dict]:
        if self._vaults is None:
            self._vaults = self._query_across_compartments(["kms", "vault", "list"])
        return self._vaults

    @property
    def bastions(self) -> list[dict]:
        if self._bastions is None:
            self._bastions = self._query_across_compartments(["bastion", "bastion", "list"])
        return self._bastions

    @property
    def alarms(self) -> list[dict]:
        if self._alarms is None:
            self._alarms = self._query_across_compartments(["monitoring", "alarm", "list"])
        return self._alarms

    @property
    def log_groups(self) -> list[dict]:
        if self._log_groups is None:
            self._log_groups = self._query_across_compartments(["logging", "log-group", "list"])
        return self._log_groups

    @property
    def service_connectors(self) -> list[dict]:
        if self._service_connectors is None:
            self._service_connectors = self._query_across_compartments(["sch", "service-connector", "list"])
        return self._service_connectors

    @property
    def api_gateways(self) -> list[dict]:
        if self._api_gateways is None:
            self._api_gateways = self._query_across_compartments(["apigateway", "gateway", "list"])
        return self._api_gateways

    @property
    def waf_policies(self) -> list[dict]:
        if self._waf_policies is None:
            self._waf_policies = self._query_across_compartments(["waas", "waas-policy", "list"])
        return self._waf_policies

    @property
    def data_safe_targets(self) -> list[dict]:
        if self._data_safe_targets is None:
            self._data_safe_targets = self._query_across_compartments(["data-safe", "target-database", "list"])
        return self._data_safe_targets

    @property
    def vulnerability_scan_targets(self) -> list[dict]:
        if self._vss_targets is None:
            host_targets = self._query_across_compartments(["vulnerability-scanning", "host", "scan", "target", "list"])
            container_targets = self._query_across_compartments(["vulnerability-scanning", "container", "scan", "target", "list"])
            self._vss_targets = host_targets + container_targets
        return self._vss_targets

    @property
    def cloud_guard_configuration(self) -> dict:
        if self._cloud_guard_cfg is None:
            item = self.oci.query(["cloud-guard", "configuration", "get"])
            self._cloud_guard_cfg = item if isinstance(item, dict) else {}
        return self._cloud_guard_cfg

    @property
    def full_stack_dr(self) -> list[dict]:
        if self._full_stack_dr is None:
            self._full_stack_dr = self._query_across_compartments(["disaster-recovery", "dr-protection-group", "list"])
        return self._full_stack_dr

    @property
    def buckets(self) -> list[dict]:
        if self._buckets is None:
            self._buckets = self._query_across_compartments(["os", "bucket", "list"], max_compartments=4)
        return self._buckets

    @property
    def ai_projects(self) -> list[dict]:
        if self._ai_projects is None:
            self._ai_projects = self._query_across_compartments(["data-science", "project", "list"], max_compartments=4)
        return self._ai_projects

    def _current_region(self) -> str:
        return self.oci.region or ""

    def _frameworks(self, **refs: list[str]) -> dict[str, list[str]]:
        return {key: value for key, value in refs.items() if value}

    def check_sovereignty(self) -> None:
        region = self._current_region()
        eu_regions = [
            item.get("region-name") or item.get("region_name") or item.get("region-key") or ""
            for item in self.region_subscriptions
        ]
        eu_regions = [value for value in eu_regions if _is_europe_region(value)]

        self.add(
            "EU-RES-01",
            "Primary deployment region is in the European residency perimeter",
            "Sovereignty & Residency",
            _is_europe_region(region),
            severity="high",
            detail=f"Current OCI region: {region or 'unknown'}",
            oci_services=["OCI EU public regions", "Oracle EU Sovereign Cloud", "Dedicated Region"],
            frameworks=self._frameworks(gdpr=["Art.5", "Art.25", "Art.44"], nis2=["Art.21"], dora=["Art.6"]),
            guidance="Keep regulated workloads in EU regional boundaries or use Oracle EU Sovereign Cloud / Dedicated Region where appropriate."
        )
        self.add(
            "EU-RES-02",
            "At least one European OCI region is subscribed for regulated deployment",
            "Sovereignty & Residency",
            len(eu_regions) > 0,
            severity="medium",
            detail=f"European subscriptions: {', '.join(sorted(eu_regions)) if eu_regions else 'none detected'}",
            findings=0 if eu_regions else 1,
            total=max(1, len(self.region_subscriptions)),
            oci_services=["OCI EU public regions"],
            frameworks=self._frameworks(gdpr=["Art.44"], nis=["Art.14"], nis2=["Art.21"], dora=["Art.11"]),
            guidance="Use EU or UK regions as the baseline landing zone for workloads that require regional control and low-friction regulator narratives."
        )
        self.add(
            "EU-RES-03",
            "Resilience pattern exists for European recovery scenarios",
            "Sovereignty & Residency",
            len(self.full_stack_dr) > 0 or len(eu_regions) >= 2,
            severity="medium",
            detail=f"Full Stack DR groups: {len(self.full_stack_dr)}; European subscribed regions: {len(eu_regions)}",
            oci_services=["Full Stack Disaster Recovery", "Recovery Service", "Cross-region backup patterns"],
            frameworks=self._frameworks(nis2=["Art.21"], dora=["Art.11", "Art.15"]),
            guidance="DORA and NIS2 both reward demonstrable resilience, recovery planning, and tested failover patterns."
        )

    def check_access_governance(self) -> None:
        mfa_disabled = [user for user in self.users if not user.get("is-mfa-activated")]
        password_policy = self.authentication_policy.get("password-policy", {})
        min_len = int(password_policy.get("minimum-password-length", 0) or 0)

        broad_policy_count = 0
        for policy in self.policies:
            for statement in policy.get("statements", []):
                stmt = statement.lower()
                if "manage all-resources in tenancy" in stmt or "manage all-resources in compartment" in stmt:
                    broad_policy_count += 1

        self.add(
            "EU-IAM-01",
            "MFA is enabled for OCI users",
            "Access Governance",
            len(mfa_disabled) == 0 if self.users else True,
            severity="high",
            detail=f"{len(mfa_disabled)} users without MFA out of {len(self.users)} users",
            findings=len(mfa_disabled),
            total=max(1, len(self.users)),
            oci_services=["OCI IAM"],
            frameworks=self._frameworks(gdpr=["Art.32"], nis=["Art.14"], nis2=["Art.21"], dora=["Art.6"], eu_ai_act=["Art.15"]),
            guidance="For regulated admin surfaces, enforce MFA and pair it with network restrictions or federated IdP controls."
        )
        self.add(
            "EU-IAM-02",
            "Authentication policy enforces strong password length",
            "Access Governance",
            min_len >= 14,
            severity="medium",
            detail=f"Configured minimum password length: {min_len}",
            findings=0 if min_len >= 14 else 1,
            total=1,
            oci_services=["OCI IAM"],
            frameworks=self._frameworks(gdpr=["Art.25", "Art.32"], nis2=["Art.21"], dora=["Art.6"]),
            guidance="Use 14+ characters and prefer federation so regulated access is centralized and reviewable."
        )
        self.add(
            "EU-IAM-03",
            "Administrative access is brokered through Bastion or equivalent controlled entry point",
            "Access Governance",
            len(self.bastions) > 0,
            severity="medium",
            detail=f"Bastion instances discovered: {len(self.bastions)}",
            oci_services=["Bastion"],
            frameworks=self._frameworks(nis2=["Art.21"], dora=["Art.6"], gdpr=["Art.32"]),
            guidance="Use Bastion for time-bound private access instead of broad public ingress to management surfaces."
        )
        self.add(
            "EU-IAM-04",
            "Tenancy avoids obvious over-broad all-resource management policies",
            "Access Governance",
            broad_policy_count == 0,
            severity="high",
            detail=f"Broad all-resource management statements detected: {broad_policy_count}",
            findings=broad_policy_count,
            total=max(1, len(self.policies)),
            oci_services=["OCI IAM", "Oracle Access Governance"],
            frameworks=self._frameworks(gdpr=["Art.25", "Art.32"], nis2=["Art.21"], dora=["Art.6"], eu_ai_act=["Art.15"]),
            guidance="Reduce tenancy-wide manage privileges and implement periodic access reviews for privileged groups."
        )

    def check_data_protection(self) -> None:
        audit_cfg = self.oci.query(["audit", "configuration", "get", "--compartment-id", self.tenancy])
        retention = int(audit_cfg.get("retention-period-days", 0) or 0) if isinstance(audit_cfg, dict) else 0
        public_buckets = [
            bucket for bucket in self.buckets
            if bucket.get("public-access-type", "NoPublicAccess") != "NoPublicAccess"
        ]
        unversioned = [bucket for bucket in self.buckets if bucket.get("versioning") != "Enabled"]

        self.add(
            "EU-DATA-01",
            "Vault or KMS is available for customer-controlled key management",
            "Data Protection & Privacy",
            len(self.vaults) > 0,
            severity="high",
            detail=f"Vaults discovered: {len(self.vaults)}",
            oci_services=["Vault", "Key Management"],
            frameworks=self._frameworks(gdpr=["Art.25", "Art.32"], nis2=["Art.21"], dora=["Art.6"], eu_ai_act=["Art.15"]),
            guidance="Customer-managed keys strengthen both privacy and operational resilience narratives, especially for sensitive workloads."
        )
        self.add(
            "EU-DATA-02",
            "Oracle Data Safe is configured for database security assessment and data controls",
            "Data Protection & Privacy",
            len(self.data_safe_targets) > 0,
            severity="medium",
            detail=f"Data Safe targets discovered: {len(self.data_safe_targets)}",
            oci_services=["Data Safe"],
            frameworks=self._frameworks(gdpr=["Art.25", "Art.30", "Art.32"], nis2=["Art.21"], dora=["Art.6"]),
            guidance="Data Safe helps with discovery, masking, security assessment, and activity auditing evidence around regulated databases."
        )
        self.add(
            "EU-DATA-03",
            "Audit retention is set to at least 365 days",
            "Data Protection & Privacy",
            retention >= 365,
            severity="high",
            detail=f"Audit retention: {retention} days",
            findings=0 if retention >= 365 else 1,
            total=1,
            oci_services=["Audit"],
            frameworks=self._frameworks(gdpr=["Art.30", "Art.32", "Art.33"], nis=["Art.14"], nis2=["Art.23"], dora=["Art.17"], eu_ai_act=["Art.12"]),
            guidance="Longer audit retention helps with incident investigations, supervisory evidence, and AI logging obligations."
        )
        self.add(
            "EU-DATA-04",
            "Object Storage buckets are private by default",
            "Data Protection & Privacy",
            len(public_buckets) == 0,
            severity="high",
            detail=f"Public buckets detected: {len(public_buckets)} of {len(self.buckets)} discovered buckets",
            findings=len(public_buckets),
            total=max(1, len(self.buckets)),
            oci_services=["Object Storage", "Security Zones"],
            frameworks=self._frameworks(gdpr=["Art.5", "Art.25", "Art.32"], nis2=["Art.21"], dora=["Art.6"]),
            guidance="Public buckets are a frequent governance and privacy failure mode; keep storage private and use signed or proxied access patterns."
        )
        self.add(
            "EU-DATA-05",
            "Object Storage versioning is enabled for traceability and recovery",
            "Data Protection & Privacy",
            len(unversioned) == 0 if self.buckets else True,
            severity="medium",
            detail=f"Unversioned buckets detected: {len(unversioned)} of {len(self.buckets)}",
            findings=len(unversioned),
            total=max(1, len(self.buckets)),
            oci_services=["Object Storage"],
            frameworks=self._frameworks(gdpr=["Art.5", "Art.32"], nis2=["Art.21"], dora=["Art.11"], eu_ai_act=["Art.12"]),
            guidance="Versioning supports provenance, rollback, and evidence preservation across security and AI governance workflows."
        )

    def check_monitoring(self) -> None:
        cloud_guard_status = str(self.cloud_guard_configuration.get("status", "")).upper()
        log_analytics_namespaces = self.oci.query(["log-analytics", "namespace", "list"])
        namespaces = log_analytics_namespaces if isinstance(log_analytics_namespaces, list) else []

        self.add(
            "EU-MON-01",
            "Cloud Guard is enabled for posture and threat monitoring",
            "Security Operations & Observability",
            cloud_guard_status == "ENABLED",
            severity="high",
            detail=f"Cloud Guard status: {cloud_guard_status or 'unknown'}",
            oci_services=["Cloud Guard", "Security Zones"],
            frameworks=self._frameworks(nis=["Art.14"], nis2=["Art.21"], dora=["Art.6"], eu_ai_act=["Art.15"]),
            guidance="Cloud Guard gives you continuous posture findings and threat signals that are presentation-friendly for regulated demos."
        )
        self.add(
            "EU-MON-02",
            "Logging foundation exists through OCI Logging or Log Analytics",
            "Security Operations & Observability",
            len(self.log_groups) > 0 or len(namespaces) > 0,
            severity="high",
            detail=f"Log groups: {len(self.log_groups)}; Log Analytics namespaces: {len(namespaces)}",
            oci_services=["Logging", "Log Analytics"],
            frameworks=self._frameworks(gdpr=["Art.30", "Art.32", "Art.33"], nis2=["Art.21", "Art.23"], dora=["Art.17"], eu_ai_act=["Art.12"]),
            guidance="Security and observability narratives land better when logs are centralized, searchable, and retained with clear ownership."
        )
        self.add(
            "EU-MON-03",
            "Service Connector Hub is available for log and event routing",
            "Security Operations & Observability",
            len(self.service_connectors) > 0,
            severity="medium",
            detail=f"Service connectors discovered: {len(self.service_connectors)}",
            oci_services=["Service Connector Hub", "Logging", "Streaming", "Log Analytics"],
            frameworks=self._frameworks(nis2=["Art.21"], dora=["Art.6", "Art.17"]),
            guidance="Use Service Connector Hub to route evidence streams into Log Analytics, SIEM, archival storage, or custom processing."
        )
        self.add(
            "EU-MON-04",
            "Monitoring alarms exist for operational or security conditions",
            "Security Operations & Observability",
            len(self.alarms) > 0,
            severity="medium",
            detail=f"Monitoring alarms discovered: {len(self.alarms)}",
            oci_services=["Monitoring Alarms", "Notifications"],
            frameworks=self._frameworks(nis=["Art.14"], nis2=["Art.21", "Art.23"], dora=["Art.17"], eu_ai_act=["Art.15"]),
            guidance="Alarms are the simplest way to prove active monitoring and incident escalation readiness during a live demo."
        )

    def check_edge_and_resilience(self) -> None:
        self.add(
            "EU-EDGE-01",
            "Vulnerability scanning targets exist",
            "Resilience & Exposure Reduction",
            len(self.vulnerability_scan_targets) > 0,
            severity="medium",
            detail=f"Vulnerability scan targets discovered: {len(self.vulnerability_scan_targets)}",
            oci_services=["Vulnerability Scanning Service"],
            frameworks=self._frameworks(nis2=["Art.21"], dora=["Art.6"]),
            guidance="Continuous scanning helps support NIS2 and DORA hardening narratives and shortens time-to-remediation."
        )
        self.add(
            "EU-EDGE-02",
            "Internet-facing APIs can be fronted by WAF or API Gateway",
            "Resilience & Exposure Reduction",
            len(self.waf_policies) > 0 or len(self.api_gateways) > 0,
            severity="medium",
            detail=f"WAF policies: {len(self.waf_policies)}; API Gateways: {len(self.api_gateways)}",
            oci_services=["WAF", "API Gateway"],
            frameworks=self._frameworks(gdpr=["Art.32"], nis2=["Art.21"], dora=["Art.6"], eu_ai_act=["Art.15"]),
            guidance="For regulated workloads, front public APIs with WAF and use API Gateway controls for auth, throttling, and segmentation."
        )
        self.add(
            "EU-EDGE-03",
            "Recovery or failover capability is represented in OCI",
            "Resilience & Exposure Reduction",
            len(self.full_stack_dr) > 0,
            severity="medium",
            detail=f"Full Stack DR protection groups discovered: {len(self.full_stack_dr)}",
            oci_services=["Full Stack Disaster Recovery", "Recovery Service"],
            frameworks=self._frameworks(nis2=["Art.21"], dora=["Art.11", "Art.15"]),
            guidance="For DORA-heavy stories, a real failover or recovery-service artifact is stronger than a policy statement alone."
        )

    def check_ai_governance(self) -> None:
        tagged_projects = [
            project
            for project in self.ai_projects
            if project.get("defined-tags") or project.get("freeform-tags")
        ]
        compliant = (len(self.ai_projects) == 0) or (len(tagged_projects) == len(self.ai_projects) and len(self.log_groups) > 0)
        detail = (
            "No OCI Data Science projects detected; AI-specific obligations are likely limited."
            if not self.ai_projects
            else f"AI projects discovered: {len(self.ai_projects)}; tagged projects: {len(tagged_projects)}; log groups: {len(self.log_groups)}"
        )

        self.add(
            "EU-AI-01",
            "AI workloads are inventoried, tagged, and observable",
            "AI Governance Overlay",
            compliant,
            severity="medium",
            detail=detail,
            findings=0 if compliant else max(1, len(self.ai_projects) - len(tagged_projects)),
            total=max(1, len(self.ai_projects)),
            oci_services=["Data Science", "Logging", "Log Analytics", "IAM tags"],
            frameworks=self._frameworks(eu_ai_act=["Art.9", "Art.10", "Art.12", "Art.15"], gdpr=["Art.25", "Art.30"], nis2=["Art.21"]),
            guidance="When AI is in scope, keep projects tagged, logged, and mapped to accountable owners so EU AI Act and GDPR evidence is not scattered."
        )

    def run(self) -> dict[str, Any]:
        self.results = []
        self.check_sovereignty()
        self.check_access_governance()
        self.check_data_protection()
        self.check_monitoring()
        self.check_edge_and_resilience()
        self.check_ai_governance()

        passed = sum(1 for item in self.results if item.compliant)
        total = len(self.results)
        region = self._current_region()
        eu_regions = sorted(
            {
                item.get("region-name") or item.get("region_name") or item.get("region-key") or ""
                for item in self.region_subscriptions
                if _is_europe_region(item.get("region-name") or item.get("region_name") or item.get("region-key") or "")
            }
        )
        article_coverage = self._build_article_coverage()
        service_detail_map = self._build_service_detail_map()

        return {
            "framework": "EU_REGULATORY_READINESS",
            "scanner": "oci-eu-compliance-scanner",
            "version": VERSION,
            "scan_date": datetime.now(timezone.utc).isoformat(),
            "score": round((passed / total) * 100) if total else 0,
            "passed": passed,
            "failed": total - passed,
            "total": total,
            "checks": [item.to_dict() for item in self.results],
            "domain_scores": self._build_domain_scores(),
            "framework_scores": self._build_framework_scores(),
            "article_coverage": article_coverage,
            "service_detail_map": service_detail_map,
            "top_findings": [
                item.to_dict()
                for item in sorted(
                    [result for result in self.results if not result.compliant],
                    key=lambda result: {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(result.severity, 4)
                )[:8]
            ],
            "framework_catalog": FRAMEWORK_CATALOG["frameworks"],
            "supporting_frameworks": FRAMEWORK_CATALOG["supporting_frameworks"],
            "nis_delta": FRAMEWORK_CATALOG["nis_delta"],
            "reporting_obligations": self._build_reporting_obligations(article_coverage),
            "oci_capability_map": OCI_CAPABILITY_MAP["domains"],
            "scan_scope": self._scan_scope(),
            "sovereignty": {
                "current_region": region,
                "current_region_is_europe": _is_europe_region(region),
                "european_region_subscriptions": eu_regions,
                "eu_residency_ready": _is_europe_region(region) and len(eu_regions) > 0,
                "recommended_deployment_options": ["OCI EU public region", "Oracle EU Sovereign Cloud", "Dedicated Region"]
            },
            "disclaimer": "Capability readiness scanner only; legal applicability and sufficiency require compliance, privacy, risk, and legal review."
        }

    def _scan_scope(self) -> dict[str, Any]:
        explicit_limit = getattr(self.oci, "max_compartments", 0)
        compartments_scanned = min(len(self.compartments), explicit_limit) if explicit_limit else len(self.compartments)
        failures = getattr(self.oci, "query_failures", [])
        return {
            "tenancy": self.tenancy,
            "region_scope": getattr(self.oci, "region_scope", "current"),
            "regions_scanned": getattr(self.oci, "scan_regions", [""]),
            "compartments_discovered": len(self.compartments),
            "compartments_scanned": compartments_scanned,
            "max_compartments": explicit_limit,
            "full_compartment_visibility": explicit_limit == 0,
            "query_failures_count": len(failures),
            "query_failures_sample": failures[:10],
        }

    def _build_domain_scores(self) -> dict[str, dict[str, int]]:
        grouped: dict[str, list[Check]] = {}
        for result in self.results:
            grouped.setdefault(result.domain, []).append(result)
        scores: dict[str, dict[str, int]] = {}
        for domain, items in grouped.items():
            passed = sum(1 for item in items if item.compliant)
            total = len(items)
            scores[domain] = {
                "passed": passed,
                "total": total,
                "score": round((passed / total) * 100) if total else 0
            }
        return scores

    def _build_framework_scores(self) -> dict[str, dict[str, Any]]:
        scores: dict[str, dict[str, Any]] = {}
        for framework_id in FRAMEWORK_IDS:
            applicable = [
                item
                for item in self.results
                if framework_id in (item.frameworks or {}) and (item.frameworks or {}).get(framework_id)
            ]
            passed = sum(1 for item in applicable if item.compliant)
            total = len(applicable)
            meta = FRAMEWORK_CATALOG["frameworks"][framework_id]
            scores[framework_id] = {
                "title": meta["title"],
                "focus": meta["focus"],
                "score": round((passed / total) * 100) if total else 0,
                "passed": passed,
                "total": total,
                "refs": meta["refs"]
            }
        return scores

    def _build_article_coverage(self) -> dict[str, list[dict[str, Any]]]:
        article_coverage: dict[str, list[dict[str, Any]]] = {}
        for framework_id, articles in ARTICLE_CATALOG.get("frameworks", {}).items():
            entries: list[dict[str, Any]] = []
            for article_ref, meta in articles.items():
                mapped_checks = [
                    result
                    for result in self.results
                    if article_ref in ((result.frameworks or {}).get(framework_id) or [])
                ]
                passed = sum(1 for result in mapped_checks if result.compliant)
                total = len(mapped_checks)
                if total == 0:
                    status = "gap"
                    score = 0
                elif passed == total:
                    status = "covered"
                    score = 100
                elif passed > 0:
                    status = "partial"
                    score = round((passed / total) * 100)
                else:
                    status = "gap"
                    score = 0

                services = sorted({service for result in mapped_checks for service in (result.oci_services or [])})
                domains = sorted({result.domain for result in mapped_checks})
                entries.append(
                    {
                        "ref": article_ref,
                        "title": meta.get("title", ""),
                        "summary": meta.get("summary", ""),
                        "why_important": meta.get("why_important", ""),
                        "oci_story": meta.get("oci_story", ""),
                        "legal_basis": meta.get("legal_basis", ""),
                        "source_url": meta.get("source_url", ""),
                        "operator_responsibility": meta.get("operator_responsibility", ""),
                        "requirements": meta.get("requirements", []),
                        "evidence_examples": meta.get("evidence_examples", []),
                        "reporting_window": meta.get("reporting_window"),
                        "status": status,
                        "score": score,
                        "passed_checks": passed,
                        "total_checks": total,
                        "check_ids": [result.check_id for result in mapped_checks],
                        "check_titles": [result.title for result in mapped_checks],
                        "oci_services": services,
                        "domains": domains,
                        "domain_breakdown": self._build_article_domain_breakdown(mapped_checks),
                    }
                )
            article_coverage[framework_id] = entries
        return article_coverage

    @staticmethod
    def _build_article_domain_breakdown(checks: list[Check]) -> list[dict[str, Any]]:
        grouped: dict[str, list[Check]] = {}
        for check in checks:
            grouped.setdefault(check.domain, []).append(check)
        rows: list[dict[str, Any]] = []
        for domain, domain_checks in grouped.items():
            passed = sum(1 for check in domain_checks if check.compliant)
            total = len(domain_checks)
            rows.append(
                {
                    "domain": domain,
                    "passed": passed,
                    "total": total,
                    "score": round((passed / total) * 100) if total else 0,
                }
            )
        return sorted(rows, key=lambda row: row["domain"])

    def _build_service_detail_map(self) -> list[dict[str, Any]]:
        service_map: dict[str, dict[str, Any]] = {}
        for capability in OCI_CAPABILITY_MAP.get("domains", []):
            for service in capability.get("oci_services", []):
                row = service_map.setdefault(
                    service,
                    {
                        "service": service,
                        "domains": set(),
                        "supports": set(),
                        "why": [],
                        "checks": [],
                    },
                )
                row["domains"].add(capability.get("domain", ""))
                row["supports"].update(capability.get("supports", []))
                if capability.get("why"):
                    row["why"].append(capability["why"])

        for result in self.results:
            for service in result.oci_services or []:
                row = service_map.setdefault(
                    service,
                    {
                        "service": service,
                        "domains": set(),
                        "supports": set(),
                        "why": [],
                        "checks": [],
                    },
                )
                row["domains"].add(result.domain)
                row["supports"].update(
                    FRAMEWORK_CATALOG["frameworks"][framework_id]["title"]
                    for framework_id in (result.frameworks or {}).keys()
                    if framework_id in FRAMEWORK_CATALOG["frameworks"]
                )
                row["checks"].append(
                    {
                        "check_id": result.check_id,
                        "title": result.title,
                        "compliant": result.compliant,
                        "severity": result.severity,
                        "domain": result.domain,
                        "guidance": result.guidance,
                    }
                )

        items: list[dict[str, Any]] = []
        for service, meta in service_map.items():
            checks = meta["checks"]
            passed = sum(1 for check in checks if check["compliant"])
            total = len(checks)
            if total == 0:
                status = "reference"
                coverage_score = None
            elif passed == total:
                status = "covered"
                coverage_score = 100
            elif passed > 0:
                status = "partial"
                coverage_score = round((passed / total) * 100)
            else:
                status = "gap"
                coverage_score = 0
            items.append(
                {
                    "service": service,
                    "domains": sorted(domain for domain in meta["domains"] if domain),
                    "supports": sorted(support for support in meta["supports"] if support),
                    "why": " ".join(dict.fromkeys(meta["why"])) if meta["why"] else "",
                    "status": status,
                    "coverage_score": coverage_score,
                    "passed_checks": passed,
                    "total_checks": total,
                    "checks": checks,
                }
            )
        return sorted(items, key=lambda item: item["service"].lower())

    @staticmethod
    def _build_reporting_obligations(article_coverage: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for framework_id, articles in article_coverage.items():
            framework_meta = FRAMEWORK_CATALOG["frameworks"].get(framework_id, {})
            for article in articles:
                if article.get("reporting_window"):
                    items.append(
                        {
                            "framework_id": framework_id,
                            "framework_title": framework_meta.get("title", framework_id),
                            "ref": article["ref"],
                            "title": article["title"],
                            "summary": article["summary"],
                            "reporting_window": article["reporting_window"],
                            "score": article["score"],
                            "status": article["status"],
                            "check_ids": article["check_ids"],
                        }
                    )
        return items


def main() -> None:
    parser = argparse.ArgumentParser(description="OCI EU compliance readiness scanner")
    parser.add_argument("--auth", default="config", choices=["config", "instance_principal"])
    parser.add_argument("--profile", default="DEFAULT")
    parser.add_argument("--tenancy", required=True)
    parser.add_argument("--region", default="")
    parser.add_argument("--region-scope", default=os.getenv("EU_COMPLIANCE_REGION_SCOPE", "subscribed"),
                        choices=["current", "subscribed"])
    parser.add_argument("--max-compartments", type=int,
                        default=int(os.getenv("EU_COMPLIANCE_MAX_COMPARTMENTS", "0")))
    parser.add_argument("--output", default="")
    args = parser.parse_args()

    scanner = EUComplianceScanner(
        OCIClient(
            auth=args.auth,
            profile=args.profile,
            tenancy=args.tenancy,
            region=args.region,
            region_scope=args.region_scope,
            max_compartments=args.max_compartments,
        )
    )
    results = scanner.run()
    payload = json.dumps(results, indent=2)
    if args.output:
        Path(args.output).write_text(payload, encoding="utf-8")
    else:
        print(payload)


if __name__ == "__main__":
    main()
