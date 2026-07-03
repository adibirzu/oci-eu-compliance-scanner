import unittest

from scanner import EUComplianceScanner


class FakeOCI:
    def __init__(self):
        self.tenancy = "ocid1.tenancy.oc1..example"
        self.region = "eu-frankfurt-1"
        self.region_scope = "subscribed"
        self.max_compartments = 0
        self.query_failures = []
        self.scan_regions = ["eu-frankfurt-1", "eu-amsterdam-1"]
        self.calls = []

    def query(self, args, timeout=90, region_override=None):
        self.calls.append((tuple(args), region_override))
        if args[:3] == ["iam", "compartment", "list"]:
            return [
                {"id": "ocid1.compartment.oc1..one", "lifecycle-state": "ACTIVE"},
                {"id": "ocid1.compartment.oc1..two", "lifecycle-state": "ACTIVE"},
            ]
        if args[:3] == ["logging", "log-group", "list"]:
            return [{"id": f"{region_override}:{args[-2]}"}]
        return []


class ScannerScopeTests(unittest.TestCase):
    def test_query_across_compartments_scans_all_compartments_and_regions(self):
        fake = FakeOCI()
        scanner = EUComplianceScanner(fake)

        items = scanner._query_across_compartments(["logging", "log-group", "list"])

        self.assertEqual(len(items), 6)
        self.assertEqual(
            sorted({region for _, region in fake.calls if region}),
            ["eu-amsterdam-1", "eu-frankfurt-1"],
        )

    def test_query_across_compartments_honors_explicit_safety_cap(self):
        fake = FakeOCI()
        fake.max_compartments = 1
        scanner = EUComplianceScanner(fake)

        items = scanner._query_across_compartments(["logging", "log-group", "list"])

        self.assertEqual(len(items), 2)


if __name__ == "__main__":
    unittest.main()
