"""Classification checks on synthetic offline inventory records."""
import unittest

from scan_analysis import build_scan_result


class InventoryReviewTests(unittest.TestCase):
    def review(self, **fields):
        host = {"address": "192.0.2.54", "ports": [fields]}
        return build_scan_result({"hosts": [host]})

    def test_negative_or_ambiguous_script_statements_do_not_raise_high_alerts(self):
        for output, risk in [
            ("NOT VULNERABLE", "INFO"), ("State: NOT VULNERABLE", "INFO"),
            ("unable to determine if vulnerable", "INFO"),
            ("State: VULNERABLE", "HIGH"), ("\n VULNERABLE:\n details", "HIGH"),
        ]:
            with self.subTest(output=output):
                result = self.review(scripts=[{"output": output}])
                self.assertEqual(result["risk"], risk)

    def test_risk_requires_matching_product_and_version_on_open_service(self):
        for state, version, risk in [
            ("closed", "2.3.4", "INFO"), ("open", "2.3.40", "MEDIUM"),
            ("open", "2.3.4", "HIGH"),
        ]:
            with self.subTest(state=state, version=version):
                result = self.review(state=state, service="ftp", product="vsftpd", version=version)
                self.assertEqual(result["risk"], risk)

    def test_open_admin_and_database_services_are_review_items(self):
        for name in ["ssh", "redis"]:
            result = self.review(state="open", service=name, method="table")
            self.assertEqual(result["risk"], "LOW")
            self.assertEqual(result["findings"][0]["classification"], "potentially_insecure_configuration")
            self.assertEqual(result["findings"][0]["cves"], [])
