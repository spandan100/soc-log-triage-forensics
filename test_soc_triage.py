from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import soc_triage as soc
import static_artifact_triage as sat


class TestSOCTriage(unittest.TestCase):
    def test_log_correlation_and_static_triage(self) -> None:
        base = Path(__file__).resolve().parents[1]
        auth_alerts = soc.analyze_auth_log(base / "data" / "sample_auth.log")
        web_alerts = soc.analyze_web_log(base / "data" / "sample_web_access.log")

        cats = {a["category"] for a in auth_alerts + web_alerts}
        self.assertIn("SSH_COMPROMISE_AFTER_BRUTE_FORCE", cats)
        self.assertIn("WEB_SQL_INJECTION_PROBE", cats)
        self.assertIn("WEB_PATH_TRAVERSAL_PROBE", cats)

        forensics = sat.inspect_file(
            base / "data" / "sample_suspicious_script.txt",
            base / "data" / "sample_iocs.json",
        )
        self.assertGreaterEqual(len(forensics["matched_keywords"]), 2)


if __name__ == "__main__":
    unittest.main()
