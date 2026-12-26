import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import audit  # noqa: E402

SAMPLES = ROOT / "samples"
NETBOX_SAMPLE = SAMPLES / "netbox_snapshot.json"
OBSERVED_CSV_SAMPLE = SAMPLES / "observed.csv"
ANSIBLE_FACTS_SAMPLE = SAMPLES / "ansible_facts"


def _run_cli(args: list[str]) -> tuple[int, str, str]:
    stdout = io.StringIO()
    stderr = io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = audit.main(args)
    return code, stdout.getvalue(), stderr.getvalue()


class TestNetboxDriftAudit(unittest.TestCase):
    def test_sample_detects_all_four_drift_categories(self) -> None:
        code, out, err = _run_cli(
            [
                "--netbox-json",
                str(NETBOX_SAMPLE),
                "--source-csv",
                str(OBSERVED_CSV_SAMPLE),
                "--format",
                "json",
            ]
        )
        self.assertEqual(code, audit.EXIT_DRIFT)
        self.assertEqual(err, "")

        data = json.loads(out)
        self.assertEqual(data["netbox_count"], 6)
        self.assertEqual(data["observed_count"], 6)
        self.assertEqual(data["drift_count"], 4)
        self.assertEqual(
            data["summary"],
            {
                "missing_in_netbox": 1,
                "missing_in_source": 1,
                "ip_mismatch": 1,
                "status_mismatch": 1,
            },
        )

        by_key = {(f["category"], f["name"]): f for f in data["findings"]}
        self.assertIn(("missing_in_netbox", "srv-cache-01"), by_key)
        self.assertIn(("missing_in_source", "sw-access-04"), by_key)
        self.assertEqual(by_key[("ip_mismatch", "srv-db-01")]["netbox_value"], "10.20.1.30")
        self.assertEqual(by_key[("ip_mismatch", "srv-db-01")]["observed_value"], "10.20.1.35")
        self.assertEqual(by_key[("status_mismatch", "srv-web-02")]["netbox_value"], "planned")
        self.assertEqual(by_key[("status_mismatch", "srv-web-02")]["observed_value"], "active")

    def test_no_fail_on_drift_returns_zero(self) -> None:
        code, out, err = _run_cli(
            [
                "--netbox-json",
                str(NETBOX_SAMPLE),
                "--source-csv",
                str(OBSERVED_CSV_SAMPLE),
                "--no-fail-on-drift",
            ]
        )
        self.assertEqual(code, audit.EXIT_OK)
        self.assertEqual(err, "")
        self.assertIn("Drift items: 4", out)

    def test_clean_zero_drift_returns_zero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            nb_file = tmp_path / "netbox.json"
            csv_file = tmp_path / "observed.csv"

            nb_file.write_text(
                json.dumps(
                    {
                        "results": [
                            {
                                "name": "SW-CORE-01",
                                "status": {"value": "active"},
                                "primary_ip4": {"address": "10.20.1.10/24"},
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            csv_file.write_text(
                "name,ip,status\nsw-core-01,10.20.1.10,active\n",
                encoding="utf-8",
            )

            code, out, err = _run_cli(
                ["--netbox-json", str(nb_file), "--source-csv", str(csv_file)]
            )
            self.assertEqual(code, audit.EXIT_OK)
            self.assertEqual(err, "")
            self.assertIn("No drift detected.", out)

    def test_csv_bom_whitespace_and_cidr_normalization(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            nb_file = tmp_path / "netbox.json"
            csv_file = tmp_path / "observed_bom.csv"

            nb_file.write_text(
                json.dumps(
                    [
                        {
                            "name": "srv-app-01",
                            "status": "active",
                            "primary_ip4": {"address": "10.20.1.20/24"},
                        }
                    ]
                ),
                encoding="utf-8",
            )
            csv_file.write_text(
                " name , ip , status \n  SRV-APP-01  , 10.20.1.20/32 , ACTIVE \n",
                encoding="utf-8-sig",
            )

            code, out, err = _run_cli(
                ["--netbox-json", str(nb_file), "--source-csv", str(csv_file)]
            )
            self.assertEqual(code, audit.EXIT_OK)
            self.assertEqual(err, "")
            self.assertIn("Drift items: 0", out)

    def test_ansible_facts_dir_parsing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            nb_file = tmp_path / "netbox.json"
            nb_file.write_text(
                json.dumps(
                    {
                        "results": [
                            {
                                "name": "srv-app-01",
                                "status": {"value": "active"},
                                "primary_ip4": {"address": "10.20.1.20/24"},
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )

            code, out, err = _run_cli(
                [
                    "--netbox-json",
                    str(nb_file),
                    "--ansible-facts-dir",
                    str(ANSIBLE_FACTS_SAMPLE),
                ]
            )
            self.assertEqual(code, audit.EXIT_OK)
            self.assertEqual(err, "")
            self.assertIn("No drift detected.", out)

    def test_ansible_facts_dir_detects_ip_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            nb_file = tmp_path / "netbox.json"
            facts_dir = tmp_path / "facts"
            facts_dir.mkdir()

            nb_file.write_text(
                json.dumps(
                    {
                        "results": [
                            {
                                "name": "srv-app-02",
                                "status": {"value": "active"},
                                "primary_ip4": {"address": "10.20.1.21/24"},
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            (facts_dir / "srv-app-02.json").write_text(
                json.dumps(
                    {
                        "ansible_hostname": "srv-app-02",
                        "ansible_default_ipv4": {"address": "10.20.1.29"},
                    }
                ),
                encoding="utf-8",
            )

            code, out, err = _run_cli(
                [
                    "--netbox-json",
                    str(nb_file),
                    "--ansible-facts-dir",
                    str(facts_dir),
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(code, audit.EXIT_DRIFT)
            self.assertEqual(err, "")
            data = json.loads(out)
            self.assertEqual(data["drift_count"], 1)
            self.assertEqual(data["findings"][0]["category"], "ip_mismatch")
            self.assertEqual(data["findings"][0]["observed_value"], "10.20.1.29")

    def test_markdown_and_output_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "report.md"
            code, out, err = _run_cli(
                [
                    "--netbox-json",
                    str(NETBOX_SAMPLE),
                    "--source-csv",
                    str(OBSERVED_CSV_SAMPLE),
                    "--format",
                    "md",
                    "-o",
                    str(out_file),
                    "--no-fail-on-drift",
                ]
            )
            self.assertEqual(code, audit.EXIT_OK)
            self.assertEqual(out, "")
            self.assertEqual(err, "")

            content = out_file.read_text(encoding="utf-8")
            self.assertIn("## NetBox Drift Audit", content)
            self.assertIn("| Category | Device | NetBox | Observed |", content)
            self.assertIn("`missing_in_netbox`", content)
            self.assertIn("`missing_in_source`", content)
            self.assertIn("`ip_mismatch`", content)
            self.assertIn("`status_mismatch`", content)

    def test_missing_file_returns_error(self) -> None:
        code, out, err = _run_cli(
            [
                "--netbox-json",
                str(SAMPLES / "does_not_exist.json"),
                "--source-csv",
                str(OBSERVED_CSV_SAMPLE),
            ]
        )
        self.assertEqual(code, audit.EXIT_ERROR)
        self.assertEqual(out, "")
        self.assertIn("error:", err)

    def test_missing_token_for_api_returns_error(self) -> None:
        old_token = audit.os.environ.pop("NETBOX_TOKEN", None)
        try:
            code, out, err = _run_cli(
                [
                    "--netbox-url",
                    "https://netbox.example.invalid",
                    "--source-csv",
                    str(OBSERVED_CSV_SAMPLE),
                ]
            )
        finally:
            if old_token is not None:
                audit.os.environ["NETBOX_TOKEN"] = old_token
        self.assertEqual(code, audit.EXIT_ERROR)
        self.assertEqual(out, "")
        self.assertIn("NETBOX_TOKEN", err)


if __name__ == "__main__":
    unittest.main()
