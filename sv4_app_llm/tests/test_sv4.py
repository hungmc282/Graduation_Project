"""Unit tests for SV4 asset validation, durable storage, and report exports."""

import json
import tempfile
import unittest
from pathlib import Path

from sv1_data.service import load_dataset
from sv4_app_llm.config import PROJECT_ROOT
from sv4_app_llm.reports.export import export_json, export_markdown
from sv4_app_llm.service import validate_assets
from sv4_app_llm.services.analysis import analyze_dataset
from sv4_app_llm.storage.repository import get_record, list_records, save_record


class SV4Tests(unittest.TestCase):
    def asset(self):
        return {
            "asset_id": "A1",
            "name": "Web",
            "asset_type": None,
            "internet_facing": None,
            "criticality": None,
            "sensitive_data": None,
        }

    def test_unknown_and_invalid_assets(self):
        self.assertIsNone(validate_assets([self.asset()])[0]["criticality"])
        for change in (
            {"criticality": True},
            {"criticality": 6},
            {"internet_facing": "false"},
            {"name": " "},
        ):
            with self.assertRaises(ValueError):
                validate_assets([self.asset() | change])
        with self.assertRaises(ValueError):
            validate_assets([self.asset(), self.asset()])

    def test_durable_snapshots(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "history.sqlite3"
            data = {"assets": [self.asset()]}
            record_id = save_record("draft", "example", data, path)
            data["assets"].clear()
            self.assertEqual(len(get_record(record_id, path)["payload"]["assets"]), 1)
            self.assertEqual(len(list_records("draft", path)), 1)
            self.assertEqual(list_records("analysis", path), [])

    def test_reports_and_exports_on_live_analysis(self):
        dataset = load_dataset(PROJECT_ROOT / "sv3_risk/data/scenarios/chain").model_dump(
            mode="json"
        )
        envelope = analyze_dataset(dataset, ["DB01"])
        self.assertAlmostEqual(envelope["report"]["analysis"]["risk_before"], 41.2825)
        self.assertEqual(json.loads(export_json(envelope))["envelope"], envelope)
        text = export_markdown(envelope).decode()
        self.assertIn("HEURISTIC_INDEX", text)
        self.assertIn(envelope["report"]["analysis"]["analysis_id"], text)

        wrong = {"analysis_ids": ["wrong"]}
        with self.assertRaises(ValueError):
            export_markdown(envelope, wrong)
        with self.assertRaises(ValueError):
            export_json(envelope, wrong)


if __name__ == "__main__":
    unittest.main()
