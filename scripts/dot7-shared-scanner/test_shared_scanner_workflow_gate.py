"""Pure source-context and exact-host proof negative tests. No execution."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import shared_scanner_public_contract as contract
import shared_scanner_workflow_gate as g

HERE=Path(__file__).resolve().parent
SPEC=json.loads((HERE/"material.json").read_bytes())

class WorkflowGate(unittest.TestCase):
    def test_null_reviewed_pins_block_before_access(self):
        # Test the unapproved failure condition in an in-memory fixture,
        # regardless of the actual current checkout's approved controls.
        pins={key for key in SPEC if key.startswith("reviewed")}
        self.assertEqual(len(pins),9)
        spec={key:(None if key in pins else value) for key,value in SPEC.items()}
        with patch.object(g,"read_regular") as read:
            with self.assertRaises(contract.ContractError):g.approved_source_and_risk(spec,HERE)
            read.assert_not_called()

    def test_exact_public_context_current_preview(self):
        spec=json.loads((HERE/"material.json").read_bytes())
        files=g.exact_context(HERE,spec)
        self.assertEqual(set(files),set(g.CONTEXT_INPUTS))
        self.assertIn(b"GO111MODULE=off GOPROXY=off GOSUMDB=off",files["Dockerfile"])
        self.assertNotIn(b"/opt/scanner/bin/trivy --version",files["Dockerfile"])
        self.assertNotIn(b"\n/opt/scanner/bin/trivy --version |",files["build-scanner.sh"])
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp).resolve()/"public"
            records=g.prepare_private_context(out,spec,HERE)
            self.assertEqual(len(records),5)
            with self.assertRaises(contract.ContractError):g.prepare_private_context(out,spec,HERE)
        wrong=json.loads((HERE/"material.json").read_bytes())
        wrong["adaptedPublicRecipe"]["Dockerfile"]["sha256"]="f"*64
        with self.assertRaises(contract.ContractError):g.exact_context(HERE,wrong)

if __name__=="__main__":unittest.main()
