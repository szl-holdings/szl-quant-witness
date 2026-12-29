"""Run with Python -I in a clean venv, outside the checkout.

Copy this file and test/fixtures (as the sibling fixtures directory) there
after installing the wheel and the hash-pinned verification dependencies.
"""
import base64
import hashlib
import importlib.metadata
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import verify_observation as vo
import verify_witness as vw


FIXTURES = Path(__file__).resolve().parent / "fixtures"
PIN_SHA256 = {
    "observer_pubkey.json": "c1dd1d0c79b4ec961fb0fd60e8a3f097b1b5b5b1be21e213d8edba671c76421d",
    "engine_pubkey.json": "49d229951086d3f46a66db0f0c15417811d416c0ced35ab1987f8fb773c4c9c2",
    "rekor_pubkey.pem": "dce5ef715502ec9f3cdfd11f8cc384b31a6141023d3e7595e9908a81cb6241bd",
}


class InstalledWheelTests(unittest.TestCase):
    def run_cli(self, module, *paths):
        return subprocess.run(
            [sys.executable, "-I", "-m", module, *(str(path) for path in paths)],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )

    def test_default_pins_and_modules_belong_to_installed_wheel(self):
        self.assertNotEqual(sys.prefix, sys.base_prefix, "use a clean virtual environment")
        dist = importlib.metadata.distribution("szl-quant-witness")
        self.assertTrue(dist.read_text("RECORD"), "an installed wheel must have RECORD")
        recorded = {str(path): Path(dist.locate_file(path)).resolve() for path in dist.files}
        for module in (vo, vw):
            origin = Path(module.__file__).resolve(strict=True)
            self.assertEqual(origin, recorded[f"{module.__name__}.py"])
            self.assertTrue(origin.is_relative_to(Path(sys.prefix).resolve()))
        pins = (vo.DEFAULT_PIN, vw.DEFAULT_ENGINE_PIN, vo.DEFAULT_REKOR_PIN)
        self.assertEqual({path.name for path in pins}, set(PIN_SHA256))
        self.assertEqual(
            {name for name in recorded if name.startswith("keys/")},
            {f"keys/{name}" for name in PIN_SHA256},
        )
        for path in pins:
            with self.subTest(pin=path.name):
                self.assertEqual(path.resolve(strict=True), recorded[f"keys/{path.name}"])
                self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), PIN_SHA256[path.name])

    def test_published_observations_verify_with_default_pins_and_replay(self):
        paths = sorted(FIXTURES.glob("obs_*.observation.json"))
        self.assertEqual(len(paths), 6)
        result = self.run_cli("verify_observation", *paths)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(len(result.stdout.splitlines()), len(paths))
        for path in paths:
            self.assertIn(f"OK PREFIX_OK {path.name}", result.stdout)

    def test_missing_or_corrupt_default_resources_fail_closed(self):
        observation = FIXTURES / "obs_0422_1793154252851.observation.json"
        witness = FIXTURES / "witness_0425_1793212259840.receipt.json"
        cases = (
            (vo.DEFAULT_PIN, "verify_observation", observation),
            (vw.DEFAULT_ENGINE_PIN, "verify_witness", witness),
            (vo.DEFAULT_REKOR_PIN, "verify_observation", observation),
            (vo.DEFAULT_REKOR_PIN, "verify_witness", witness),
        )
        for pin, module, fixture in cases:
            original = pin.read_bytes()
            try:
                for state in ("missing", "corrupt"):
                    with self.subTest(pin=pin.name, module=module, state=state):
                        if state == "missing":
                            pin.unlink()
                        else:
                            pin.write_bytes(b"invalid public-key resource\n")
                        result = self.run_cli(module, fixture)
                        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                        self.assertIn("PIN-ERROR", result.stderr)
                        self.assertNotIn("OK ", result.stdout)
            finally:
                pin.write_bytes(original)

    def test_published_witnesses_verify_with_default_pins_and_replay(self):
        paths = sorted(FIXTURES.glob("witness_*.receipt.json"))
        self.assertEqual(len(paths), 4)
        result = self.run_cli("verify_witness", *paths)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(len(result.stdout.splitlines()), len(paths))
        for path in paths:
            anchor = "SET_ONLY" if path.name == "witness_0009_1784226998334.receipt.json" else "INCLUSION"
            self.assertIn(f"OK {anchor} {path.name}", result.stdout)

    def test_cli_refuses_modified_fixture_signatures(self):
        cases = (
            ("verify_observation", "obs_0422_1793154252851.observation.json"),
            ("verify_witness", "witness_0425_1793212259840.receipt.json"),
        )
        with tempfile.TemporaryDirectory() as tmp:
            for module, filename in cases:
                with self.subTest(module=module):
                    envelope = json.loads((FIXTURES / filename).read_text(encoding="utf-8"))
                    signature = bytearray(base64.b64decode(envelope["signatures"][0]["sig"], validate=True))
                    signature[0] ^= 1
                    envelope["signatures"][0]["sig"] = base64.b64encode(signature).decode("ascii")
                    path = Path(tmp) / filename
                    path.write_text(json.dumps(envelope), encoding="utf-8")
                    result = self.run_cli(module, path)
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    self.assertIn("signature verification failed: signature invalid", result.stdout)
                    self.assertNotIn("OK ", result.stdout)
                    self.assertNotIn("PIN-ERROR", result.stderr)


if __name__ == "__main__":
    unittest.main()
