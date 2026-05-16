import json
import os
import tempfile
import unittest
from unittest.mock import patch

from apisec.config import Config
from apisec.plugins.base import TestSpec
from apisec.runner import run_test


class RunnerSafetyTests(unittest.TestCase):
    def test_live_state_changing_request_is_forced_to_dry_run_without_confirmation(self):
        with tempfile.TemporaryDirectory() as tmp:
            token_file = os.path.join(tmp, "tokens.json")
            ids_file = os.path.join(tmp, "ids.json")
            log_file = os.path.join(tmp, "events.jsonl")
            with open(token_file, "w") as f:
                json.dump({"access_token": "token1234567890"}, f)
            with open(ids_file, "w") as f:
                json.dump({"B": {"listing_ids_active": [123]}}, f)
            cfg = Config(raw={
                "project": {"name": "test"},
                "default_provider": "etsy",
                "providers": {
                    "etsy": {
                        "class": "apisec.providers.etsy:EtsyProvider",
                        "api_base": "https://example.test",
                        "auth": {
                            "client_id_env": "ETSY_KEYSTRING",
                            "required_headers": {"x-api-key": "${client_id}"},
                        },
                    },
                },
                "accounts": [
                    {"label": "A", "role": "actor", "token_file": token_file},
                    {"label": "B", "role": "target", "token_file": token_file},
                ],
                "ids_file": ids_file,
                "logging": {"jsonl_file": log_file},
            }, path=os.path.join(tmp, "config.yaml"))
            spec = TestSpec(
                test_id="WRITE-01",
                name="write guard",
                hypothesis="writes require confirmation",
                owasp_category="API5",
                severity_guess="P1",
                method="PATCH",
                path_template="/listings/{B.listing_ids_active[0]}",
            )
            with patch.dict(os.environ, {"ETSY_KEYSTRING": "key1234567890"}):
                event = run_test(spec, cfg, dry_run=False,
                                 allow_state_change=False)
            self.assertEqual(event["mode"], "dry-run-forced")
            self.assertEqual(event["verdict"], "DRY_RUN")


if __name__ == "__main__":
    unittest.main()
