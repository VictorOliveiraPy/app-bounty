import os
import tempfile
import textwrap
import unittest

from apisec.config import load_config


class ConfigTests(unittest.TestCase):
    def test_extends_deep_merges_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = os.path.join(tmp, "base.yaml")
            child = os.path.join(tmp, "child.yaml")
            with open(base, "w") as f:
                f.write(textwrap.dedent("""
                project:
                  name: base
                default_provider: etsy
                providers:
                  etsy:
                    class: apisec.providers.etsy:EtsyProvider
                    api_base: https://example.test
                    auth:
                      client_id_env: ETSY_KEYSTRING
                rate:
                  delay_seconds: 3
                  jitter_seconds: 1
                accounts: []
                """))
            with open(child, "w") as f:
                f.write(textwrap.dedent("""
                extends: base.yaml
                project:
                  name: child
                rate:
                  jitter_seconds: 0.2
                """))
            cfg = load_config(child)
            self.assertEqual(cfg.project_name, "child")
            self.assertEqual(cfg.rate_delay, 3)
            self.assertEqual(cfg.rate_jitter, 0.2)


if __name__ == "__main__":
    unittest.main()
