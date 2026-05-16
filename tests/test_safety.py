import unittest

import requests

from apisec.exceptions import SafetyStop
from apisec.safety import RateLimitPolicy, SafetyMonitor


class SafetyTests(unittest.TestCase):
    def test_5xx_stops_immediately_when_configured(self):
        response = requests.Response()
        response.status_code = 500
        response.url = "https://example.test/boom"
        monitor = SafetyMonitor(RateLimitPolicy(
            delay_seconds=0,
            jitter_seconds=0,
            stop_on_5xx=True,
            max_consecutive_5xx=2,
        ))
        with self.assertRaises(SafetyStop):
            monitor.observe_response(response)

    def test_repeated_5xx_mode_still_available(self):
        response = requests.Response()
        response.status_code = 500
        response.url = "https://example.test/boom"
        monitor = SafetyMonitor(RateLimitPolicy(
            delay_seconds=0,
            jitter_seconds=0,
            stop_on_5xx=False,
            max_consecutive_5xx=2,
        ))
        monitor.observe_response(response)
        with self.assertRaises(SafetyStop):
            monitor.observe_response(response)


if __name__ == "__main__":
    unittest.main()
