import unittest
from unittest.mock import patch

import scanner


class TestSprint97OCSPReachability(unittest.TestCase):
    def test_timeout_is_soft_fail(self):
        # The probe goes through one guarded fetch (scanner._revocation_fetch); a timeout there is
        # reported as the fixed phrase the shared guard uses.
        with patch("scanner._revocation_fetch", return_value={"http_status": None, "error": "Timed out."}):
            r = scanner._probe_ocsp_post_endpoint("http://ocsp.example.test", timeout=0.01)
            self.assertFalse(r["reachable"])
            self.assertEqual(r["error"], "timeout")
            self.assertEqual(r["method"], "POST")
            self.assertIsNotNone(r["elapsed_ms"])

    def test_http_response_is_reachable_even_if_404(self):
        with patch("scanner._revocation_fetch", return_value={"http_status": 404, "error": "HTTP 404"}):
            r = scanner._probe_ocsp_post_endpoint("http://ocsp.example.test", timeout=0.5)
            self.assertTrue(r["reachable"])
            self.assertEqual(r["status_code"], 404)
            self.assertEqual(r["method"], "POST")
            self.assertIsNotNone(r["elapsed_ms"])


if __name__ == "__main__":
    unittest.main()
