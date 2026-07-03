import unittest
from unittest.mock import patch

import server


class ServerSecurityTests(unittest.TestCase):
    def test_cp_origins_are_allowed_by_default(self):
        with patch.dict("os.environ", {}, clear=True):
            allowed = server.parse_allowed_origins("")

        self.assertTrue(server.is_origin_allowed("https://cp.octodemo.cloud", allowed))
        self.assertTrue(server.is_origin_allowed("https://cp.customer.example", allowed))
        self.assertFalse(server.is_origin_allowed("https://not-control-plane.example", allowed))

    def test_optional_api_token_accepts_bearer_or_header(self):
        self.assertTrue(server.is_authorized({"Authorization": "Bearer token"}, "token"))
        self.assertTrue(server.is_authorized({"X-API-Token": "token"}, "token"))
        self.assertFalse(server.is_authorized({"Authorization": "Bearer wrong"}, "token"))
        self.assertTrue(server.is_authorized({}, ""))


if __name__ == "__main__":
    unittest.main()
