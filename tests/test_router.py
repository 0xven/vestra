import unittest

from src.api.router import Router


class RouterTests(unittest.TestCase):
    def test_path_parameters_are_percent_decoded(self):
        # Control ids are org-namespaced with '::', which the client encodes.
        router = Router()
        router.add("PATCH", "/api/v1/controls/{control_id}", lambda request: (200, {}))
        _handler, params = router.resolve("PATCH", "/api/v1/controls/pci-dss-4-8.4.2%3A%3Aorg")
        self.assertEqual(params, {"control_id": "pci-dss-4-8.4.2::org"})

    def test_an_encoded_slash_stays_inside_one_segment(self):
        router = Router()
        router.add("GET", "/api/v1/things/{thing_id}", lambda request: (200, {}))
        _handler, params = router.resolve("GET", "/api/v1/things/a%2Fb")
        self.assertEqual(params, {"thing_id": "a/b"})


if __name__ == "__main__":
    unittest.main()
