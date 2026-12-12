"""Transport and pagination hardening for the SOC 2 vendor connectors.

Redirect refusal, rate-limit classification, GitHub and Cloudflare pagination
with a hard page cap, Microsoft Graph nextLink validation and Retry-After, the
permission-aware Dependabot result, and path-parameter quoting. Fake transports
only: nothing here touches a network.
"""

import io
import json
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

from src.checks import github_dependabot_alerts
from src.checks.graph import GraphClient, GraphError
from src.integrations import http as http_module
from src.integrations.base import CredentialError, IntegrationError
from src.integrations.http import JsonHttpClient, RateLimitError
from src.integrations.providers import cloudflare as cloudflare_module
from src.integrations.providers import github as github_module
from src.integrations.providers.cloudflare import CloudflareClient
from src.integrations.providers.github import GitHubClient

SEAM = "src.integrations.http.open_url"


class Response:
    def __init__(self, body, headers=None, status=200):
        self.status = status
        self._body = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.headers = headers or {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, *_args):
        return self._body


def error(status, headers=None):
    return urllib.error.HTTPError("https://api.test/x", status, "s", headers or {}, io.BytesIO(b"{}"))


def client(**kwargs):
    sleeps = []
    http = JsonHttpClient("https://api.test", {"Authorization": "Bearer x"}, sleep=sleeps.append, **kwargs)
    return http, sleeps


class RedirectTests(unittest.TestCase):
    def test_the_redirect_handler_refuses_a_3xx(self):
        handler = http_module._RefuseRedirects()
        request = urllib.request.Request("https://api.test/x", headers={"Authorization": "Bearer x"})
        for code in (301, 302, 307, 308):
            with self.assertRaises(IntegrationError) as caught:
                handler.redirect_request(request, None, code, "Found", {}, "https://evil.test/")
            self.assertEqual(caught.exception.kind, "redirect_refused")

    def test_the_shared_opener_uses_the_refusing_handler(self):
        handlers = [type(h) for h in http_module._OPENER.handlers]
        self.assertIn(http_module._RefuseRedirects, handlers)
        self.assertNotIn(urllib.request.HTTPRedirectHandler, handlers)

    def test_a_refused_redirect_is_not_retried_and_surfaces(self):
        http, _ = client()
        refusal = IntegrationError("redirect", kind="redirect_refused", status=302)
        with patch(SEAM, side_effect=refusal) as opener:
            with self.assertRaises(IntegrationError) as caught:
                http.get("/x")
        self.assertEqual(caught.exception.kind, "redirect_refused")
        self.assertEqual(opener.call_count, 1)

    def test_an_oversized_provider_response_is_refused_not_held_in_memory(self):
        http, _ = client()
        with patch.object(http_module, "MAX_RESPONSE_BYTES", 16), \
                patch(SEAM, return_value=Response(b"x" * 17)) as opener:
            with self.assertRaises(IntegrationError) as caught:
                http.get("/x")
        self.assertEqual(caught.exception.kind, "response_too_large")
        self.assertEqual(opener.call_count, 1)

    def test_a_link_to_another_host_is_refused(self):
        http, _ = client()
        with patch(SEAM) as opener:
            with self.assertRaises(IntegrationError):
                http.get_page("https://evil.test/orgs/x/repos?page=2")
        opener.assert_not_called()


class RateLimitTests(unittest.TestCase):
    def test_a_403_with_no_quota_left_is_a_rate_limit_not_a_credential_error(self):
        http, sleeps = client()
        with patch(SEAM, side_effect=error(403, {"x-ratelimit-remaining": "0"})) as opener:
            with self.assertRaises(RateLimitError) as caught:
                http.get("/x")
        self.assertNotIsInstance(caught.exception, CredentialError)
        self.assertEqual(caught.exception.kind, "rate_limited")
        self.assertEqual(opener.call_count, 1)
        self.assertEqual(sleeps, [])

    def test_a_short_retry_after_is_honored_once(self):
        http, sleeps = client()
        with patch(SEAM, side_effect=[error(403, {"Retry-After": "5"}), Response({"ok": True})]) as opener:
            self.assertEqual(http.get("/x"), {"ok": True})
        self.assertEqual(sleeps, [5])
        self.assertEqual(opener.call_count, 2)

    def test_a_second_rate_limit_answer_is_not_retried_again(self):
        http, sleeps = client()
        with patch(SEAM, side_effect=[error(403, {"Retry-After": "5"}), error(403, {"Retry-After": "5"})]):
            with self.assertRaises(RateLimitError):
                http.get("/x")
        self.assertEqual(sleeps, [5])

    def test_a_long_retry_after_fails_without_waiting(self):
        http, sleeps = client()
        with patch(SEAM, side_effect=error(403, {"Retry-After": "120"})):
            with self.assertRaises(RateLimitError):
                http.get("/x")
        self.assertEqual(sleeps, [])

    def test_a_plain_403_is_still_a_credential_error(self):
        http, _ = client()
        with patch(SEAM, side_effect=error(403, {"x-ratelimit-remaining": "4999"})):
            with self.assertRaises(CredentialError):
                http.get("/x")

    def test_the_check_reports_check_failed_with_the_rate_limit_kind(self):
        github = GitHubClient.__new__(GitHubClient)
        github.organization = "org"
        github._http, _ = client()
        with patch(SEAM, side_effect=error(403, {"x-ratelimit-remaining": "0"})):
            result = github_dependabot_alerts.run(github)
        self.assertEqual(result.status, "check_failed")
        self.assertEqual(result.evidence["error_kind"], "rate_limited")
        self.assertIn("rate limit", result.error.lower())


def github_with(pages):
    """A GitHubClient over a real JsonHttpClient whose transport serves `pages`."""
    instance = GitHubClient.__new__(GitHubClient)
    instance.organization = "example-org"
    instance._http, _ = client()
    served = list(pages)
    urls = []

    def opener(request, timeout):
        urls.append(request.full_url)
        return served.pop(0)

    return instance, opener, urls


NEXT = '<https://api.test/orgs/example-org/repos?per_page=100&page=%d>; rel="next", <https://api.test/x>; rel="last"'


class GitHubPaginationTests(unittest.TestCase):
    def test_every_page_is_read_following_link_rel_next(self):
        instance, opener, urls = github_with([
            Response([{"name": "a"}], {"Link": NEXT % 2}),
            Response([{"name": "b"}], {"link": NEXT % 3}),
            Response([{"name": "c"}], {}),
        ])
        with patch(SEAM, side_effect=opener):
            repos = instance.list_repositories()
        self.assertEqual([r["name"] for r in repos], ["a", "b", "c"])
        self.assertEqual(len(urls), 3)
        self.assertIn("page=3", urls[2])

    def test_the_page_cap_fails_instead_of_returning_a_partial_list(self):
        instance, opener, _ = github_with([Response([{"name": "x"}], {"Link": NEXT % 2}) for _ in range(5)])
        with patch.object(github_module, "MAX_PAGES", 3), patch(SEAM, side_effect=opener):
            with self.assertRaises(IntegrationError) as caught:
                instance.list_repositories()
        self.assertEqual(caught.exception.kind, "pagination_limit")

    def test_hitting_the_cap_makes_the_check_failed_never_a_pass(self):
        instance, opener, _ = github_with([Response([{"name": "x", "archived": False}], {"Link": NEXT % 2}) for _ in range(5)])
        with patch.object(github_module, "MAX_PAGES", 2), patch(SEAM, side_effect=opener):
            result = github_dependabot_alerts.run(instance)
        self.assertEqual(result.status, "check_failed")
        self.assertEqual(result.evidence["error_kind"], "pagination_limit")

    def test_evidence_records_the_true_total_across_pages(self):
        class Paged:
            organization = "example-org"

            def list_repositories(self, per_page=100):
                return [{"name": "r%d" % i, "archived": i == 0, "permissions": {"admin": True}} for i in range(250)]

            def get_vulnerability_alerts_enabled(self, repository):
                return True

        result = github_dependabot_alerts.run(Paged())
        self.assertEqual(result.status, "pass")
        self.assertEqual(result.evidence["repositories_listed_total"], 250)
        self.assertEqual(result.evidence["repositories_checked"], 249)

    def test_a_non_list_page_is_malformed(self):
        instance, opener, _ = github_with([Response({"message": "x"})])
        with patch(SEAM, side_effect=opener):
            with self.assertRaises(IntegrationError):
                instance.list_repositories()


class CloudflarePaginationTests(unittest.TestCase):
    def cf(self, envelopes):
        instance = CloudflareClient.__new__(CloudflareClient)
        served = list(envelopes)
        params = []

        class Http:
            def get(self, path, p=None):
                params.append(p)
                return served.pop(0)

        instance._http = Http()
        return instance, params

    @staticmethod
    def envelope(items, page, total_pages, total_count):
        return {"success": True, "errors": [], "result": items,
                "result_info": {"page": page, "total_pages": total_pages, "total_count": total_count}}

    def test_all_pages_are_read(self):
        instance, params = self.cf([
            self.envelope([{"id": "1"}, {"id": "2"}], 1, 2, 3),
            self.envelope([{"id": "3"}], 2, 2, 3),
        ])
        self.assertEqual([z["id"] for z in instance.list_zones(per_page=2)], ["1", "2", "3"])
        self.assertEqual([p["page"] for p in params], [1, 2])

    def test_a_total_count_mismatch_is_an_error(self):
        instance, _ = self.cf([self.envelope([{"id": "1"}], 1, 1, 5)])
        with self.assertRaises(IntegrationError):
            instance.list_zones()

    def test_the_page_cap_fails_instead_of_returning_a_partial_list(self):
        instance, _ = self.cf([self.envelope([{"id": str(i)}], i, 99, 99) for i in range(1, 6)])
        with patch.object(cloudflare_module, "MAX_PAGES", 3):
            with self.assertRaises(IntegrationError) as caught:
                instance.list_zones()
        self.assertEqual(caught.exception.kind, "pagination_limit")

    def test_without_result_info_a_full_page_continues_and_a_short_page_stops(self):
        instance, params = self.cf([
            {"success": True, "result": [{"id": "1"}, {"id": "2"}]},
            {"success": True, "result": [{"id": "3"}]},
        ])
        self.assertEqual(len(instance.list_zones(per_page=2)), 3)
        self.assertEqual(len(params), 2)


class QuotingTests(unittest.TestCase):
    def test_github_path_parameters_are_quoted(self):
        instance = GitHubClient.__new__(GitHubClient)
        instance.organization = "o/../x"
        calls = []

        class Http:
            def get_status(self, path, params=None):
                calls.append(path)
                return 204

        instance._http = Http()
        instance.get_vulnerability_alerts_enabled("r?x=1#f/../y")
        self.assertEqual(calls, ["/repos/o%2F..%2Fx/r%3Fx%3D1%23f%2F..%2Fy/vulnerability-alerts"])

    def test_cloudflare_zone_ids_are_quoted(self):
        instance = CloudflareClient.__new__(CloudflareClient)
        calls = []

        class Http:
            def get(self, path, params=None):
                calls.append(path)
                return {"success": True, "result": {"id": "s", "value": "on"}}

        instance._http = Http()
        instance.get_zone_setting("z/../a?b", "always_use_https")
        self.assertEqual(calls, ["/zones/z%2F..%2Fa%3Fb/settings/always_use_https"])


class DependabotPermissionTests(unittest.TestCase):
    class Client:
        organization = "example-org"

        def __init__(self, repos, enabled=()):
            self.repos, self.enabled = repos, set(enabled)

        def list_repositories(self, per_page=100):
            return self.repos

        def get_vulnerability_alerts_enabled(self, repository):
            return repository in self.enabled

    def test_every_repository_answering_404_is_check_failed_with_a_permission_summary(self):
        result = github_dependabot_alerts.run(self.Client([{"name": "a"}, {"name": "b"}]))
        self.assertEqual(result.status, "check_failed")
        self.assertIn("permission", result.summary)

    def test_a_token_without_admin_on_a_repository_is_check_failed(self):
        repos = [{"name": "a", "permissions": {"admin": True}}, {"name": "b", "permissions": {"admin": False}}]
        result = github_dependabot_alerts.run(self.Client(repos, enabled=["a"]))
        self.assertEqual(result.status, "check_failed")
        self.assertEqual(result.evidence["repositories_token_lacks_admin"], ["b"])

    def test_a_genuine_gap_with_admin_is_still_a_fail(self):
        repos = [{"name": "a", "permissions": {"admin": True}}, {"name": "b", "permissions": {"admin": True}}]
        result = github_dependabot_alerts.run(self.Client(repos, enabled=["a"]))
        self.assertEqual(result.status, "fail")


class GraphHardeningTests(unittest.TestCase):
    def graph(self):
        sleeps = []
        instance = GraphClient("tenant", "client", client_secret_value="s", sleep=sleeps.append)
        instance._access_token = "t"
        instance._token_expires_at = 1e12
        return instance, sleeps

    def test_a_next_link_outside_graph_is_refused_and_never_requested(self):
        instance, _ = self.graph()
        page = Response({"value": [{"id": 1}], "@odata.nextLink": "https://evil.test/v1.0/users?x=1"})
        with patch(SEAM, side_effect=[page]) as opener:
            with self.assertRaises(GraphError):
                instance.get_all("/users")
        self.assertEqual(opener.call_count, 1)

    def test_a_graph_next_link_is_followed(self):
        instance, _ = self.graph()
        pages = [
            Response({"value": [{"id": 1}], "@odata.nextLink": "https://graph.microsoft.com/v1.0/users?$skip=1"}),
            Response({"value": [{"id": 2}]}),
        ]
        with patch(SEAM, side_effect=pages):
            self.assertEqual(instance.get_all("/users"), [{"id": 1}, {"id": 2}])

    def test_429_honors_retry_after_then_succeeds(self):
        instance, sleeps = self.graph()
        with patch(SEAM, side_effect=[error(429, {"Retry-After": "7"}), Response({"value": []})]):
            self.assertEqual(instance.get_all("/users"), [])
        self.assertEqual(sleeps, [7.0])

    def test_503_retries_are_bounded_and_retry_after_is_capped(self):
        instance, sleeps = self.graph()
        with patch(SEAM, side_effect=[error(503, {"Retry-After": "9999"})] * 5) as opener:
            with self.assertRaises(GraphError):
                instance.get_all("/users")
        self.assertEqual(opener.call_count, 3)
        self.assertTrue(all(wait <= 30 for wait in sleeps))

    def test_a_redirect_becomes_a_graph_error(self):
        instance, _ = self.graph()
        with patch(SEAM, side_effect=IntegrationError("redirect", kind="redirect_refused", status=302)):
            with self.assertRaises(GraphError):
                instance.get_all("/users")


if __name__ == "__main__":
    unittest.main()
