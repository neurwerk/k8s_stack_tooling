"""Check search bounds and forward cleanup with synthetic failures."""

import io
from unittest import TestCase
from unittest.mock import Mock, patch

from opensearch_logs import main as logs


class LogTests(TestCase):
    def test_utc_window_and_namespace_restrict_search(self) -> None:
        args = logs.parser().parse_args(
            [
                "--namespace",
                "example",
                "--starts-at-utc",
                "2026-01-01T00:00:00Z",
                "--ends-at-utc",
                "2026-01-02T00:00:00Z",
            ]
        )
        filters = logs.search_body(args)["query"]["bool"]["filter"]
        self.assertIn({"term": {"kubernetes.namespace_name.keyword": "example"}}, filters)
        self.assertIn(
            {
                "range": {
                    "@timestamp": {
                        "gte": "2026-01-01T00:00:00+00:00",
                        "lte": "2026-01-02T00:00:00+00:00",
                    }
                }
            },
            filters,
        )
        args.ends_at_utc = args.starts_at_utc
        with self.assertRaises(logs.SearchError):
            logs.search_body(args)

    def test_rejects_out_of_range_page_before_context_selection(self) -> None:
        with (
            patch("sys.argv", ["opensearch-logs", "--offset", "9999", "--limit", "2"]),
            patch.object(logs, "selected_context") as select,
            self.assertRaisesRegex(SystemExit, "10000"),
        ):
            logs.main()
        select.assert_not_called()

    def test_failed_search_releases_forward_and_redacts_response(self) -> None:
        forward = Mock()
        forward.poll.return_value = None
        with (
            patch("sys.argv", ["opensearch-logs", "--context", "fixture"]),
            patch("shutil.which", return_value="/synthetic/kubectl"),
            patch.object(logs, "selected_context", return_value="fixture"),
            patch.object(logs, "service", return_value="search"),
            patch.object(logs, "credentials", return_value=("private-password", "private-ca")),
            patch.object(logs, "start_forward", return_value=(forward, 12345)),
            patch.object(logs, "ForwardedHTTPS") as connection,
            patch("sys.stderr", new_callable=io.StringIO) as errors,
            patch("sys.stdout", new_callable=io.StringIO) as output,
        ):
            response = connection.return_value.getresponse.return_value
            response.status = 403
            response.read.return_value = b"private-body"
            self.assertEqual(logs.main(), 1)
        self.assertEqual(output.getvalue(), "")
        self.assertIn("HTTP 403", errors.getvalue())
        self.assertNotIn("private-", errors.getvalue())
        connection.return_value.close.assert_called_once()
        forward.terminate.assert_called_once()
        forward.wait.assert_called_once()
