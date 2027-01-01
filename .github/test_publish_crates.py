import io
import json
import unittest
from subprocess import CompletedProcess
from unittest.mock import patch
from urllib.error import HTTPError

import publish_crates as release


class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("builtins.print"))

    def test_only_wind_packages_follow_the_tag(self):
        members = [{"id": name, "name": name, "version": "1.2.3"} for name in ("wind", "wind-core")]
        members.append({"id": "buffer-lake", "name": "buffer-lake", "version": "0.6.2"})
        with patch("subprocess.check_output") as metadata:
            metadata.return_value = json.dumps({"packages": members, "workspace_members": [p["id"] for p in members]})
            self.assertEqual(release.workspace("v1.2.3"), {"wind": "1.2.3", "wind-core": "1.2.3"})
            members[1]["version"] = "1.2.2"
            metadata.return_value = json.dumps({"packages": members, "workspace_members": [p["id"] for p in members]})
            with self.assertRaises(SystemExit):
                release.workspace("v1.2.3")

    def test_new_crate_and_index_errors(self):
        with patch.object(release, "urlopen") as fetch:
            fetch.side_effect = HTTPError("", 404, "", {}, None)
            self.assertFalse(release.published("wind", "1.2.3"))
            fetch.side_effect = HTTPError("", 503, "", {}, None)
            with self.assertRaises(HTTPError):
                release.published("wind", "1.2.3")
            fetch.side_effect = None
            fetch.return_value = io.BytesIO(b'{"vers":"1.2.3","yanked":true}\n')
            with self.assertRaises(SystemExit):
                release.published("wind", "1.2.3")

    @patch("subprocess.run")
    @patch("time.sleep")
    @patch("time.time", return_value=0)
    @patch.object(release, "published", side_effect=[False, False, False, True])
    def test_retry_excludes_partial_upload(self, published, clock, sleep, run):
        message = "429 Too Many Requests: Please try again after Thu, 01 Jan 1970 00:10:00 GMT"
        run.side_effect = [CompletedProcess([], 101, message), CompletedProcess([], 0, "done")]
        release.publish({"wind": "1.2.3", "wind-core": "1.2.3"})
        sleep.assert_called_once_with(605)
        first, retry = (call.args[0] for call in run.call_args_list)
        for command in (first, retry):
            self.assertNotIn("--workspace", command)
            self.assertIn("--package=wind", command)
        self.assertIn("--package=wind-core", first)
        self.assertNotIn("--package=wind-core", retry)

    @patch("subprocess.run")
    def test_completed_release_is_a_noop_and_other_errors_fail(self, run):
        with patch.object(release, "published", return_value=True):
            release.publish({"wind": "1.2.3"})
            run.assert_not_called()
        with patch.object(release, "published", return_value=False):
            run.return_value = CompletedProcess([], 101, "permission denied")
            with self.assertRaises(SystemExit):
                release.publish({"wind": "1.2.3"})
