import os
import unittest
from unittest.mock import patch

import parse_logs


class BatchImporterDefaultsTests(unittest.TestCase):
    def test_default_log_path_is_not_tied_to_one_machine(self):
        """The default must follow the current user's home directory, the way
        log_watcher.py does, instead of naming one person's VM account."""
        self.assertNotIn("kiki-victim", parse_logs.LOG_GLOB)
        self.assertEqual(
            parse_logs.LOG_GLOB,
            os.path.expanduser(
                "~/cowrie-honeypot-capture/cowrie/var/log/cowrie/cowrie.json*"
            ),
        )


class BatchImporterTimestampTests(unittest.TestCase):
    def test_unparseable_timestamp_becomes_none(self):
        """Strict-mode MySQL rejects non-dates in DATETIME(6) columns, so the
        batch importer must not pass a raw garbage string through."""
        self.assertIsNone(parse_logs.parse_timestamp("not-a-time"))

    def test_fractional_timestamp_is_parsed(self):
        self.assertEqual(
            str(parse_logs.parse_timestamp("2026-09-15T09:27:44.494158Z")),
            "2026-09-15 09:27:44.494158",
        )


if __name__ == "__main__":
    unittest.main()
