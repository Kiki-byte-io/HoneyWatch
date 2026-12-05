import unittest

import parse_logs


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
