import os
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import seed_vm_logs


class SeedDemoDatabaseTests(unittest.TestCase):
    def test_seeds_a_fresh_sqlite_file(self):
        """A reviewer without MySQL must be able to seed demo data into a
        brand-new SQLite file, so the schema has to be created first."""
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "demo.db")
            with patch.object(seed_vm_logs, "SQLITE_PATH", path):
                seed_vm_logs.seed_database()
            conn = sqlite3.connect(path)
            try:
                sessions = conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
                commands = conn.execute("SELECT COUNT(*) FROM commands").fetchone()[0]
            finally:
                conn.close()
        self.assertGreater(sessions, 0)
        self.assertGreater(commands, 0)


if __name__ == "__main__":
    unittest.main()
