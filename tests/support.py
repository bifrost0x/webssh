"""Shared base for the repository tool tests."""

from pathlib import Path
import tempfile
import unittest


class ToolTestCase(unittest.TestCase):
    def tmp_path(self):
        """A fresh directory that is removed after the test."""
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        return Path(directory.name)
