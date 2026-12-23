"""Keep the three checked-in version declarations in sync without importing the engine."""

import re
from pathlib import Path
from unittest import TestCase

ROOT = Path(__file__).resolve().parents[1]


def declared_version(path, pattern):
    lines = (ROOT / path).read_text(encoding="utf-8-sig").splitlines()
    versions = [match[1] for line in lines if (match := re.fullmatch(pattern, line.strip()))]
    if len(versions) != 1:
        raise AssertionError(f"Expected one literal version declaration in {path}")
    return versions[0]


class VersionAlignment(TestCase):
    def test_python_package(self):
        project = declared_version("pyproject.toml", r'version\s*=\s*"([^"]+)"')
        package = declared_version("gokdogan/__init__.py", r'__version__\s*=\s*"([^"]+)"')
        self.assertEqual(project, package)

    def test_windows_installer(self):
        project = declared_version("pyproject.toml", r'version\s*=\s*"([^"]+)"')
        setup = declared_version("packaging/gokdogan.iss", r'#define\s+AppVersion\s+"([^"]+)"')
        self.assertEqual(project, setup)
