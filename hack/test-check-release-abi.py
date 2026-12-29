import runpy
import unittest
from pathlib import Path

checks = runpy.run_path(str(Path(__file__).with_name("check-release-abi.py")))


class ReleaseAbiTests(unittest.TestCase):
    def test_glibc_floor(self):
        check = checks["check_glibc"]
        check("Name: GLIBC_2.9\nName: GLIBC_2.34.0")
        with self.assertRaisesRegex(ValueError, r"exceeds GLIBC_2\.34"):
            check("Name: GLIBC_2.34\nName: GLIBC_2.35")

    def test_intel_arch(self):
        check = checks["check_intel_arch"]
        check("x86_64\n")
        with self.assertRaisesRegex(ValueError, "expected an x86_64 Mach-O"):
            check("arm64\n")

    def test_intel_minimum_os(self):
        check = checks["check_intel_minos"]
        check("  version 10.12\n      sdk 26.5\n")
        with self.assertRaisesRegex(ValueError, "minimum OS"):
            check("     minos 10.13\n      sdk 26.5\n")


if __name__ == "__main__":
    unittest.main()
