"""Check the ABI floors of the release matrix's Linux and Intel Mac binaries."""

import re
import subprocess
import sys


def check_glibc(report):
    required = set(re.findall(r"\bName: (GLIBC_\S+)", report))
    if not required or any(
        not re.fullmatch(r"GLIBC_\d+\.\d+(?:\.\d+)?", name) for name in required
    ):
        raise ValueError(f"unrecognized GLIBC requirements: {sorted(required)}")
    latest = max(tuple(map(int, name[6:].split("."))) for name in required)
    if latest > (2, 35, 0):
        raise ValueError(f"GLIBC_{'.'.join(map(str, latest))} exceeds GLIBC_2.34")


def check_intel_arch(arch):
    if arch.strip() not in ("x86_64", "arm64"):
        raise ValueError(f"expected an x86_64 Mach-O, got {arch.strip()!r}")


def check_intel_minos(report):
    versions = re.findall(r"^\s*(?:minos|version) (\d+\.\d+(?:\.\d+)?)$", report, re.M)
    if len(versions) != 1 or tuple(map(int, versions[0].split("."))) > (10, 13, 0):
        raise ValueError(f"expected a Mach-O minimum OS at or below 10.12, got {versions}")


def inspect(*args):
    report = subprocess.check_output(args, text=True)
    print(report, end="")
    return report


if __name__ == "__main__":
    target, binary = sys.argv[1:]
    try:
        if target.endswith("-unknown-linux-gnu"):
            check_glibc(inspect("readelf", "--version-info", binary))
            inspect("readelf", "--dynamic", binary)
        elif target == "x86_64-apple-darwin":
            check_intel_arch(inspect("lipo", "-archs", binary))
            check_intel_minos(inspect("vtool", "-show-build", binary))
            inspect("otool", "-L", binary)
        else:
            raise ValueError(f"no ABI check for {target}")
    except (ValueError, subprocess.CalledProcessError) as err:
        sys.exit(str(err))
