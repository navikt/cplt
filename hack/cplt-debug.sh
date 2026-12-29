#!/usr/bin/env bash
# Debug script for cplt — builds and runs cplt
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR/.."

build() {
    cargo build 2>&1
}

usage() {
    cat <<EOF
Usage: $0 <command> [args...]

Commands:
  version           Quick sandbox test (copilot --version)
  prompt <text>     Run with a prompt (uses native auth discovery)
  denials <args>    Run with --show-denials and custom copilot args
  profile           Print the generated sandbox profile (SBPL)

Examples:
  $0 version
  $0 prompt "say hello"
  $0 denials -p "say hello"
  $0 denials --version
  $0 profile
EOF
}

case "${1:-help}" in
    version)
        build
        echo "--- Running: copilot --version inside sandbox ---"
        exec ./target/debug/cplt -- --version
        ;;
    prompt)
        build
        echo "--- Running: copilot -p '${2:-say hello}' inside sandbox ---"
        exec ./target/debug/cplt --show-denials -- -p "${2:-say hello}"
        ;;
    denials)
        build
        shift
        echo "--- Running with --show-denials: copilot $* ---"
        exec ./target/debug/cplt --show-denials -- "$@"
        ;;
    profile)
        build
        exec ./target/debug/cplt --print-profile
        ;;
    help|--help|-h)
        usage
        ;;
    *)
        echo "Unknown command: $1"
        usage
        exit 1
        ;;
esac
