"""Authenticate and decrypt a complete sealed capture on the operator's host."""

import argparse
import os
import sys
from pathlib import Path

from k8s_stack_tooling.request_capture.archive import read_capture


def main() -> None:
    parser = argparse.ArgumentParser(description="Decrypt a sealed gateway request capture locally")
    parser.add_argument("file", type=Path)
    args = parser.parse_args()
    body = read_capture(args.file, address=os.environ["BAO_ADDR"], token=os.environ["BAO_TOKEN"])
    sys.stdout.buffer.write(body)
