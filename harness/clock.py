"""Prints the clock of the container in milliseconds: `python -m harness.clock`."""

import time

if __name__ == "__main__":
    print(time.time_ns() // 1_000_000)
