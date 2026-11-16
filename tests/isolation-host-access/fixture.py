#!/usr/bin/env python3
"""Held references for an isolated VM lab. No completed-I/O inference is expected."""
import json
import os
import time


def main():
    held = []
    for path, flags in [('/lab-ro/config', os.O_RDONLY), ('/lab-rw/data', os.O_WRONLY), ('/lab-rw/data', os.O_PATH), ('/proc/self/ns/mnt', os.O_RDONLY), ('/dev/null', os.O_WRONLY), ('/lab-ro/submount/data', os.O_WRONLY)]:
        try:
            held.append((path, flags, os.open(path, flags)))
        except OSError as error:
            held.append((path, flags, str(error)))
    # Writable child mount can differ from its read-only parent mount.
    json.dump({'pid': os.getpid(), 'held': held}, open('/scenario/fds.json', 'w'), indent=2)
    # Use real CRI calls plus explicitly labelled held-queue replay from prior lab.
    import cri_fixture
    cri_fixture.main()
    while True:
        time.sleep(60)


if __name__ == '__main__':
    main()
