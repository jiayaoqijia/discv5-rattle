#!/usr/bin/env python3
"""Counts which nodes each run of tools/live.sh found, from the records alone."""

import base64
import glob
import os
import sys


def key(text):
    """The public key in a record's text, which names a node whatever its record's
    number is."""
    text = text.strip()[len("enr:"):]
    record = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    at = record.index(b"secp256k1") + len("secp256k1") + 1
    return record[at : at + 33]


def main():
    folder = sys.argv[1]
    clients = {}
    own = set()
    for path in glob.glob(f"{folder}/*.enr"):
        with open(path) as file:
            clients[key(file.read())] = os.path.basename(path).split("-")[2]
    for path in glob.glob(f"{folder}/*.log"):
        with open(path) as file:
            for line in file:
                if line.startswith("this node is enr:"):
                    own.add(key(line.split()[3]))
    is_good = bool(clients)
    for path in sorted(glob.glob(f"{folder}/*.out")):
        with open(path) as file:
            found = {key(line) for line in file if line.startswith("enr:")}
        with open(path[: -len("out")] + "log") as file:
            last = file.read().strip().split("\n")[-1]
        first = os.path.basename(path).split("-")[2]
        missing = [name for id, name in clients.items() if id not in found]
        is_good = is_good and not missing
        print(
            f"from {first}: {len(clients) - len(missing)} of {len(clients)} clients,",
            f"{len(found & own)} of {len(own) - 1} of our other nodes,",
            f"{len(found - set(clients) - own)} others",
            f"(missing: {', '.join(missing)})" if missing else "",
        )
        print(f"  {last}")
    sys.exit(0 if is_good else 1)


main()
