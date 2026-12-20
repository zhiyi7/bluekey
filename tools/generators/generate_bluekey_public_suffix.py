#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["idna==3.11"]
# ///
"""Compile the pinned ICANN and PRIVATE public suffix rules for offline lookup."""
import argparse
from collections import Counter
import hashlib
from pathlib import Path
import re

import idna

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "protocol/third_party/publicsuffix/public_suffix_list.dat"
OUTPUT = ROOT / "firmware/main/common/public_suffix.generated.inc"
SHA256 = "d38736a108382f765527f122c546dbdae1a684a79ba6db7e0dfcc80c245a3da2"


def read_rules():
    data = SOURCE.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise ValueError("Unexpected public suffix snapshot; review the ICANN and PRIVATE rules before updating the pin")
    rules = set()
    for line in data.decode("utf-8").splitlines():
        if not line or line.startswith("//"):
            continue
        prefix = line[:2] if line.startswith("*.") else "!" if line.startswith("!") else ""
        normalized = prefix.encode("ascii") + idna.encode(line[len(prefix):], uts46=True,
                                                           std3_rules=True, transitional=False)
        if not re.fullmatch(rb"(?:!|\*\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)*", normalized):
            raise ValueError(f"Unrecognized suffix rule: {line}")
        rules.add(normalized)
    # The PRIVATE section is required, not optional.
    if not {b"com", b"co.uk", b"github.io", b"appspot.com", b"*.ck", b"!www.ck"} <= rules:
        raise ValueError("Incomplete ICANN or PRIVATE public suffix rules")
    if any(len(rule) > 253 for rule in rules):
        raise ValueError("DNS rule exceeds the fixed buffer")
    return rules


def compile_rules(rules):
    # Build an ASCII trie. Zero marks the end of a rule, not a transition.
    trie = {}
    for rule in rules:
        node = trie
        for char in rule:
            node = node.setdefault(char, {})
        node[0] = None

    # Merge identical suffix subtrees into an acyclic automaton. Sorted,
    # postorder traversal gives deterministic IDs, children before parents.
    states = []
    ids = {}

    def intern(node):
        edges = tuple((ch, intern(child)) for ch, child in sorted(node.items()) if ch)
        state = (0 in node, edges)
        if state not in ids:
            ids[state] = len(states)
            states.append(state)
        return ids[state]

    root = intern(trie)
    incoming = Counter(dst for _, edges in states for _, dst in edges)
    # Fold only unshared, nonterminal single-child states into edge labels.
    keep = {i for i, (terminal, edges) in enumerate(states)
            if terminal or len(edges) != 1 or incoming[i] != 1}

    blob = bytearray()
    offsets = {}
    for i, (terminal, edges) in enumerate(states):
        if i not in keep:
            continue
        offsets[i] = len(blob)
        blob.append(len(edges) | (0x80 if terminal else 0))
        for ch, dst in edges:
            label = bytearray([ch])
            while dst not in keep:
                (ch, dst), = states[dst][1]
                label.append(ch)
            label[-1] |= 0x80
            blob.extend(offsets[dst].to_bytes(2, "little"))
            blob.extend(label)
        if len(blob) > 65536:
            raise ValueError("Public suffix graph exceeds 16-bit offsets")
    return bytes(blob), offsets[root]


def decode_rules(blob, offset, prefix=b""):
    """Check the serialized graph, including terminal states with children."""
    header = blob[offset]
    if header & 0x80:
        yield prefix
    pos = offset + 1
    previous = 0
    for _ in range(header & 0x7f):
        child = int.from_bytes(blob[pos:pos + 2], "little")
        pos += 2
        first = blob[pos] & 0x7f
        if child >= offset or first <= previous:
            raise ValueError("Invalid public suffix graph edge")
        previous = first
        start = pos
        while not (blob[pos] & 0x80):
            pos += 1
        label = blob[start:pos] + bytes([blob[pos] & 0x7f])
        pos += 1
        yield from decode_rules(blob, child, prefix + label)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    rules = read_rules()
    blob, root = compile_rules(rules)
    if list(decode_rules(blob, root)) != sorted(rules):
        raise ValueError("Encoded graph does not reproduce the pinned rules")
    result = ("/* Generated from the Public Suffix List, MPL-2.0. Do not edit. */\n"
              f"/* SHA-256: {SHA256} */\n"
              f"enum {{ PSL_ROOT = {root}, PSL_RULES = {len(rules)} }};\n"
              "static const uint8_t psl_graph[] = {\n")
    result += "".join("    " + ", ".join(f"0x{n:02x}" for n in blob[i:i + 16]) + ",\n"
                      for i in range(0, len(blob), 16))
    result += "};\n"
    if args.check:
        if OUTPUT.read_text() != result:
            raise SystemExit("Public suffix generated data is stale")
    else:
        OUTPUT.write_text(result)
    print(f"{len(rules)} pinned public suffix rules, {len(blob)} encoded bytes")


if __name__ == "__main__":
    main()
