"""Deterministic public test fixtures for the two Hinoki benchmark circuits.

Only for testing. All chain starts and omitted subtrees are synthetic. Build
each retained tree independently of its signed message. Emit a public key,
then fixed-size (transaction digest, signature) pairs on stdout.
"""
import hashlib
import struct
import sys


def address(layer, tree, kind, leaf=0, height=0, index=0):
    return struct.pack(">BQBIII", layer, tree, kind, leaf, height, index)


def fixture(label, data):
    return hashlib.blake2s(label + data).digest()[:20]


class Candidate:
    def __init__(self, name, short=False):
        self.short_layout = short
        self.heights = (9, 10) if short else (11, 16)
        self.fors_trees = 20 if short else 21
        self.omitted_index = 0
        self.bits, self.target = {"A": (1, 99), "B": (2, 151)}[name]
        self.maximum = (1 << self.bits) - 1
        self.chains = range(160 // self.bits)
        self.seed = fixture(b"Hinoki test seed ", name.encode())
        self.short = hashlib.blake2s(self.seed.ljust(64, b"\0"))
        self.long = hashlib.blake2b(self.seed.ljust(128, b"\0"))
        self.top = self.tree(1, 0)
        self.pk = self.seed + self.top[-1][0]

    def node(self, addr, data):
        state = (self.short if len(data) <= 40 else self.long).copy()
        state.update(addr + data)
        return state.digest()[:20]

    def chain(self, layer, tree, leaf, chain, end):
        value = fixture(self.seed, address(layer, tree, 5, leaf, chain))
        for step in range(end):
            value = self.node(address(layer, tree, 0, leaf, chain, step), value)
        return value

    def tree(self, layer, tree):
        retained, full = (9, 10)[layer], self.heights[layer]
        leaves = []
        for leaf in range(1 << retained):
            endpoints = b"".join(self.chain(layer, tree, leaf, i, self.maximum)
                                 for i in self.chains)
            leaves.append(self.node(address(layer, tree, 1, leaf), endpoints))
        levels = [leaves]
        for height in range(1, full + 1):
            nodes = levels[-1]
            if len(nodes) == 1:
                nodes.append(fixture(self.seed, address(layer, tree, 2, 0, height - 1, 1)))
            levels.append([
                self.node(address(layer, tree, 2, 0, height, i // 2), nodes[i] + nodes[i + 1])
                for i in range(0, len(nodes), 2)
            ])
        return levels

    def fors(self, tree, leaf, digest, signature):
        roots = []
        for t in range(self.fors_trees):
            base = t << 10
            chosen = (digest >> (210 + sum(self.heights) - 10 * (t + 1))) & 1023
            starts = [fixture(self.seed, address(0, tree, 6, leaf, 0, base + i))
                      for i in range(1024)]
            signature.extend(starts[chosen])
            nodes = [self.node(address(0, tree, 3, leaf, 0, base + i), start)
                     for i, start in enumerate(starts)]
            for height in range(1, 11):
                signature.extend(nodes[chosen ^ 1])
                chosen >>= 1
                nodes = [
                    self.node(address(0, tree, 3, leaf, height, (base + i) >> 1),
                              nodes[i] + nodes[i + 1])
                    for i in range(0, len(nodes), 2)
                ]
                base >>= 1
            roots.extend(nodes)
        return self.node(address(0, tree, 4, leaf), b"".join(roots))

    def counter(self, layer, tree, leaf, message):
        addr = address(layer, tree, 0, leaf)
        if self.short_layout:
            assert addr[-8:] == bytes(8)
            addr = addr[:-8]
        prefix = self.seed + addr + message
        for i in range(1 << 32):
            counter = struct.pack(">I", i)
            raw = hashlib.blake2s(prefix + counter, person=b"ZPQWOTv1").digest()[:20]
            value = int.from_bytes(raw, "big")
            if self.bits == 1 and value.bit_count() != self.target:
                continue
            digits = [(value >> (j * self.bits)) & self.maximum for j in reversed(self.chains)]
            if sum(digits) == self.target:
                return counter, digits
        raise ValueError("no counter reached the required digit sum")

    def position(self, tx):
        for i in range(1 << 32):
            r = fixture(self.seed, tx + struct.pack(">I", i))
            inner = hashlib.blake2b(r + self.pk + b"\0\6ZcashT" + tx, person=b"ZPQMSGv1").digest()
            raw = hashlib.blake2b(r + self.seed + inner, person=b"ZPQDGSv1").digest()
            height = sum(self.heights)
            digest = int.from_bytes(raw, "big") >> (512 - 210 - height)
            # The last 10 FORS bits immediately precede the hypertree position.
            if self.short_layout and ((digest >> height) & 1023) != self.omitted_index:
                continue
            tree, leaf = divmod(digest & ((1 << height) - 1), 1 << self.heights[0])
            if tree < 1024 and leaf < 512:
                return bytearray(r), digest, tree, leaf
        raise ValueError("no retained position found")

    def signature(self, tx):
        signature, digest, tree, leaf = self.position(tx)
        message = self.fors(tree, leaf, digest, signature)
        for layer, levels in enumerate((self.tree(0, tree), self.top)):
            counter, digits = self.counter(layer, tree, leaf, message)
            signature.extend(counter)
            for i, digit in enumerate(digits):
                signature.extend(self.chain(layer, tree, leaf, i, digit))
            for nodes in levels[:-1]:
                signature.extend(nodes[leaf ^ 1])
                leaf >>= 1
            message = levels[-1][0]
            tree, leaf = 0, tree
        return signature


if __name__ == "__main__":
    candidate = Candidate(sys.argv[1])
    sys.stdout.buffer.write(candidate.pk)
    for run in range(int(sys.argv[2])):
        tx = hashlib.blake2s(b"Hinoki test transaction" + struct.pack(">I", run)).digest()
        sys.stdout.buffer.write(tx + candidate.signature(tx))
