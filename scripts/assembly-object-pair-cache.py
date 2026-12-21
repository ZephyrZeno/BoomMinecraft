"""Lossless storage for newly generated, independently verified object pairs.

Each build is stored separately. Readers check the original object digest and
the timestamp-independent digest before passing bytes to the build pipeline.
"""
from hashlib import sha256
import lzma
import struct


def _check(ok, why):
    if not ok:
        raise ValueError(why)


def _verify(raw, receipt, side):
    _check(type(side) is int and side in (0, 1) and isinstance(raw, bytes)
           and len(raw) == receipt['object_bytes'] and len(raw) >= 20, 'Wrong object or pair member')
    _check(sha256(raw).hexdigest() == receipt['object_sha256'][side], 'Object differs from ML64 output')
    machine, sections, _, symbols, count, optional, _ = struct.unpack_from('<HHIIIHH', raw)
    strings = symbols + 18 * count
    _check(machine == 0x8664 and not optional and sections and count and 20 + 40 * sections <= symbols
           and strings + 4 <= len(raw) and struct.unpack_from('<I', raw, strings)[0] == len(raw) - strings,
           'Invalid AMD64 COFF object')
    digest = sha256(raw[:4] + bytes(4))
    digest.update(memoryview(raw)[8:])
    _check(digest.hexdigest() == receipt['normalized_sha256'] == receipt['paired_sha256'],
           'Object does not match the independent assembly comparison')


def restore(encoded, receipt, side):
    """Decode exactly one bounded XZ stream into its complete original object."""
    size = receipt['object_bytes']
    _check(type(size) is int and 20 <= size <= 0xffffffff, 'Invalid object length')
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=32 << 20)
    try:
        raw = decoder.decompress(encoded, max_length=size + 1)
    except lzma.LZMAError as exc:
        raise ValueError('Invalid assembly cache stream') from exc
    _check(decoder.eof and not decoder.unused_data, 'Truncated, oversized or concatenated object')
    _verify(raw, receipt, side)
    return raw


def encode(pair, receipt):
    """Require two builds and verify the round trip before publishing either."""
    _check(len(pair) == len(receipt['object_sha256']) == 2 and pair[0] is not pair[1],
           'Two independent assembly outputs required')
    result = []
    for side, raw in enumerate(pair):
        _verify(raw, receipt, side)
        encoded = lzma.compress(raw, format=lzma.FORMAT_XZ, preset=1)
        _check(restore(encoded, receipt, side) == raw, 'Assembly cache round trip failed')
        result.append(encoded)
    return tuple(result)
