"""Space and completeness checks for the manifest-bearing Windows x64 entry."""

import os
from pathlib import Path
import struct


def required_space(parent, reserve_bytes=256 << 20):
    """Allow LINK to extend the EXE before trimming it to its final length."""
    projection = parent['map_projection']
    image = parent['EXE']['digest']['size']
    original, index = projection['original_bytes'], projection['index_bytes']
    if (not parent['verified'] or not projection['verified']
            or any(type(v) is not int or v <= 0 for v in (image, original, index))
            or type(reserve_bytes) is not int or reserve_bytes < 0
            or parent['current_link_map']['digest']['size'] != index
            or parent['current_link_map']['digest']['sha256'] != projection['index_sha256']):
        raise ValueError('Expected the checked parent image and buffered MAP projection')
    # The buffered index is written after the raw MAP has been released.
    return 2 * image + max(original, index) + reserve_bytes


def _read(file, at, size):
    file.seek(at)
    data = file.read(size)
    if len(data) != size:
        raise ValueError('Truncated x64 entry image')
    return data


def verify_resource_tail(executable, index):
    """Bind the last MSVC resource symbol in the compact index to the actual PE.

    In these entries the generated manifest is the only resource. A volume
    filling up can leave LINK reporting success with a prefix of static symbols,
    even ending on a complete, syntactically valid line.
    """
    with Path(index).open('rb') as stream:
        stream.seek(max(0, os.fstat(stream.fileno()).st_size - 256))
        end = stream.read(256)
    if not end.endswith(b'\n'):
        raise ValueError('Incomplete final MAP record')
    fields = end.splitlines()[-1].split()
    if len(fields) != 4 or fields[1] != b'$R000000' or fields[3] != b'-':
        raise ValueError('Missing terminal manifest symbol in MAP index')
    with Path(executable).open('rb') as stream:
        header = _read(stream, 0, 64)
        pe, = struct.unpack_from('<I', header, 60)
        signature, machine, count, size = struct.unpack('<4sHH12xH2x', _read(stream, pe, 24))
        if (header[:2] != b'MZ' or signature != b'PE\x00\x00' or machine != 0x8664
                or not 1 <= count <= 96 or size < 136):
            raise ValueError('Expected an x64 entry PE')
        optional = _read(stream, pe + 24, size)
        if (struct.unpack_from('<H', optional)[0] != 0x20b
                or struct.unpack_from('<I', optional, 108)[0] < 3):
            raise ValueError('Expected PE32+ resource directory')
        base, = struct.unpack_from('<Q', optional, 24)
        directory, length = struct.unpack_from('<II', optional, 128)
        table = pe + 24 + size
        sections = [_read(stream, table + i * 40, 40) for i in range(count)]
        rows = [(i, s) for i, s in enumerate(sections, 1) if s[:8] == b'.rsrc\0\0\0']
        if len(rows) != 1:
            raise ValueError('Expected one manifest resource section')
        number, section = rows[0]
        virtual, start, raw_size, raw_at = struct.unpack_from('<4I', section, 8)
        if (directory != start or length < 16 or length > min(raw_size, virtual)
                or raw_at + raw_size > os.fstat(stream.fileno()).st_size):
            raise ValueError('Invalid resource directory bounds')
        # Follow RT_MANIFEST, resource ID 1, then its single language leaf.
        offset = 0
        for level, resource_id in enumerate((24, 1, None)):
            if offset + 24 > length:
                raise ValueError('Resource directory outside the section')
            named, ids, key, target = struct.unpack(
                '<HHII', _read(stream, raw_at + offset + 12, 12))
            if (named or ids != 1 or (resource_id is not None and key != resource_id)
                    or bool(target & 0x80000000) != (level < 2)):
                raise ValueError('Expected a single manifest resource')
            offset = target & 0x7fffffff
        if offset + 16 > length:
            raise ValueError('Manifest data entry outside the section')
        rva, payload = struct.unpack('<II', _read(stream, raw_at + offset, 8))
        if not payload or rva < start + offset + 16 or rva + payload > start + length:
            raise ValueError('Invalid manifest data range')
    expected = (f'{number:04x}:{rva-start:08x}', f'{base+rva:016x}')
    if (fields[0].lower(), fields[2].lower()) != tuple(x.encode() for x in expected):
        raise ValueError('Terminal MAP symbol does not address the PE manifest')
    return dict(verified=True, section=number, manifest_RVA=rva, manifest_bytes=payload)
