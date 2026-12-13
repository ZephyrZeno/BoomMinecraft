"""Check the original JNA field addresses and Windows x64 ffi_type records in the linked image."""
import importlib.util
from pathlib import Path
import struct


spec = importlib.util.spec_from_file_location('jna_assembly', Path(__file__).with_name('jna-init-ids-assembly.py'))
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)
require, validate = F.require, F.validate


def verify_linked(image, symbols, proof, root_count):
    """Read the actual relocated IDs, immutable ffi_type data and rooted Java destinations."""
    validate(proof)
    addresses = set()

    def read(label, width):
        addr = symbols['jna_id_' + label]
        section = image.virtual_section(addr, width)
        require(addr > 0 and addr % 8 == 0 and not section['flags'] & 0xa0000000
                and addr not in addresses, 'Read-only ID data required')
        addresses.add(addr)
        return image.at(addr, width)

    def absolute(name):
        return image.base + symbols[name]

    def static(row, width):
        rva = symbols[f"boom_s{row['class_id']}_{row['index']}"]
        require(rva % width == 0 and image.virtual_section(rva, width)['flags'] & 0x80000000,
                'Writable aligned Java static storage required')
        return image.base + rva

    raw = read('size_fields', 48)
    require(struct.unpack('<6Q', raw) == tuple(static(s, 4) for s in proof['sizes']), 'ABI static address mismatch')
    raw = read('classes', len(proof['classes']) * 24)
    for i, row in enumerate(proof['classes']):
        cid = row['class_id']
        require(struct.unpack_from('<2I2Q', raw, i * 24) ==
                (cid, 0, absolute(f'boom_class{cid}'), absolute('boom_java_class_roots') + 8 * cid),
                'Class reference mismatch')
    raw = read('methods', len(proof['methods']) * 24)
    for i, m in enumerate(proof['methods']):
        uid = m['method']
        target = 0
        if not m['abstract']:
            symbol = f'boom_m{uid}'
            require(image.virtual_section(symbols[symbol], 1)['flags'] & 0x20000000, 'Non-executable method')
            target = absolute(symbol)
        require(struct.unpack_from('<4IQ', raw, i * 24) == (uid, m['class_id'], m['access'], 0, target),
                'Original method address mismatch')
    raw = read('fields', len(proof['fields']) * 24)
    for i, f in enumerate(proof['fields']):
        cid = f['class_id']
        layout = symbols[f'boom_layout{cid}']
        marker, version, size = struct.unpack('<2IQ', image.at(layout, 16))
        require((marker, version) == (0x4f424a43, 2) and f['offset'] + f['width'] <= size
                and struct.unpack_from('<4IQ', raw, i * 24) ==
                (cid, f['offset'], f['width'], f['index'], image.base + layout), 'Field or payload mismatch')
    raw = read('ffi_types', 12 * 24)
    cells = read('pointer_fields', 13 * 16)
    root = absolute('boom_probe_static_roots')
    require(root_count == struct.unpack('<Q', image.at(symbols['boom_probe_static_root_count'], 8))[0],
            'Wrong static root count')
    targets = set()
    for i, (desc, p) in enumerate(zip(proof['types'], proof['pointers'], strict=True)):
        slot = 24 * desc['storage']
        require(struct.unpack_from('<QHHIQ', raw, slot) ==
                (desc['size'], desc['alignment'], desc['kind'], 0, 0), 'Invalid linked ffi_type')
        addr = static(p, 8)
        require(root <= addr < root + root_count * 8 and addr not in targets, 'Unrooted or aliased Pointer')
        require(struct.unpack_from('<2Q', cells, i * 16) == (addr, absolute('jna_id_ffi_types') + slot),
                'Wrong Pointer destination or descriptor')
        targets.add(addr)
    return dict(verified=True, classes=len(proof['classes']), methods=len(proof['methods']),
                abstract=sum(m['abstract'] for m in proof['methods']), fields=len(proof['fields']),
                typed_static_roots=len(targets), ffi_descriptors=12, executed=False)
