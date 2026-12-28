"""Append generated callback constant pools to a previously linked readonly COFF.

Only the directory, entry and raw byte tails need to be cached. Reconstruct
the linker's single section with the same three symbols as a full build.
"""
import hashlib
import importlib.util
from pathlib import Path
import struct


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CP = _load('normal-constant-pool-source')
BIND = _load('normal-lambda-constant-pool-bindings-source')
META = _load('original-callback-metadata')
PACKAGE = _load('normal-lambda-package-constants')
require = META.require
MISSING = 0xffffffff


def _layout(classes, entries, raw):
    require(all(type(n) is int and 0 <= n <= MISSING for n in (classes, entries, raw)),
            'Bad constant pool dimensions')
    data = (24 * classes + 8 * entries + 15) & ~15
    require(raw < 0x80000000 and data + raw < 0x80000000, 'Constant pool ROM too large')
    return dict(type_capacity=classes, constant_pool_entries=entries, raw_CP_bytes=raw,
                directory_row_bytes=24, entry_bytes=8, directory_bytes=24 * classes,
                entry_section_offset=24 * classes, raw_section_offset=data,
                readonly_section_bytes=data + raw)


def _validate(meta):
    expected = _layout(meta['type_capacity'], meta['constant_pool_entries'], meta['raw_CP_bytes'])
    require(all(meta[k] == value for k, value in expected.items()), 'Noncanonical constant pool layout')


def _encode(meta, pools):
    """Each entry offset is relative to the beginning of the complete raw area."""
    _validate(meta)
    directory, entries, raw = bytearray(), bytearray(), bytearray()
    rows = []
    for cid, parsed, symbols in pools:
        require(type(cid) is int and cid == meta['type_capacity'] + len(rows)
                and symbols.get(parsed['name']) == cid, 'Wrong callback owner or order')
        start = meta['constant_pool_entries'] + len(entries) // 8
        begin = meta['raw_CP_bytes'] + len(raw)
        items = parsed['entries']
        require({items[one][2] for tag, _, one, _ in items if tag == 7} == symbols.keys()
                and all(type(t) is int and (t == cid if name == parsed['name'] else 0 <= t < meta['type_capacity'])
                        for name, t in symbols.items()), 'Incomplete or invalid class binding')
        for tag, offset, one, _ in items:
            target = symbols[items[one][2]] if tag == 7 else MISSING
            entries.extend(struct.pack('<II', MISSING if offset < 0 else begin + offset, target))
        length = len(parsed['raw'])
        directory.extend(struct.pack('<6I', start, len(items), 1, begin, length, 0))
        raw.extend(parsed['raw'])
        rows.append(dict(owner=cid, start=start, entries=len(items), raw_offset=begin, raw_size=length))
    require(rows, 'No generated constant pools')
    tail = bytes(directory + entries + raw)
    return tail, dict(previous=meta.copy(), appended=rows, sha256=hashlib.sha256(tail).hexdigest())


def project(sources, prefix, prior, namespace, normal, meta, *, checked):
    """Read every generated Class and resolve references in its original loader."""
    require(meta['type_capacity'] == prior['type_capacity'] and normal['verified'],
            'Constant pool base or callback authority differs')
    records = namespace['new_normal_additions']
    # A package-visible receiver needs its loader and module proof replayed.
    # Select the validator before checking the tail, never retry a failed proof.
    rules = PACKAGE.RUNTIME.PACKAGE
    package = any(r['contract'].get('rule') in (rules.RULE, rules.SHARED_RULE, rules.BOUND_OWNER_RULE)
                  for r in records)
    if package:
        require(all(PACKAGE.RUNTIME.domain(r['contract']) for r in records),
                'Mixed or invalid package callback tail')
    validator = PACKAGE if package else META
    ids = validator.check_archive_tail(sources, prefix, prior, namespace)
    facts, bindings = [], {}

    def pools():
        for cid, record in zip(ids, records, strict=True):
            parsed = CP.parse_class_pool(checked(record['class_file']).read_bytes())
            require(parsed['name'] == record['contract']['generated_name'] and cid == record['type_id'],
                    'Unexpected Class in generated pool')
            if package:
                pool, symbols, resolved = PACKAGE.bindings(sources, record, normal)
                require(parsed == pool, 'Package pool differs from the validated generated Class')
                bindings[str(cid)] = symbols
                facts.extend(resolved)
                yield cid, parsed, symbols
                continue
            symbols = {}
            for tag, _, one, _ in parsed['entries']:
                if tag != 7:
                    continue
                name = parsed['entries'][one][2]
                target, fact = BIND.resolve(sources, record, name)
                require(symbols.setdefault(name, target) == target, 'Inconsistent Class constant')
                facts.append(dict(owner=cid, **fact))
            bindings[str(cid)] = META.check_bindings(record, symbols, normal)
            yield cid, parsed, symbols

    tail, recipe = _encode(meta, pools())
    return tail, dict(recipe, Class_bindings=bindings, binding_facts=facts)


def object_parts(previous, meta, tail, recipe):
    """Replay a checked append and return immutable chunks ready for the linker."""
    _validate(meta)
    require(isinstance(previous, bytes) and isinstance(tail, bytes) and recipe['previous'] == meta
            and hashlib.sha256(tail).hexdigest() == recipe['sha256'], 'Pool input changed')
    old = memoryview(previous)
    payload = old[64:64 + meta['readonly_section_bytes']]
    header, _, footer = CP.rom_coff_parts((payload,), meta)
    require(old[:64] == header and old[64 + len(payload):] == footer, 'Unexpected parent COFF')
    rows = recipe['appended']
    require(rows and len(tail) >= 24 * len(rows), 'Missing constant pool directory')
    first, raw_at = meta['constant_pool_entries'], meta['raw_CP_bytes']
    for index, row in enumerate(rows):
        cid, count, size = row['owner'], row['entries'], row['raw_size']
        require(cid == meta['type_capacity'] + index and row['start'] == first and row['raw_offset'] == raw_at
                and type(count) is int and 0 < count <= 65535 and type(size) is int and size > 0
                and struct.unpack_from('<6I', tail, 24 * index) == (first, count, 1, raw_at, size, 0),
                'Constant pool directory changed')
        first += count
        raw_at += size
    shape = _layout(meta['type_capacity'] + len(rows), first, raw_at)
    a, b = meta['entry_section_offset'], meta['raw_section_offset']
    end = a + meta['constant_pool_entries'] * 8
    require(payload[end:b] == bytes(b - end), 'Nonzero parent alignment padding')
    split = 24 * len(rows)
    data = split + 8 * (first - meta['constant_pool_entries'])
    require(len(tail) == data + raw_at - meta['raw_CP_bytes'], 'Truncated or trailing pool data')
    pad = shape['raw_section_offset'] - shape['entry_section_offset'] - first * 8
    added = memoryview(tail)
    parts = (payload[:a], added[:split], payload[a:end], added[split:data],
             bytes(pad), payload[b:], added[data:])
    digest = hashlib.sha256()
    for part in parts:
        digest.update(part)
    result = dict(meta, **shape, derived_class_pools=meta.get('derived_class_pools', 0) + len(rows),
                  readonly_section_sha256=digest.hexdigest())
    return CP.rom_coff_parts(parts, result), result
