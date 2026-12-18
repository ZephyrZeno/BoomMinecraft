"""Check original ldc and ldc_w String calls against the linked x64 literal pool."""
from collections import Counter
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import struct
import zipfile


def _load(name):
    spec = importlib.util.spec_from_file_location('original_strings_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CALLS = _load('original-dispatch-callers-linked')
STEPS = _load('original-method-steps-linked')
IR = _load('verify-translation-ir')
LITERALS = _load('verify-string-literal-module')
require = CALLS.require
POOL = 'boom_java_string_literal_pool'
COUNT = 'boom_java_string_literal_root_count'
RESOLVE = 'boom_java_string_literal'


def _positions(method, cls, raw):
    cid, uid, slot = method['Class'], method['UID'], method['declared_slot']
    require(cls['id'] == cid and raw.name == cls['name'] and not cls['origin'].get('generated')
            and cls['origin']['sha256'] == method['Class_SHA256']
            and len(cls['method_ids']) == len(raw.methods) and 0 <= slot < len(raw.methods)
            and cls['method_ids'][slot] == uid, 'Different original literal caller')
    original = raw.methods[slot]
    code = raw.code(original)['bytes']
    require(all(original[k] == method[k] for k in ('name', 'descriptor', 'access'))
            and code.hex() == method['Code_hex'] and sha256(code).hexdigest() == method['Code_SHA256'],
            'Changed literal caller Code')
    bindings = Counter()
    for b in method['bindings']:
        if b['kind'] != 'string_literal_resolution':
            continue
        require(b['caller_class'] == cid and b['caller_method'] == uid and b['protocol'] == 'java/lang/String'
                and b['descriptor'] == 'Ljava/lang/String;' and b['resolved_method'] is None,
                'Wrong String resolver binding')
        bindings[b['label'], b['opcode'], b['constant']] += 1

    positions = []
    emitted = set(method['emitted_PCs'])
    for op in IR.stream(code):
        if op['opcode'] not in (18, 19):
            continue
        cp = op['operand']['Constant']
        if raw.cp[cp][0] != 8:
            continue
        name = f'boom_batch_literal_load_{cid}_{cp}'
        key = name, op['opcode'], cp
        require(bindings[key] > 0 and {op['pc'], op['next']} <= emitted,
                'Missing String binding or emitted position')
        bindings[key] -= 1
        units = raw.symbol(cp)['StringUtf16']
        positions.append(dict(caller=uid, PC=op['pc'], end_PC=op['next'], label=name, class_id=cid,
                              emitted_PCs=method['emitted_PCs'],
                              constant=cp, utf16=units, java_hash=LITERALS.java_hash(units)))
    require(not any(bindings.values()), 'Extra String binding')
    return positions


def plan(methods, originals, metadata, index):
    """Use an authenticated batch index and the original class bytes for every method."""
    require(metadata['abi'] == 1 and metadata['entry_page_size'] == 256 and metadata['compact_strings']
            and metadata['root_cells'] == 2 * metadata['canonical_strings'], 'Unknown literal pool format')
    sources = {}
    positions = []
    for method in methods:
        cid = method['Class']
        if cid not in sources:
            cls, blob = originals[cid]
            require(sha256(blob).hexdigest() == cls['origin']['sha256'], 'Original class digest differs')
            sources[cid] = cls, IR.Source(blob)
        positions.extend(_positions(method, *sources[cid]))
    require(positions and len({(p['caller'], p['PC']) for p in positions}) == len(positions),
            'Distinct original String loads required')
    required = {(p['class_id'], p['constant']): p for p in positions}
    bindings, canonical = {}, {}
    with zipfile.ZipFile(index) as bundle:
        with bundle.open('bindings.jsonl') as stream:
            for line in stream:
                row = json.loads(line)
                key = row['class_id'], row['constant']
                if key in required:
                    require(key not in bindings and row['symbol'] == required[key]['label']
                            and 0 <= row['canonical'] < metadata['canonical_strings'],
                            'Ambiguous or invalid literal alias')
                    bindings[key] = row['canonical']
        require(bindings.keys() == required.keys(), 'Missing original String alias')
        wanted = set(bindings.values())
        with bundle.open('canonical.jsonl') as stream:
            for line in stream:
                row = json.loads(line)
                if row['id'] in wanted:
                    require(row['id'] not in canonical, 'Duplicate canonical String')
                    canonical[row['id']] = row
    require(canonical.keys() == wanted, 'Missing canonical String')
    for item in positions:
        item['canonical'] = bindings[item['class_id'], item['constant']]
        entry = canonical[item['canonical']]
        require(all(entry[k] == item[k] for k in ('utf16', 'java_hash')), 'Different original String')
    return positions


def _calls(image, symbols, materialized, plan, assembly):
    if assembly is None:
        return CALLS.verify(image, symbols, materialized, plan)
    # A QWORD clear at entry can look like a PC-zero marker. Bind the full
    # instruction sequence to the DWORD slot declared in this method's MASM.
    groups = {}
    for item in plan:
        groups.setdefault(item['caller'], []).append(item)
    verified = {}
    for uid, sites in groups.items():
        pcs = sites[0]['emitted_PCs']
        require(all(site['emitted_PCs'] == pcs for site in sites), 'Inconsistent caller trace')
        method = dict(UID=uid, emitted_PCs=pcs)
        for row in STEPS.verify(image, symbols, materialized, method, assembly, sites):
            verified[uid, row['PC']] = row
    require(verified and len(verified) == len(plan) == len({v['call_RVA'] for v in verified.values()}),
            'Overlapping literal call sites')
    return [verified[item['caller'], item['PC']] for item in plan]


def verify(image, symbols, materialized, metadata, plan, *, assembly=None):
    """Check the linked calls, resolver instructions, paged records and UTF-16 payloads."""
    pool, resolver = symbols[POOL], symbols[RESOLVE]
    count = metadata['canonical_strings']

    def data(address, size, writable=False):
        require(address > 0 and not image.virtual_section(address, size)['flags']
                & (0x20000000 if writable else 0xa0000000), 'Invalid literal data section')
        return image.at(address, size)

    def pointer(address):
        return struct.unpack('<Q', data(address, 8, True))[0] - image.base

    require(struct.unpack('<4I', data(pool, 16, True)) == (0x4a534c50, 1, count, 1)
            and struct.unpack('<Q', data(symbols[COUNT], 8, True))[0] == 2 * count,
            'Wrong literal header or root count')
    require(resolver > 0 and image.virtual_section(resolver, 1)['flags'] & 0xa0000000 == 0x20000000,
            'Expected executable String service')
    pages = pointer(pool + 16)
    require(pages > 0 and pages % 8 == 0, 'Wrong literal page directory')
    result = []
    for item in _calls(image, symbols, materialized, plan, assembly):
        addr, key = item['adapter_RVA'], item['canonical']
        require(0 <= key < count and image.virtual_section(addr, 18)['flags'] & 0xa0000000 == 0x20000000,
                'Invalid resolver index or code section')
        code = image.at(addr, 18)
        require(code[:3] == b'\x48\x8d\x15' and addr + 7 + struct.unpack_from('<i', code, 3)[0] == pool
                and code[7:9] == b'\x41\xb8' and struct.unpack_from('<I', code, 9)[0] == key
                and code[13] == 0xe9 and addr + 18 + struct.unpack_from('<i', code, 14)[0] == resolver,
                'Wrong String pool, canonical ID or resolver jump')
        page = pointer(pages + (key // 256) * 8)
        record = page + (key % 256) * 16
        require(page > 0 and page % 8 == 0, 'Invalid literal page pointer')
        text, length, value = struct.unpack('<QII', data(record, 16))
        units = item['utf16']
        require(length == len(units) and value == item['java_hash'] == LITERALS.java_hash(units),
                'Different String length or hash')
        encoded = struct.pack(f'<{length}H', *units) or b'\0\0'
        require(data(text - image.base, len(encoded)) == encoded, 'Different String contents')
        result.append(dict(item, record_RVA=record, text_RVA=text - image.base))
    return result
