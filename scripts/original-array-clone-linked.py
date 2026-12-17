"""Bind array clone calls to their original bytecode, runtime array type and x64 adapter."""
from collections import Counter
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


def _load(name):
    spec = spec_from_file_location('array_clone_' + name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BATCH = _load('original-entry-call-batch')
STEPS = _load('original-method-steps-linked')
ENUM = _load('original-enum-values-linked')
require = BATCH.require


def project(sources, method, contracts):
    """Match each repeated call separately, even if the compiler shares its adapter."""
    uid, cid = method['UID'], method['Class']
    cls = sources.classes[cid]
    original, raw, code = BATCH._method(sources, cls, method['declared_slot'], {})
    require(code and original['UID'] == uid and cls['origin']['sha256'] == method['Class_SHA256']
            and code['bytes'].hex() == method['Code_hex']
            and sha256(code['bytes']).hexdigest() == method['Code_SHA256']
            and all(original[k] == method[k] for k in ('name', 'descriptor', 'access')),
            'Different original array clone caller')
    ops = list(BATCH.IR.stream(code['bytes']))
    require([op['pc'] for op in ops] == method['emitted_PCs'], 'Changed clone caller positions')
    keys = ('label', 'caller_class', 'caller_method', 'constant', 'opcode', 'descriptor', 'array_type')
    bindings = Counter(tuple(b[k] for k in keys) for b in method['bindings'] if b['kind'] == 'array_clone')
    calls = []
    for op in ops:
        if op['opcode'] != 182:
            continue
        index = op['operand']['Constant']
        ref = raw.member(index)
        if not ref['owner'].startswith('[') or ref['name'] != 'clone':
            continue
        edge, target = BATCH._resolve(sources, {}, original, raw, op)
        require(edge['kind'] == 'array-clone' and target is None, 'Unresolved array identity')
        label = edge['label']
        contract = contracts.get(label)
        require(contract and contract['class_sha256'] == method['Class_SHA256']
                and contract['caller_class'] == cid and contract['caller_methods'].count(uid) == 1
                and contract['descriptor'] == ref['descriptor']
                and all(contract[k] == edge[k] for k in ('label', 'constant', 'opcode', 'array_type')),
                'Selected array clone differs from the original receiver')
        key = (label, cid, uid, index, 182, ref['descriptor'], edge['array_type'])
        require(bindings[key] > 0, 'Missing compiled array clone binding')
        bindings[key] -= 1
        calls.append(dict(caller=uid, PC=op['pc'], end_PC=op['next'], label=label,
                          array_type=edge['array_type'], descriptor=ref['owner']))
    require(calls and not any(bindings.values()), 'Missing clone call or extra binding')
    return calls


def _adapter(image, symbols, site, pool):
    start = symbols[site['label']]
    array = symbols[f"boom_t{site['array_type']}"]
    helper = symbols['boom_array_clone']
    require(min(start, array, helper, pool) > 0 and len({start, array, helper, pool}) == 4
            and image.virtual_section(start, 19)['flags'] & 0xa0000000 == 0x20000000
            and image.virtual_section(helper, 1)['flags'] & 0xa0000000 == 0x20000000
            and not image.virtual_section(array, 24)['flags'] & 0xa0000000,
            'Invalid array clone code or type section')
    expected = (b'\x4c\x8d\x05' + struct.pack('<i', pool - start - 7)
                + b'\x4c\x8d\x0d' + struct.pack('<i', array - start - 14)
                + b'\xe9' + struct.pack('<i', helper - start - 19))
    require(image.at(start, 19) == expected, 'Wrong clone pool, array type or runtime jump')
    require(struct.unpack('<4I', image.at(array, 16)) == (0x54595045, 1, 3, 0),
            'Linked clone receiver must be an array type')
    return dict(type_RVA=array, runtime_RVA=helper)


def verify(image, symbols, materialized, method, assembly, plan):
    """Require the call at the exact Java PC and both RIP-relative adapter operands."""
    pool = ENUM._pool(image, symbols)
    linked = STEPS.verify(image, symbols, materialized, method, assembly, plan)
    return [dict(call, **_adapter(image, symbols, call, pool)) for call in linked]
