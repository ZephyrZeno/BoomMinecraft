"""Bind JNA Pointer and Memory scalar reads to the Win64 native memory owner."""
import hashlib
import importlib.util
from pathlib import Path
import struct


spec = importlib.util.spec_from_file_location('load_store', Path(__file__).with_name('jna-scalar-store.py'))
STORE = importlib.util.module_from_spec(spec)
spec.loader.exec_module(STORE)
J, M, require = STORE.J, STORE.M, STORE.require
KERNEL = J.PROVIDERS / 'jna_scalar_load.asm.inc'
SERVICE = 'boom_jna_scalar_load_service'
ROLE = 'JNA-scalar-load'
JAVA_ROLE = 'original-jna-scalar-load'
EVIDENCE = 'scalar_load'
OWNER_CALLS = 1
REPORT = 'boom_jna_scalar_load_report'
REPORT_FILE = 'boom-jna-scalar-load.bin'
REPORT_SIZE = 64
MEMORY = 'com/sun/jna/Memory'
# Operation order is shared by jload_widths, the service and the counters.
SIGNATURES = tuple(('get' + name, letter, width, b'') for name, letter, width, _ in STORE.TYPES)


def _width(reader, data, letter, size):
    if letter == 'B':
        return data == b'\x0a' and size == 1  # lconst_1
    if letter == 'C':
        return (len(data) == 4 and data[0] == 0xb2 and data[3] == 0x85 and size == 2
                and reader.member(int.from_bytes(data[1:3], 'big')) ==
                dict(owner=J.OWNER, name='WCHAR_SIZE', descriptor='I'))
    return (len(data) == 3 and data[0] == 0x14
            and reader.cp[int.from_bytes(data[1:], 'big')] == (5, size.to_bytes(8, 'big')))


def _memory_wrapper(reader, cls, entry, pointer, intake):
    """Require boundsCheck(offset, width) before the original superclass read."""
    name, letter = entry['name'], entry['descriptor'][-1]
    _, desc, ret = STORE._descriptors(letter, True)
    uid, body = M._unique(cls, reader, name, desc)
    code = reader.code(body)
    require(body['access'] == 1 and code, 'Missing public Memory getter')
    data = code['bytes']
    digest = hashlib.sha256(data).hexdigest()
    require([(r['ClassID'], r['name'], r['descriptor'], r['Code_SHA256'])
             for r in intake['original_method_roots'] if r['UID'] == uid] ==
            [(cls['id'], name, desc, digest)], 'Missing original Memory code')
    edges = [e for e in intake['calls'] if e['caller'] == uid]
    require(len(edges) == 2, 'Expected exactly two Memory calls')
    check, call = edges
    pc = check['PC']
    require(check['kind'] == 'virtual-dispatch' and check['opcode'] == 182
            and check['member'] == dict(owner=MEMORY, name='boundsCheck', descriptor='(JJ)V', interface=False)
            and call['kind'] == 'original-code' and call['opcode'] == 183 and call['PC'] == pc + 5
            and call['target'] == pointer['edge']['caller']
            and call['direct_superclass'] == call['defining_class'] == pointer['class_id']
            and call['member'] == dict(owner=STORE.POINTER, name=name, descriptor=desc, interface=False),
            'Wrong Memory check or superclass call')
    for edge in edges:
        at, cp = edge['PC'], edge['constant']
        require(data[at:at+3] == struct.pack('>BH', edge['opcode'], cp)
                and dict(reader.member(cp), interface=False) == edge['member'], 'Wrong Memory operand')
    require(data[:2] == b'\x2a\x1f' and _width(reader, data[2:pc], letter, entry['width'])
            and data[pc+3:pc+5] == b'\x2a\x1f' and data[pc+8:] == bytes([ret]),
            'Incorrect bounds width, receiver, offset or return')
    return dict(UID=uid, Code_SHA256=digest, bounds_PC=pc, call_PC=call['PC'], pointer_method=call['target'])


def qualify(summary, sources, selection, library, memory, trace, intake):
    proof = STORE.qualify_group(summary, sources, selection, library, memory, trace, intake, SIGNATURES,
                                getter=True)
    cls = sources.lookup('vanilla-application', MEMORY)
    blob, refs = J.A.original_class(summary, cls)
    origin = cls['origin']
    require(cls['name'] == MEMORY and origin['loader'] == 'vanilla-application' and origin['source_id'] == J.JAR
            and not origin.get('generated') and refs == [library]
            and hashlib.sha256(blob).hexdigest() == origin['sha256']
            and [(s['name'], s['source_sha256']) for s in selection['selected_classes']
                 if s['class_id'] == cls['id']] == [(MEMORY, origin['sha256'])], 'Unexpected Memory source')
    reader = J.I.Source(blob)
    proof['wrappers'] = [_memory_wrapper(reader, cls, entry, pointer, intake)
                         for entry, pointer in zip(proof['entries'], proof['calls'], strict=True)]
    validate(proof)
    return proof


def validate(proof):
    STORE.validate_group(proof, SIGNATURES, getter=True)
    wrappers = proof['wrappers']
    ids = {r['method'] for r in proof['entries']} | {r['edge']['caller'] for r in proof['calls']}
    require(len(wrappers) == len(SIGNATURES) and len(ids | {w['UID'] for w in wrappers}) == 3 * len(SIGNATURES),
            'Missing or aliased Memory wrappers')
    for w, call, (_, letter, _, _) in zip(wrappers, proof['calls'], SIGNATURES, strict=True):
        pc = {'B': 3, 'C': 6}.get(letter, 5)
        require(w['bounds_PC'] == pc and w['call_PC'] == pc + 5 and w['pointer_method'] == call['edge']['caller'],
                'Mismatched Memory wrapper')


def providers(proof, reference):
    validate(proof)
    return {str(r['method']): dict(r, family='jna_scalar_load', qualified_Source=reference)
            for r in proof['entries']}


def project(proof):
    validate(proof)
    return STORE.render_adapters(proof, KERNEL, SERVICE)


def project_entry(previous):
    return STORE.append_writer(previous, 'jii_report_name', 'boom_jna_invoke_int_report',
                               'jload_report_name', REPORT, REPORT_FILE, REPORT_SIZE, old_size=96)


def empty_report():
    return dict(completed={s[0]: 0 for s in SIGNATURES}, rejected=0)


def decode(data):
    require(len(data) == REPORT_SIZE, 'Wrong scalar read report size')
    fields = struct.unpack('<16I', data)
    require(fields[:4] == (0x4c534e4a, 1, REPORT_SIZE, len(SIGNATURES)) and not any(fields[12:]),
            'Wrong scalar read report version or padding')
    return dict(completed={s[0]: n for s, n in zip(SIGNATURES, fields[4:11], strict=True)}, rejected=fields[11])
