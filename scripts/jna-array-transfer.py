"""Bind JNA's primitive array overloads to the Windows x64 heap and owner ABI."""
import importlib.util
from pathlib import Path
import struct


spec = importlib.util.spec_from_file_location('transfer_store', Path(__file__).with_name('jna-scalar-store.py'))
STORE = importlib.util.module_from_spec(spec)
spec.loader.exec_module(STORE)
J, M, require = STORE.J, STORE.M, STORE.require
KERNEL = J.PROVIDERS / 'jna_array_transfer.asm.inc'
SERVICE = 'boom_jna_array_transfer_service'
ROLE = 'JNA-array-transfer'
JAVA_ROLE = 'original-jna-array-transfer'
EVIDENCE = 'array_transfer'
OWNER_CALLS = 2
REPORT = 'boom_jna_array_transfer_report'
REPORT_FILE = 'boom-jna-array-transfer.bin'
REPORT_SIZE = 96
MEMORY = 'com/sun/jna/Memory'
# The order is shared with jat_types. char[] stores Windows UTF-16 code units.
# Reference arrays require Java-level stores and must not use this path.
TYPES = (('B', 8, 1), ('S', 9, 2), ('C', 5, 2), ('I', 10, 4),
         ('J', 11, 8), ('F', 6, 4), ('D', 7, 8))
SIGNATURES = tuple((operation, '[' + letter + 'II', width, bytes.fromhex('2d 15 04 15 05'))
                   for operation in ('read', 'write') for letter, _, width in TYPES)


def qualify(summary, sources, selection, library, memory, trace, intake):
    proof = STORE.qualify_group(summary, sources, selection, library, memory, trace, intake, SIGNATURES)
    proof['wrappers'] = wrappers(proof, intake)
    return proof


def wrappers(proof, intake):
    """Require Memory's original bounds check before each invokespecial to Pointer."""
    result = []
    for item in proof['calls']:
        name = item['edge']['member']['name']
        signature = item['descriptor']
        roots = [r for r in intake['original_method_roots']
                 if (r['Class'], r['name'], r['descriptor']) == (MEMORY, name, signature)]
        require(len(roots) == 1 and roots[0]['origin']['source_id'] == J.JAR
                and roots[0]['origin']['loader'] == 'vanilla-application', 'Original Memory wrapper required')
        root = roots[0]
        edges = [e for e in intake['calls'] if e['caller'] == root['UID']]
        require(len(edges) == 2, 'Expected bounds check and Pointer operation')
        check, call = edges
        require(check['opcode'] == 182 and check['kind'] == 'virtual-dispatch' and check['PC'] < call['PC']
                and check['member'] == dict(owner=MEMORY, name='boundsCheck', descriptor='(JJ)V', interface=False)
                and call['opcode'] == 183 and call['kind'] == 'original-code'
                and call['member'] == dict(owner=STORE.POINTER, name=name, descriptor=signature, interface=False)
                and call['target'] == item['edge']['caller']
                and call['direct_superclass'] == call['defining_class'] == proof['pointer_id'],
                'Missing bounds check or mismatched original array operation')
        result.append(dict(UID=root['UID'], Code_SHA256=root['Code_SHA256'], bounds_PC=check['PC'],
                           call_PC=call['PC'], pointer_method=call['target']))
    require(len({r['UID'] for r in result}) == len(SIGNATURES), 'Aliased Memory wrappers')
    return result


def validate(proof):
    STORE.validate_group(proof, SIGNATURES)
    require(len(proof['wrappers']) == len(SIGNATURES)
            and len({w['UID'] for w in proof['wrappers']}) == len(SIGNATURES)
            and all(w['pointer_method'] == c['edge']['caller'] and 0 <= w['bounds_PC'] < w['call_PC']
                    for w, c in zip(proof['wrappers'], proof['calls'], strict=True)), 'Wrong Memory wrapper order')


def providers(proof, reference):
    validate(proof)
    return {str(r['method']): dict(r, family='jna_array_transfer', qualified_Source=reference)
            for r in proof['entries']}


def project(proof):
    validate(proof)
    return STORE.render_adapters(proof, KERNEL, SERVICE, boom_heap_ptr='QWORD', boom_heap_contains='PROC')


def project_entry(previous):
    return STORE.append_writer(previous, 'jstore_report_name', STORE.REPORT, 'jat_report_name',
                               REPORT, REPORT_FILE, REPORT_SIZE)


def empty_report():
    return dict(read={letter: 0 for letter, _, _ in TYPES}, write={letter: 0 for letter, _, _ in TYPES},
                rejected=0, read_bytes=0, write_bytes=0)


def decode(data):
    require(len(data) == REPORT_SIZE, 'Wrong array report size')
    values = struct.unpack('<20I2Q', data)
    require(values[:4] == (0x54414e4a, 1, REPORT_SIZE, len(SIGNATURES)) and values[19] == 0,
            'Wrong array report version or padding')
    result = dict(rejected=values[18], read_bytes=values[20], write_bytes=values[21])
    for direction, start in [('read', 4), ('write', 11)]:
        result[direction] = {letter: values[start + i] for i, (letter, _, _) in enumerate(TYPES)}
        require(any(result[direction].values()) or not result[direction + '_bytes'], 'Bytes without transfers')
    return result
