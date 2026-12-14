"""Bind the seven JNA 5.14.0 scalar setters to checked Windows x64 owner writes."""
import hashlib
import importlib.util
from pathlib import Path
import struct


spec = importlib.util.spec_from_file_location('jna_store_memory', Path(__file__).with_name('jna-memory-source.py'))
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
J, require = M.J, M.require
KERNEL = J.PROVIDERS / 'jna_scalar_store.asm.inc'
POINTER = 'com/sun/jna/Pointer'
SERVICE = 'boom_jna_scalar_store_service'
REPORT = 'boom_jna_scalar_store_report'
REPORT_FILE = 'boom-jna-scalar-store.bin'
# Order is the private ABI of jstore_widths. Windows wchar_t occupies two bytes.
TYPES = (('Byte', 'B', 1, 0x1d), ('Short', 'S', 2, 0x1d), ('Char', 'C', 2, 0x1d),
         ('Int', 'I', 4, 0x1d), ('Long', 'J', 8, 0x21), ('Float', 'F', 4, 0x25), ('Double', 'D', 8, 0x29))


def qualify(summary, sources, selection, library, memory, trace, intake):
    """Check the locked Native declarations and Pointer.peer/offset/value call sequence."""
    M.validate(memory)
    require(library['digest']['sha256'] == J.JAR_SHA and intake['verified'] and not intake['deferred_UIDs'],
            'Locked JNA library and complete Java batch required')
    for item in memory['entries']:
        installed = selection['selected_runtime_provider_natives'][str(item['method'])]
        require(installed['family'] == 'jna_memory' and all(installed[k] == v for k, v in item.items()),
                'The existing allocation, fill or release provider differs')

    def original(name):
        cls = sources.lookup('vanilla-application', name)
        require(cls and cls['name'] == name and cls['origin']['loader'] == 'vanilla-application'
                and cls['origin']['source_id'] == J.JAR and not cls['origin'].get('generated'),
                'Original JNA class required')
        blob, refs = J.A.original_class(summary, cls)
        states = [s for s in selection['selected_classes'] if s['class_id'] == cls['id']]
        require(len(states) == 1 and states[0]['name'] == name and refs == [library]
                and hashlib.sha256(blob).hexdigest() == cls['origin']['sha256'] == states[0]['source_sha256'],
                'Wrong JNA bytes or class state')
        return cls, J.I.Source(blob)

    cls, raw = original(J.OWNER)
    pointer, wrapper = original(POINTER)
    cid = cls['id']
    require(cid == memory['class_id'] and cls['origin']['sha256'] == memory['class_sha256'],
            'Mismatched JNA Native class')
    entries, calls = [], []
    for op, (suffix, letter, width, load) in enumerate(TYPES, 1):
        name = 'set' + suffix
        descriptor = f'(L{POINTER};JJ{letter})V'
        uid, method = M._unique(cls, raw, name, descriptor)
        require(method['access'] == 264 and raw.code(method) is None and str(uid) not in selection['selected_methods']
                and str(uid) not in selection['selected_runtime_provider_natives']
                and f'boom_m{uid}' not in selection['unprovided_diagnostic_symbols'], 'Unexpected native selection')
        require(trace.count(f'boom_trace_method{uid} DWORD {uid},32\n QWORD OFFSET boom_t{cid}\n'
                            f' DWORD 0,{cid}\n QWORD 0\n') == 1, 'Missing original native frame')
        signature = f'(J{letter})V'
        caller, body = M._unique(pointer, wrapper, name, signature)
        code = wrapper.code(body)
        require(body['access'] == 1 and code, 'Original instance setter required')
        invocation, member = M._call(wrapper, code, name, descriptor)
        data = code['bytes']
        require(len(data) == 11 and data[:3] == b'\x2a\x2a\xb4'
                and wrapper.member(int.from_bytes(data[3:5], 'big')) == dict(owner=POINTER, name='peer', descriptor='J')
                and data[5:8] == bytes((0x1f, load, 0xb8)) and invocation['pc'] == 7 and data[10] == 0xb1,
                'Wrong Pointer.peer or packed arguments')
        edge = dict(PC=7, opcode=184, constant=invocation['operand']['Constant'], member=member, target=uid,
                    defining_class=cid, kind='native', caller=caller)
        digest = hashlib.sha256(data).hexdigest()
        require(intake['calls'].count(edge) == 1 and
                [(r['ClassID'], r['name'], r['descriptor'], r['Code_SHA256']) for r in intake['original_method_roots']
                 if r['UID'] == caller] == [(pointer['id'], name, signature, digest)], 'Missing original caller')
        entries.append(dict(method=uid, class_id=cid, owner=J.OWNER, name=name, descriptor=descriptor,
                            access=264, class_sha256=memory['class_sha256'], loader='vanilla-application',
                            source_id=J.JAR, operation=op, width=width))
        calls.append(dict(edge=edge, class_id=pointer['id'], descriptor=signature, Code_SHA256=digest))
    result = dict(verified=True, entries=entries, calls=calls, class_id=cid, class_sha256=memory['class_sha256'],
                  pointer_id=pointer['id'], pointer_sha256=pointer['origin']['sha256'],
                  native_executed=False, full_game_ready=False)
    validate(result)
    return result


def validate(proof):
    rows = proof['entries']
    require(proof['verified'] and len(rows) == len(proof['calls']) == len(TYPES)
            and len({r['method'] for r in rows} | {c['edge']['caller'] for c in proof['calls']}) == 2 * len(rows)
            and proof['class_id'] != proof['pointer_id'], 'Distinct scalar setters and callers required')
    for op, (r, call, spec) in enumerate(zip(rows, proof['calls'], TYPES, strict=True), 1):
        suffix, letter, width, _ = spec
        name, desc = 'set' + suffix, f'(L{POINTER};JJ{letter})V'
        uid, edge = r['method'], call['edge']
        require(type(uid) is int and uid > 0 and type(r['operation']) is int and type(r['width']) is int
                and r == dict(method=uid, class_id=proof['class_id'], owner=J.OWNER, name=name, descriptor=desc,
                              access=264, class_sha256=proof['class_sha256'], loader='vanilla-application',
                              source_id=J.JAR, operation=op, width=width), 'Incorrect scalar setter binding')
        require(call['class_id'] == proof['pointer_id'] and call['descriptor'] == f'(J{letter})V'
                and type(edge['caller']) is int and edge['caller'] > 0 and 0 < edge['constant'] <= 65535
                and edge == dict(PC=7, opcode=184, constant=edge['constant'], target=uid, caller=edge['caller'],
                                 defining_class=proof['class_id'], kind='native',
                                 member=dict(owner=J.OWNER, name=name, descriptor=desc, interface=False)),
                'Incorrect setter call')


def providers(proof, reference):
    validate(proof)
    return {str(r['method']): dict(r, family='jna_scalar_store', qualified_Source=reference) for r in proof['entries']}


def project(proof):
    validate(proof)
    imports = {M.OWNER: 'BYTE', M.MEMORY: 'PROC', J.MODULE: 'BYTE', 'boom_class_ensure32': 'PROC',
               'boom_trace_pool': 'BYTE', 'boom_trace_enter': 'PROC', 'boom_trace_leave': 'PROC',
               f"boom_class{proof['class_id']}": 'BYTE'}
    blocks = []
    for item in proof['entries']:
        uid = item['method']
        imports[f'boom_trace_method{uid}'] = 'BYTE'
        blocks.append(f'PUBLIC boom_m{uid},boom_m{uid}_native\n')
        blocks.append(J.R.native_adapter(uid, item['class_id'], J.MODULE, SERVICE, item['operation']))
    declarations = ''.join(f'EXTERN {name}:{kind}\n' for name, kind in sorted(imports.items()))
    return 'option casemap:none\n' + declarations + KERNEL.read_text('utf8') + '\n' + ''.join(blocks) + 'END\n'


def project_entry(previous):
    """Reuse the verified 64-byte report writer. Never persist addresses or values."""
    start, end = ' lea rcx,jil_report_name\n', ' call boom_main_jimage_write_report\n'
    require(previous.count(start) == previous.count(end) == 1 and previous.index(start) < previous.index(end)
            and previous.endswith('\nEND\n') and REPORT not in previous, 'Unexpected report owner')
    template = previous[previous.index(start):previous.index(end)]
    original = 'boom_jna_invoke_long_report'
    require(template.count(' call WriteFile\n') == 1 and template.count(',64\n') == 2
            and template.count(' lea rdx,' + original + '\n') == 1, 'Unknown invocation report ABI')
    write = template.replace('jil_report_name', 'jstore_report_name').replace(original, REPORT)
    units = ','.join(str(ord(ch)) for ch in REPORT_FILE)
    return (f'EXTERN {REPORT}:BYTE\n' + previous[:-4].replace(end, write + end)
            + f'.const\njstore_report_name WORD {units},0\nEND\n')


def decode(data):
    require(len(data) == 64, 'Wrong scalar store report size')
    values = struct.unpack('<16I', data)
    require(values[:4] == (0x53534e4a, 1, 64, len(TYPES)) and not any(values[12:]),
            'Wrong scalar store report version or padding')
    return dict(completed={'set' + t[0]: n for t, n in zip(TYPES, values[4:11], strict=True)}, rejected=values[11])
