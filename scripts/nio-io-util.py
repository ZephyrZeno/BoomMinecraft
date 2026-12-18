"""Bind the Windows IOUtil initializer to the original FileDescriptor field table."""
import hashlib
import importlib.util
from pathlib import Path
from types import SimpleNamespace


_spec = importlib.util.spec_from_file_location('nio_source_delta', Path(__file__).with_name('original-source-delta.py'))
A = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(A)
I = A.module('verify-translation-ir')
F = A.module('file-bootstrap-source')
R = F.R
Z = A.module('original-diagnostic-retirement-source')
require = A.require
OWNER = 'sun/nio/ch/IOUtil'
FD = 'java/io/FileDescriptor'
POOL = 'boom_provider_file_bootstrap_pool'
REGISTER = 'boom_provider_file_bootstrap_service'
LIMITS = 'boom_nio_vector_limit'
# The file bootstrap service reserves operation 2 for FileDescriptor registration.
METHODS = (('initIDs', '()V', REGISTER, 2), ('iovMax', '()I', LIMITS, 0), ('writevMax', '()J', LIMITS, 1))
FIELDS = [('fd', 'I', 2, 4, False), ('handle', 'J', 2, 8, False), ('append', 'Z', 2, 1, False)]


def original(cls, data, owner):
    src = cls['origin']
    raw = I.Source(data)
    require(raw.name == cls['name'] == owner and src['loader'] == 'bootstrap'
            and src['source_id'] == 'jdk:java.base' and not src.get('generated')
            and src['java_class_major'] == 65 and hashlib.sha256(data).hexdigest() == src['sha256']
            and len(raw.methods) == len(cls['method_ids']), 'Expected original JDK 21 class ' + owner)
    return raw


def initializer(raw, code):
    """Check the call sequence and both static stores, including their constant-pool references."""
    ops = list(I.stream(code))
    expected = [(184, 'initIDs', '()V'), (184, 'iovMax', '()I'), (179, 'IOV_MAX', 'I'),
                (184, 'writevMax', '()J'), (179, 'WRITEV_MAX', 'J')]
    require(len(ops) >= 6 and ops[-1]['opcode'] == 177, 'Incomplete IOUtil initializer')
    calls = []
    for op, (opcode, name, desc) in zip(ops[-6:-1], expected, strict=True):
        require(op['opcode'] == opcode, 'Different IOUtil initialization order')
        cp = op['operand']['Constant']
        member = raw.member(cp)
        require(member['owner'] == OWNER and member['name'] == name and member['descriptor'] == desc
                and not member.get('interface'), 'Different IOUtil reference')
        if opcode == 184:
            calls.append((op['pc'], cp))
        else:
            require(sum((f['name'], f['descriptor'], f['access']) == (name, desc, 0x18)
                        for f in raw.fields) == 1, 'Expected static final IOUtil field')
    return calls


def qualify(originals, layout, selection, trace, diagnostics):
    cls, blob = originals[OWNER]
    raw = original(cls, blob, OWNER)
    fd, data = originals[FD]
    fd_raw = original(fd, data, FD)
    require(fd['id'] == layout['class_id'] and fd['access'] & 0x611 == 0x11
            and fd['fields'] == [{k: f[k] for k in ('name', 'descriptor', 'access')} for f in fd_raw.fields],
            'FileDescriptor field inventory differs')
    fields = F.fields(fd, layout, FIELDS, SimpleNamespace(check=require))
    decl = {(m['name'], m['descriptor']): (uid, m) for uid, m in zip(cls['method_ids'], raw.methods, strict=True)}
    require(len(decl) == len(raw.methods), 'Duplicate IOUtil method')
    caller, start = decl['<clinit>', '()V']
    code = raw.code(start)['bytes']
    cid, digest = cls['id'], cls['origin']['sha256']
    require(start['access'] == 8 and selection['selected_methods'].get(str(caller)) ==
            dict(class_id=cid, name='<clinit>', descriptor='()V', code_sha256=hashlib.sha256(code).hexdigest(),
                 source_sha256=digest), 'Missing original IOUtil initializer')
    stops = {s[1]: int(s[2]) for s in Z.STUB.finditer(diagnostics)}
    rows = []
    for (name, desc, service, op), (pc, cp) in zip(METHODS, initializer(raw, code), strict=True):
        uid, method = decl[name, desc]
        label = f'boom_m{uid}'
        row = stops.get(label)
        require(method['access'] == 0x108 and raw.code(method) is None and row
                and str(uid) not in selection['selected_methods']
                and str(uid) not in selection['selected_runtime_provider_natives']
                and selection['unprovided_diagnostic_symbols'].count(label) == 1,
                'Expected a pending static IOUtil native')
        require(diagnostics.count(f'boom_diagnostic_row{row} DWORD {row},2,{cid},{uid},{cp},184\n') == 1
                and trace.count(f'boom_trace_method{uid} DWORD {uid},32\n QWORD OFFSET boom_t{cid}\n'
                                f' DWORD 0,{cid}\n QWORD 0\n') == 1, 'Wrong IOUtil diagnostic or trace')
        rows.append(dict(method=uid, class_id=cid, class_sha256=digest, owner=OWNER, loader='bootstrap',
                         source_id='jdk:java.base', name=name, descriptor=desc, access=method['access'],
                         caller=caller, PC=pc, constant=cp, diagnostic_row=row, service=service, operation=op))
    proof = dict(verified=True, methods=rows, descriptor=dict(class_id=fd['id'], fields=fields,
                 source_sha256=fd['origin']['sha256']), full_game_ready=False)
    checked(proof)
    return proof


def checked(proof):
    rows, fd = proof['methods'], proof['descriptor']
    require(proof['verified'] and len(rows) == len(METHODS), 'Incomplete IOUtil family')
    first = rows[0]
    for row, spec in zip(rows, METHODS, strict=True):
        require((row['name'], row['descriptor'], row['service'], row['operation']) == spec
                and row['owner'] == OWNER and row['loader'] == 'bootstrap' and row['source_id'] == 'jdk:java.base'
                and row['access'] == 0x108 and all(row[k] == first[k] for k in ('caller', 'class_id', 'class_sha256')),
                'Wrong IOUtil native identity')
    for key in ('method', 'constant', 'diagnostic_row', 'PC'):
        ids = [r[key] for r in rows]
        require(len(set(ids)) == len(ids) and all(type(v) is int and 0 < v < 2**32 for v in ids),
                'Invalid or duplicate native binding')
    require([r['PC'] for r in rows] == [first['PC'] + n for n in (0, 3, 9)]
            and all(type(k) is int and 0 < k < 2**32 for k in (first['caller'], first['class_id'], fd['class_id']))
            and first['caller'] not in {r['method'] for r in rows} and fd['class_id'] != first['class_id'],
            'Wrong IOUtil initializer identity')
    spans = []
    require(len(fd['fields']) == len(FIELDS), 'Incomplete FileDescriptor fields')
    for field, (name, desc, _, width, _) in zip(fd['fields'], FIELDS, strict=True):
        start = field['offset']
        require((field['name'], field['descriptor'], field['width']) == (name, desc, width)
                and type(start) is int and 0 <= start <= 2**32 - width and start % width == 0
                and all(start + width <= lo or start >= hi for lo, hi in spans), 'Wrong FileDescriptor layout')
        spans.append((start, start + width))
    return rows


def install(selection, diagnostics, proof, source_ref):
    rows = checked(proof)
    removed = {f"boom_m{m['method']}": m['diagnostic_row'] for m in rows}
    pending = selection['unprovided_diagnostic_symbols']
    require(all(pending.count(s) == 1 for s in removed), 'Missing IOUtil stop')
    after, inverse = Z.retire(diagnostics, sorted(removed), factories=set(), allowed_missing=set())
    require(Z.restore(after, inverse) == diagnostics
            and {r['symbol']: r['row'] for r in inverse['retired']} == removed, 'Wrong IOUtil retirement')
    providers = dict(selection['selected_runtime_provider_natives'])
    for row in rows:
        uid = str(row['method'])
        require(uid not in providers and uid not in selection['selected_methods']
                and str(row['caller']) in selection['selected_methods'], 'IOUtil selection changed')
        providers[uid] = dict(row, family='NIO_IOUtil', qualified_Source=source_ref)
    current = dict(selection, selected_runtime_provider_natives=providers,
                   unprovided_diagnostic_symbols=[s for s in pending if s not in removed])
    delta = A.source_difference(selection, current)
    require(delta['source_map_added_counts']['selected_runtime_provider_natives'] == len(rows)
            and not delta['new_method_ids'] and not delta['new_Class_states']
            and set(delta['removed_diagnostic_symbols']) == removed.keys(), 'Wrong IOUtil native delta')
    return current, after, inverse, delta


# OpenJDK 21 Windows libnio/ch/IOUtil.c uses 16 vectors and Long.MAX_VALUE bytes.
# The adapters retain the ordinary class initialization and exception checks.
LIMIT_CODE = f""".code
PUBLIC {LIMITS}
{LIMITS} PROC
 xor eax,eax
 test rcx,rcx
 jz nio_limit_done
 cmp DWORD PTR [rcx],0
 jne nio_limit_done
 test r9d,r9d
 jz nio_limit_vectors
 cmp r9d,1
 jne nio_limit_bad
 mov rax,07FFFFFFFFFFFFFFFh
 ret
nio_limit_vectors:
 mov eax,16
 ret
nio_limit_bad:
 mov DWORD PTR [rcx],7
nio_limit_done:
 ret
{LIMITS} ENDP
"""


def adapter_unit(proof):
    rows = checked(proof)
    cid = rows[0]['class_id']
    data = [f'boom_class{cid}', POOL, 'boom_trace_pool']
    procs = ['boom_class_ensure32', 'boom_trace_enter', 'boom_trace_leave', REGISTER]
    bodies = [LIMIT_CODE]
    for row in rows:
        uid = row['method']
        data.append(f'boom_trace_method{uid}')
        bodies.append(f'PUBLIC boom_m{uid}\nPUBLIC boom_m{uid}_native\n')
        bodies.append(R.native_adapter(uid, cid, POOL, row['service'], row['operation']))
    return ('option casemap:none\n' + ''.join(f'EXTERN {k}:BYTE\n' for k in data)
            + ''.join(f'EXTERN {k}:PROC\n' for k in procs) + ''.join(bodies) + 'END\n')
