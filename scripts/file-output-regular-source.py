"""Qualify FileOutputStream.open0 and extend the installed assembly file services."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PROVIDERS = ROOT / 'native/providers'
STANDARD = PROVIDERS / 'file_output_standard.asm.inc'
REGULAR = PROVIDERS / 'file_output_regular.asm.inc'
DISPATCH = PROVIDERS / 'file_output_dispatch.asm.inc'
DESC = '(Ljava/lang/String;Z)V'
OWNED = {'boom_file_output_open_owned', 'boom_file_output_write_owned'}


def load(name):
    spec = importlib.util.spec_from_file_location(
        'regular_output_' + name.replace('-', '_'), Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


W = load('file-output-standard-source')
F = load('raf-regular-open-source')
S = load('runtime-provider-source')
D = load('windows-directory-source')
A, I, R, Z, require = D.A, D.I, D.R, D.Z, D.check


def call_site(raw, method):
    code = raw.code(method)
    require(method['access'] == 2 and method['name'] == 'open' and method['descriptor'] == DESC and code,
            'Expected the original private FileOutputStream.open')
    ops = list(I.stream(code['bytes']))
    sites = []
    for i, op in enumerate(ops):
        if op['opcode'] != 182:
            continue
        index = op['operand']['Constant']
        if raw.member(index) == dict(owner=W.OWNER, name='open0', descriptor=DESC, interface=False):
            require(i >= 3 and [x['opcode'] for x in ops[i-3:i]] == [42, 43, 28],
                    'Expected this, path and the original append argument')
            sites.append(dict(PC=op['pc'], CP=index, opcode=182))
    require(len(sites) == 1, 'Expected one open0 invocation')
    return sites[0], hashlib.sha256(code['bytes']).hexdigest()


def adapter(method):
    uid = method['method']
    native = R.native_adapter(uid, method['class_id'], W.POOL, W.SERVICE, method['operation'])
    require(native.startswith('.code\n'), 'Expected a native entry in the code section')
    return native.replace('.code\n', f'.code\nPUBLIC boom_m{uid}\nPUBLIC boom_m{uid}_native\n', 1)


def qualify(summary, classes, selection, trace, diagnostics, observation, pack, shared):
    provider = json.loads(A.checked(pack).read_bytes())
    require(provider['family'] == 'normal-file-output-standard-v1', 'Expected the installed output provider')
    metadata = provider['file_output_standard_metadata']
    meta = json.loads(A.checked(metadata).read_bytes())
    require(W.index(summary, classes, S) == meta, 'Original output methods, layouts or C inputs changed')
    output = A.checked(provider['assembly']).read_text('utf8')
    require(W.data(meta) in output and STANDARD.read_text('utf8').strip() in output,
            'Registered output layout and service must match')
    selected = selection['selected_runtime_provider_natives']
    for entry in meta['methods']:
        require(selected.get(str(entry['method'])) == entry and output.count(adapter(entry)) == 1,
                'Expected the existing original write adapter')
    owners = A.checked(shared['assembly']).read_text('utf8')
    require(shared['role'] == 'RAF-Context32-shared-provider' and F.project(F.restore(owners)) == owners,
            'Expected the current shared file owner')
    close = [m for m in selected.values() if m['owner'] == W.FD and m['name'] == 'close0']
    fd = classes[meta['descriptor']['class_id']]
    require(len(close) == 1 and close[0]['descriptor'] == '()V' and close[0]['operation'] == 7
            and close[0]['class_sha256'] == fd['origin']['sha256'] and fd['name'] == W.FD
            and f"boom_m{close[0]['method']}_native PROC\n lea r8,boom_provider_file_input_pool\n"
                " mov r9d,7\n jmp boom_provider_file_input_service\n" in owners,
            'Existing source FD.close0 is required')
    for name in ('INT', 'HANDLE', 'APPEND'):
        value = next(row['offset'] for row in meta['descriptor']['fields']
                     if row['name'] == dict(INT='fd', HANDLE='handle', APPEND='append')[name])
        require(f'FIR_FD_{name} EQU {value}\n' in owners, 'FD layouts disagree')
    cls = classes[meta['owner']]
    origin, cid = cls['origin'], cls['id']
    require(cls['name'] == W.OWNER and origin['loader'] == 'bootstrap' and origin['source_id'] == 'jdk:java.base'
            and origin['java_class_major'] == 65 and not origin.get('generated'), 'Original Java 21 class required')
    binary, backing = A.original_class(summary, cls)
    raw = I.Source(binary)
    require(raw.name == W.OWNER and hashlib.sha256(binary).hexdigest() == origin['sha256'], 'Wrong source class')
    members = [(u, m) for u, m in zip(cls['method_ids'], raw.methods, strict=True) if m['descriptor'] == DESC]
    wrappers = [(u, m) for u, m in members if m['name'] == 'open']
    natives = [(u, m) for u, m in members if m['name'] == 'open0']
    require(len(wrappers) == len(natives) == 1, 'Unique wrapper and native declaration required')
    caller, wrapper = wrappers[0]
    uid, method = natives[0]
    site, digest = call_site(raw, wrapper)
    require(selection['selected_methods'].get(str(caller)) == dict(class_id=cid, name='open', descriptor=DESC,
            code_sha256=digest, source_sha256=origin['sha256']), 'Original Java wrapper is missing')
    name = f'boom_m{uid}'
    require(method['access'] == 0x102 and raw.code(method) is None and str(uid) not in selection['selected_methods']
            and str(uid) not in selection['selected_runtime_provider_natives']
            and name in selection['unprovided_diagnostic_symbols'], 'Expected unprovided private instance native')
    matches = [m for m in Z.STUB.finditer(diagnostics) if m[1] == name]
    require(len(matches) == 1, 'Expected one native stop')
    row = int(matches[0][2])
    words = [row, 2, cid, uid, site['CP'], site['opcode']]
    require(diagnostics.count(f'boom_diagnostic_row{row} DWORD ' + ','.join(map(str, words)) + '\n') == 1
            and trace.count(f'boom_trace_method{uid} DWORD {uid},32\n QWORD OFFSET boom_t{cid}\n'
                            f' DWORD 0,{cid}\n QWORD 0\n') == 1, 'Native frame or diagnostic differs')
    require(observation['verified'] and observation['diagnostic']['DWORDs'] == words
            and observation['diagnostic']['canonical_stop'] == matches[0][0]
            and observation['target']['UID'] == uid and observation['target']['origin'] == origin,
            'Native declaration does not match the observed diagnostic')
    native = dict(method=uid, class_id=cid, owner=W.OWNER, name='open0', descriptor=DESC, access=258,
                  loader='bootstrap', source_id='jdk:java.base', class_sha256=origin['sha256'],
                  operation=2, diagnostic_row=row)
    return dict(verified=True, native=native, caller=caller, site=site, writes=meta['methods'], close=close[0],
                output_object=provider['object'], shared_object=shared['object'],
                inputs=[pack, metadata, provider['assembly'], provider['object'], shared['assembly'], shared['object'],
                        *backing, *meta['native_sources'].values(), *[A.artifact(p) for p in (
                            __file__, STANDARD, DISPATCH, REGULAR, W.__file__, F.__file__, F.C.__file__, F.C.KERNEL,
                            F.OPEN, S.__file__, D.__file__, A.__file__, I.__file__, R.__file__, Z.__file__)]],
                new_registered_root_cells=0, new_original_Java_Code=0, full_game_ready=False)


def validate_native(proof):
    n = proof['native']
    require(proof['verified'] and (n['owner'], n['name'], n['descriptor'], n['access'], n['operation'])
            == (W.OWNER, 'open0', DESC, 258, 2), 'Unexpected output entry')
    return n


def apply_edits(previous, edits):
    """Reject ambiguous splice points and verify the complete inverse projection."""
    result = previous
    for before, after in edits:
        require(result.count(before) == 1 and after not in result, 'Unexpected assembly anchor ' + before[:60])
        result = result.replace(before, after, 1)
    restored = result
    for before, after in reversed(edits):
        require(restored.count(after) == 1, 'Ambiguous assembly edit')
        restored = restored.replace(after, before, 1)
    require(restored == previous, 'Complete original assembly must be recoverable')
    return result


def project_output(previous, proof):
    n = validate_native(proof)
    extra = ''.join(f'EXTERN {name}:PROC\n' for name in sorted(OWNED))
    extra += f"EXTERN boom_trace_method{n['method']}:BYTE\n"
    return apply_edits(previous, [
        ('option casemap:none\n', 'option casemap:none\n' + extra),
        (' cmp rsi,QWORD PTR [FOS_STD_ERR]\n jne fos_std_unsupported\n',
         ' cmp rsi,QWORD PTR [FOS_STD_ERR]\n je fos_std_identity\n'
         ' mov r12,rsi\n mov edi,2\n jmp fos_std_done\n'),
        (' cmp r15d,1\n ja fos_bad\n', ' cmp r15d,2\n ja fos_bad\n'),
        (' test r15d,r15d\n jnz fos_array\n',
         ' cmp r15d,2\n je fos_open_owned\n test r15d,r15d\n jnz fos_array\n'),
        (' cmp edx,1\n je fos_closed\n', ' cmp edx,1\n je fos_closed\n cmp edx,2\n je fos_write_owned\n'),
        (' jz fos_write_failed\n', ' jz fos_write_failed\nfos_check_progress:\n'),
        ('\nfos_write_failed:\n', '\n' + DISPATCH.read_text('utf8') + '\nfos_write_failed:\n'),
        ('\nEND\n', '\n' + adapter(n) + 'END\n'),
    ])


def project_shared(previous):
    # Keep the historical input path behavior. Output must reject embedded
    # NUL before a truncating CreateFileW can be issued on a prefix.
    require(previous.count(' call rfio_publish\n') == 1 and 'EXTERN WriteFile:' not in previous,
            'Expected a single RAF publisher')
    return apply_edits(previous, [
        ('option casemap:none\n', 'option casemap:none\nEXTERN WriteFile:PROC\n'),
        ('fir_path PROC PRIVATE FRAME\n', 'fir_path PROC PRIVATE\n xor r8d,r8d\n jmp fir_path_checked\n'
         'fir_path ENDP\nfir_path_checked PROC PRIVATE FRAME\n'),
        (' test rsi,rsi\n jz fir_path_null\n',
         ' mov DWORD PTR [rsp+56],r8d\n test rsi,rsi\n jz fir_path_null\n'),
        ('fir_path_length_ready:\n', 'fir_path_length_ready:\n cmp DWORD PTR [rsp+56],0\n'
         ' je fir_path_allow_prefix\n cmp rcx,rsi\n je fir_path_allow_prefix\n'
         ' mov r13d,123\n jmp fir_path_done\nfir_path_allow_prefix:\n'),
        (' pop rbx\n ret\nfir_path ENDP\n', ' pop rbx\n ret\nfir_path_checked ENDP\n'),
        (' call rfio_publish\n', ' mov BYTE PTR [rsp+168],0\n call rfio_publish\n'),
        (' mov BYTE PTR [r8+FIR_FD_APPEND],0\n lock inc QWORD PTR [boom_file_input_live_handles]\n',
         ' movzx ecx,BYTE PTR [rbx+88]\n mov BYTE PTR [r8+FIR_FD_APPEND],cl\n'
         ' lock inc QWORD PTR [boom_file_input_live_handles]\n'),
        ('\nEND\n', '\n' + REGULAR.read_text('utf8') + '\nEND\n'),
    ])


def install(selection, diagnostics, proof, reference):
    n = validate_native(proof)
    uid = str(n['method'])
    symbol = 'boom_m' + uid
    require(proof['verified'] and uid not in selection['selected_runtime_provider_natives']
            and symbol in selection['unprovided_diagnostic_symbols'], 'Original output stop required')
    updated = copy.deepcopy(selection)
    after, retirement = Z.retire(diagnostics, [symbol], factories=set(), allowed_missing=set())
    require(Z.restore(after, retirement) == diagnostics
            and retirement['retired'][0]['row'] == n['diagnostic_row'], 'Wrong native diagnostic')
    family = 'FileOutputStream_regular'
    updated['selected_runtime_provider_natives'][uid] = dict(n, family=family, qualified_Source=reference)
    updated['unprovided_diagnostic_symbols'] = sorted(set(selection['unprovided_diagnostic_symbols']) - {symbol})
    delta = A.source_difference(selection, updated)
    require(not delta['new_method_ids'] and not delta['new_Class_states']
            and delta['source_map_added_counts']['selected_runtime_provider_natives'] == 1
            and delta['removed_diagnostic_symbols'] == [symbol], 'Unexpected selection changes')
    return updated, after, retirement, delta
