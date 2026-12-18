"""Bind a Java 21 platform provider's privileged load to an independent ASM library."""
import hashlib
import importlib.util
from pathlib import Path
import struct


spec = importlib.util.spec_from_file_location('mgmt_asm', Path(__file__).with_name('management-library-assembly.py'))
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)
M = B.M
C = M.load('normal-lambda-static-cohort-source')
L = M.load('management-library-linked')
require, replace = M.require, M.replace
PROVIDER = M.PROVIDER
SERVICE = 'boom_native_library_with_management_ext_service'
MODULE = 'boom_management_ext_library_module'
POOL = 'boom_management_ext_library_pool'
CALLBACK = 'boom_management_ext_on_load'
NATIVE = 'boom_management_ext_native_library_service'


def request(cls, raw, selected, plan):
    """Check both Code arrays and the actual metafactory handle, including its result type."""
    require(C.privileged_action(plan) and plan['host'] == dict(
        class_id=cls['id'], name=PROVIDER, origin=cls['origin']), 'Expected the original privileged action host')
    uid, init = M.next_method(cls, raw, '<clinit>', '()V')
    code = raw.code(init)['bytes']
    digest = hashlib.sha256(code).hexdigest()
    require(selected.get(str(uid)) == dict(class_id=cls['id'], name='<clinit>', descriptor='()V',
            source_sha256=cls['origin']['sha256'], code_sha256=digest), 'Original initializer not selected')
    ops = list(M.I.stream(code))
    sites = [i for i, op in enumerate(ops) if op['opcode'] == 186 and op['operand']['Constant'] == plan['constant']]
    require(len(sites) == 1 and sites[0] + 1 < len(ops), 'Unique initializer factory required')
    op, call = ops[sites[0]:sites[0] + 2]
    require(plan['source_instruction'] == dict(method=uid, name='<clinit>', descriptor='()V',
            pc=op['pc'], code_sha256=digest) and call['opcode'] == 184
            and raw.member(call['operand']['Constant']) == dict(owner='java/security/AccessController',
                name='doPrivileged', descriptor='(Ljava/security/PrivilegedAction;)Ljava/lang/Object;', interface=False),
            'Privileged invocation changed')
    indy = raw.symbol(plan['constant'])['InvokeDynamic']
    require(indy['name'] == 'run' and indy['descriptor'] == plan['factory_descriptor']
            and indy['bootstrap'] == plan['bootstrap'] == dict(reference_kind=6, owner=C.C.BOOTSTRAP,
                name='metafactory', descriptor=C.C.DESCRIPTOR, interface=False)
            and [raw.symbol(i) for i in indy['arguments']] == [
                dict(MethodType=plan['sam_descriptor']), dict(Handle=plan['implementation']),
                dict(MethodType=plan['instantiated_descriptor'])], 'Different privileged action bootstrap')
    target = plan['implementation']
    method, impl = M.next_method(cls, raw, target['name'], target['descriptor'])
    require(target['owner'] == PROVIDER and not target['interface'] and impl['access'] == 0x100a
            and target['name'].startswith('lambda$static$') and target['descriptor'] == '()Ljava/lang/Void;',
            'Expected private static original library action')
    site = M.load_site(cls, raw, selected, library=b'management_ext', prefix='lambda$static$')
    member = plan['implementation_member']
    require(site['caller'] == method == member['method'] and site['code_sha256'] == member['code_sha256']
            and member['class_id'] == cls['id'] and member['class_sha256'] == cls['origin']['sha256']
            and all(member[k] == target[k] for k in ('owner', 'name', 'descriptor'))
            and member['access'] == impl['access'], 'Load action differs from selected implementation')
    return dict(initializer=uid, factory_PC=op['pc'], constant=plan['constant'], load_site=site)


def qualify(cls, blob, selection, plan, index, management):
    B.checked(management)
    raw = M.original(cls, blob, PROVIDER)
    info = request(cls, raw, selection['selected_methods'], plan)
    for name, uid in management['routes'].items():
        method = selection['selected_runtime_provider_natives'][str(uid)]
        require(method['owner'] == M.LOADER and method['name'] == name and method['access'] & 256,
                'Missing original NativeLibraries adapter')
    literal = M.module_literal(index, b'management_ext')
    require(literal != management['literal'], 'Shared module name identity')
    return dict(verified=True, class_id=cls['id'], class_sha256=cls['origin']['sha256'],
                literal=literal, management=management, **info, runtime_language='assembly',
                extension_native_methods=[], executed=False)


def checked(proof):
    management = proof['management']
    B.checked(management)
    require(proof['verified'] and proof['extension_native_methods'] == []
            and type(proof['literal']) is int and 0 <= proof['literal'] < 2**32
            and proof['literal'] != management['literal']
            and set(management['routes']) == {'load', 'unload', 'findBuiltinLib'}
            and len(set(management['routes'].values())) == 3, 'Invalid extension proof')
    return management


def callback():
    """Keep the version, VM epoch and registered-thread checks of the base library."""
    kernel = M.KERNEL.read_text('utf8')
    begin, end = 'PUBLIC boom_management_on_load\n', 'boom_management_on_load ENDP\n'
    require(kernel.count(begin) == kernel.count(end) == 1, 'Unrecognized management callback')
    body = kernel[kernel.index(begin):kernel.index(end) + len(end)]
    body = replace(body, 'boom_management_library_module', MODULE)
    return replace(body, 'boom_management_on_load', CALLBACK, 3).replace('mgl_', 'mxl_')


def service():
    return B.module_data(True) + B.lifecycle(True) + B.helpers(True) + callback()


def provider(text, proof):
    management = checked(proof)
    original = B.service(management) + 'END\n'
    require(text.endswith(original) and text.count(original) == 1 and 'boom_management_ext_' not in text,
            'Expected one unchanged management service')
    start = text[:-len(original)]
    for op in ('load', 'unload'):
        uid = management['routes'][op]
        require(f' jmp boom_jna_library_service\nboom_m{uid}_native ENDP\n' in start, 'Missing JNA route')
    uid = management['routes']['findBuiltinLib']
    require(f' jmp {M.SERVICE}\nboom_m{uid}_native ENDP\n' in start, 'Missing library discovery')
    routed = start
    for opcode, count in (('jmp', 2), ('call', 1)):
        routed = replace(routed, f' {opcode} {M.SERVICE}\n', f' {opcode} {SERVICE}\n', count)
    require(routed.replace(SERVICE, M.SERVICE) == start, 'Non-reversible library routing')
    return routed + original[:-4] + service() + 'END\n'


def owner(text, proof):
    management = checked(proof)
    require(MODULE not in text and text.count(f" call boom_m{management['routes']['unload']}\n") == 1,
            'Original management shutdown owner required')
    first = 'mj_module_rows QWORD OFFSET boom_management_library_module\n'
    require(first + f" DWORD {management['literal']},4\n" in text, 'Wrong management literal')
    decl = 'EXTERN boom_management_library_module:BYTE\n'
    edits = [(decl, f'EXTERN {MODULE}:BYTE\n' + decl),
             (first, f"mj_module_rows QWORD OFFSET {MODULE}\n DWORD {proof['literal']},5\n"
                     ' QWORD OFFSET boom_management_library_module\n'),
             ('mju_next_module:\n cmp edi,4\n', 'mju_next_module:\n cmp edi,5\n')]
    result = text
    for before, after in edits:
        result = replace(result, before, after)
    restored = result
    for before, after in reversed(edits):
        restored = replace(restored, after, before)
    require(restored == text, 'Extension changed unrelated VM startup or shutdown code')
    return result
