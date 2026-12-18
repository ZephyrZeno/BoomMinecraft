"""Extend the selected MASM library provider and its matching shutdown owner."""
import importlib.util
from pathlib import Path


spec = importlib.util.spec_from_file_location('management', Path(__file__).with_name('management-library-source.py'))
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
require, replace = M.require, M.replace


def checked(proof):
    methods, slots = proof['methods'], proof['slots']
    require(proof['verified'] and proof['vm_options'] == []
            and proof['kernel'] == M.A.artifact(M.KERNEL)
            and proof['jimage'] == M.A.artifact(M.JIMAGE)
            and proof['lifecycle'] == M.A.artifact(M.J.ORIGINAL_KERNEL)
            and tuple((m['name'], m['descriptor'], m['access']) for m in methods) == M.ENTRIES
            and [m['operation'] for m in methods] == list(range(len(M.ENTRIES)))
            and len({m['method'] for m in methods}) == len(methods)
            and len({m['class_id'] for m in methods}) == 1
            and tuple(s['name'] for s in slots) == M.OPTIONAL
            and len({s['index'] for s in slots}) == len(slots), 'Management source changed')
    cid = methods[0]['class_id']
    require(all(s['symbol'] == f"boom_s{cid}_{s['index']}" for s in slots),
            'Incorrect optional capability storage')
    return cid


def library(extension):
    if extension:
        return 'management_ext', 'mx', 5, M.SERVICE
    return 'management', 'mg', 4, M.J.SERVICE


def lifecycle(extension=False):
    """Specialize the single-module lifecycle, retaining all lock and failure paths."""
    lib, stem, _, _ = library(extension)
    base = M.J.lifecycle_variant(M.J.ORIGINAL_KERNEL.read_text('utf8'))
    base = replace(base, 'mov r8d,10\n', f'mov r8d,{len(lib) + 4}\n')
    base = replace(base, 'mov r8d,6\n', f'mov r8d,{len(lib)}\n', 2)
    base = base.replace('boom_jimage_native_library_service', f'boom_{lib}_native_library_service')
    return base.replace('jll_', stem + 'll_').replace('jlib_', stem + 'lib_')


def helpers(extension=False):
    """Reuse the actual String layout and both compact and wide name paths."""
    lib, stem, _, fallback = library(extension)
    n = len(lib)
    source = M.JIMAGE.read_text('utf8')
    start = source.index('jlib_source_name PROC')
    end = source.index('jlib_raise_bad_version ENDP') + len('jlib_raise_bad_version ENDP')
    body = source[start:end]
    # Prefix, eight version digits and postfix use 47 UTF-16 units after shadow space.
    require(' sub rsp,200\n' in body and 32 + 2 * (47 + n) <= 200, 'Bad version message exceeds frame')
    for opcode in ('cmp ecx', 'mov r9d', 'mov ecx'):
        body = replace(body, opcode + ',6\n', f'{opcode},{n}\n')
    body = replace(body, 'mov r8d,53\n', f'mov r8d,{47 + n}\n')
    route = source[source.index(M.J.SERVICE + ' PROC FRAME'):]
    route = replace(route, 'mov r8d,10\n', f'mov r8d,{n + 4}\n')
    route = replace(route, 'mov r8d,6\n', f'mov r8d,{n}\n')
    route = route.replace('jimage', lib)
    route = replace(route, 'call boom_native_library_service\n', 'call ' + fallback + '\n')
    text = body + f'\nPUBLIC boom_native_library_with_{lib}_service\n' + route
    for label in ('jlib_', 'jls_', 'jlv_', 'jroute_'):
        text = text.replace(label, stem + label[1:])
    return text


def module_data(extension=False):
    lib, stem, kind, _ = library(extension)
    name = ','.join(map(str, (lib + '.dll').encode('ascii')))
    return f""".const
{stem}lib_name WORD {name}
.data
ALIGN 8
PUBLIC boom_{lib}_library_module
boom_{lib}_library_module DWORD 0444F4D42h,1,{kind},0
 QWORD 0
 DWORD 0,0
 QWORD OFFSET boom_{lib}_on_load,OFFSET mgmt_on_close,OFFSET boom_management_interface,0
PUBLIC boom_{lib}_library_pool
boom_{lib}_library_pool DWORD 042494C4Eh,1,1,64
 QWORD OFFSET boom_{lib}_library_module,0
.code
PUBLIC boom_{lib}_native_library_service
"""


def service(proof):
    cid = checked(proof)
    decl = [f'EXTERN boom_layout{cid}:BYTE', f'MGMT_LAYOUT TEXTEQU <boom_layout{cid}>']
    stores = []
    for s in proof['slots']:
        decl.append(f"EXTERN {s['symbol']}:BYTE")
        stores.extend((' mov edx,eax', ' and edx,1', f" mov BYTE PTR [{s['symbol']}],dl", ' shr eax,1'))
    kernel = replace(M.KERNEL.read_text('utf8'), ' ; MGMT_OPTIONAL_STORES', '\n'.join(stores))
    return '\n'.join(decl) + '\n' + module_data() + lifecycle() + helpers() + kernel


def native_entries(proof):
    """Keep new Java frames separate from the existing provider's stack guards."""
    cid = checked(proof)
    decl = ['option casemap:none', f'EXTERN boom_class{cid}:BYTE', f'EXTERN {M.POOL}:BYTE',
            'EXTERN boom_management_service:PROC', 'EXTERN boom_class_ensure32:PROC',
            'EXTERN boom_trace_pool:BYTE', 'EXTERN boom_trace_enter:PROC', 'EXTERN boom_trace_leave:PROC']
    adapters = []
    for method in proof['methods']:
        uid = method['method']
        decl.append(f'EXTERN boom_trace_method{uid}:BYTE')
        adapters.append(f'PUBLIC boom_m{uid}\nPUBLIC boom_m{uid}_native\n')
        adapters.append(M.R.native_adapter(uid, cid, M.POOL, 'boom_management_service', method['operation']))
    return '\n'.join(decl) + '\n' + ''.join(adapters) + 'END\n'


def provider(text, proof):
    require(text.endswith('\nEND\n') and M.SERVICE not in text and text.count(M.J.extension(None)) == 1
            and text.count(M.JIMAGE.read_text('utf8')) == 1, 'An unchanged JIMAGE service is required')
    # JNA's own external load and unload handling stays ahead of the built-in chain.
    for name in ('load', 'unload'):
        uid = proof['routes'][name]
        require(f' jmp boom_jna_library_service\nboom_m{uid}_native ENDP\n' in text, 'Missing JNA route')
    find = proof['routes']['findBuiltinLib']
    require(f' jmp {M.J.SERVICE}\nboom_m{find}_native ENDP\n' in text, 'Missing builtin discovery')
    routed = text
    for opcode, count in (('jmp', 2), ('call', 1)):
        routed = replace(routed, f' {opcode} {M.J.SERVICE}\n', f' {opcode} {M.SERVICE}\n', count)
    require(routed.replace(M.SERVICE, M.J.SERVICE) == text, 'Non-reversible adapter edit')
    return routed[:-4] + service(proof) + 'END\n'


def owner(text, proof):
    checked(proof)
    require('boom_management_' not in text and text.count(f" call boom_m{proof['routes']['unload']}\n") == 1,
            'Original main library shutdown owner required')
    changes = [
        ('EXTERN boom_jimage_library_module:BYTE\n',
         'EXTERN boom_management_library_module:BYTE\nEXTERN boom_management_start:PROC\n'
         'EXTERN boom_jimage_library_module:BYTE\n'),
        ('mj_module_rows QWORD OFFSET boom_jimage_library_module\n',
         f"mj_module_rows QWORD OFFSET boom_management_library_module\n DWORD {proof['literal']},4\n"
         ' QWORD OFFSET boom_jimage_library_module\n'),
        ('mju_next_module:\n cmp edi,3\n', 'mju_next_module:\n cmp edi,4\n'),
        ('mjp_ready:\n lea rcx,boom_provider_jimage_native_map_pool\n',
         'mjp_ready:\n call boom_management_start\n test eax,eax\n jnz mjp_failure\n'
         ' lea rcx,boom_provider_jimage_native_map_pool\n')]
    result = text
    for old, new in changes:
        result = replace(result, old, new)
    restored = result
    for old, new in reversed(changes):
        restored = replace(restored, new, old)
    require(restored == text, 'Management altered unrelated VM startup or cleanup')
    return result
