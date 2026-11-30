"""Pure ASM renderer for source-bound Unsafe.allocateInstance execution."""
from __future__ import annotations

POOL = 'boom_unsafe_allocate_instance_pool'
SERVICE = 'boom_unsafe_allocate_instance_service'
EXTERNAL = 'boom_unsafe_allocate_instance_external'
PROCEDURES = (
    'boom_heap_contains', 'boom_object_check', 'boom_runtime_row',
    'boom_java_class_typeid', 'boom_class_ensure32', 'boom_object_new',
    'boom_exception_set32', 'boom_mhn_method_owner_enter',
    'boom_mhn_method_owner_leave', 'boom_mhn_method_scratch_acquire',
    'boom_mhn_method_scratch_set', 'boom_mhn_method_scratch_release',
)


def assembly(kernel: str) -> str:
    """Render a code-only provider; the caller supplies the proven readonly ROM.

    EXTERNAL is a raw ctx/argv adapter. An original native Frame32 tracing
    facade must bind it separately; this renderer does not change Frame flags
    or source-native availability and does not manufacture Java source Code.
    """
    if not isinstance(kernel, str) or '\r' in kernel or not kernel.endswith('\n'):
        raise ValueError('Expected exact LF-terminated kernel source')
    if any(line.strip().upper() == 'END' for line in kernel.splitlines()):
        raise ValueError('Kernel must be an include without END')
    if kernel.count(SERVICE + ' PROC FRAME') != 1:
        raise ValueError('Expected exactly one allocation service')
    imports = ''.join('EXTERN ' + name + ':PROC\n' for name in PROCEDURES)
    wrapper = (
        '.code\nPUBLIC ' + EXTERNAL + '\n' + EXTERNAL + ' PROC\n'
        ' lea r8,' + POOL + '\n xor r9d,r9d\n jmp ' + SERVICE + '\n'
        + EXTERNAL + ' ENDP\n'
    )
    return ('option casemap:none\n' + imports + 'EXTERN ' + POOL + ':BYTE\n'
            + kernel + '\n' + wrapper + 'END\n')


import hashlib

OWNER = 'jdk/internal/misc/Unsafe'
NAME = 'allocateInstance'
DESCRIPTOR = '(Ljava/lang/Class;)Ljava/lang/Object;'


def project_native(class_row, raw, original_methods):
    origin = class_row['origin']
    if (class_row['name'], origin['loader'], origin['source_id'], class_row['access']) != (
            OWNER, 'bootstrap', 'jdk:java.base', 0x31):
        raise ValueError('Original final bootstrap Unsafe required')
    sha = hashlib.sha256(raw).hexdigest()
    if sha != origin['sha256'] or origin.get('generated'):
        raise ValueError('Original Unsafe Class identity differs')
    owner, methods = original_methods(raw)
    if owner != OWNER or len(methods) != len(class_row['method_ids']):
        raise ValueError('Original Unsafe method inventory differs')
    found = [(slot, uid, method) for slot, (uid, method) in enumerate(
        zip(class_row['method_ids'], methods))
        if (method['name'], method['descriptor']) == (NAME, DESCRIPTOR)]
    if len(found) != 1:
        raise ValueError('Exact allocation native declaration required')
    slot, uid, method = found[0]
    if method['access'] != 0x101 or method['code'] is not None:
        raise ValueError('Original public instance native Code0 required')
    if method['annotations'] != ['Ljdk/internal/vm/annotation/IntrinsicCandidate;']:
        raise ValueError('Original allocation annotations differ')
    return dict(method=uid, class_id=class_row['id'], owner=owner,
                class_sha256=sha, name=NAME, descriptor=DESCRIPTOR,
                access=0x101, slot=slot, annotations=method['annotations'],
                code_sha256=None, argument_count=2, operation=0)


def native_assembly(native, native_adapter):
    if (native['owner'], native['name'], native['descriptor'], native['access'],
        native['code_sha256'], native['argument_count'], native['operation']) != (
            OWNER, NAME, DESCRIPTOR, 0x101, None, 2, 0):
        raise ValueError('Projected original allocation native required')
    uid, holder = native['method'], native['class_id']
    pool = 'boom_unsafe_allocate_instance_pool'
    service = 'boom_unsafe_allocate_instance_service'
    procedures = {'boom_class_ensure32', 'boom_trace_enter', 'boom_trace_leave', service}
    data = {pool, 'boom_trace_pool', 'boom_trace_method' + str(uid), 'boom_class' + str(holder)}
    result = 'option casemap:none\n'
    result += ''.join('EXTERN ' + symbol + ':' + ('PROC' if symbol in procedures else 'BYTE')
                      + '\n' for symbol in sorted(procedures | data))
    result += 'PUBLIC boom_m' + str(uid) + '\nPUBLIC boom_m' + str(uid) + '_native\n'
    # Keep the committed adapter algorithm byte-for-byte. This only supplies
    # source identities and the new native pool/service, without Frame changes.
    result += native_adapter(uid, holder, pool, service, 0) + '\nEND\n'
    return result
