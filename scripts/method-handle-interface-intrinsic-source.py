"""Generate the x64 linkToInterface handler, cache and resolver bindings.

MIDP4 adds one MHID64 pointer. The existing virtual and interface paths share
the ordinary method record, signature, rooting and DSPV call conventions.
"""

import hashlib
import importlib.util
from pathlib import Path


def _virtual():
    path = Path(__file__).with_name('method-handle-virtual-dispatch-source.py')
    spec = importlib.util.spec_from_file_location('interface_previous_virtual', path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


V = _virtual()
HANDLER = 'boom_mhn_intrinsic_dispatch_interface'
DIRECTORY = 'boom_mhn_interface_dispatch_directory'
QUERY = 'boom_mhn_interface_source_query'


def _project(previous, edits):
    """Only accept the exact previous ABI. Record each reversible edit."""
    source, inverse = previous, []
    for before, after in edits:
        V.require(source.count(before) == 1, 'Expected one ABI site for ' + before[:80])
        offset = source.index(before)
        source = source[:offset] + after + source[offset + len(before):]
        inverse.append(dict(offset=offset, before=before, after=after))
    check = source
    for item in reversed(inverse):
        at, after = item['offset'], item['after']
        V.require(check[at:at + len(after)] == after, 'Source projection mismatch')
        check = check[:at] + item['before'] + check[at + len(after):]
    V.require(check == previous, 'Cannot recover previous assembly')
    return source, dict(edits=inverse, original_SHA256=hashlib.sha256(previous.encode()).hexdigest(),
                        whole_previous_Source_inverse=True)


def bind_pools(model, owner_pool):
    """Bind the same original declaration in both independent handler tables."""
    resolver = V.resolver_assembly(model)
    row = model['rows'][3]
    uid = row['original_declaration_uid']
    V.require(row['kind'] == 4 and row['name'] == 'linkToInterface' and row['handler'] is None
              and type(uid) is int and 0 <= uid < 2**32
              and sum(item['original_declaration_uid'] == uid for item in model['rows']) == 1,
              'Expected one unbound interface declaration')
    V.require('boom_mhn_intrinsic_owner_pool DWORD 05049484Dh,2,192,' in owner_pool
              and ' DWORD 1152,1084,6,32,192,0\n' in owner_pool
              and f' DWORD {model["holder"]},{model["RMN"]}\n' in owner_pool
              and f' QWORD 0{model["source_epoch"]:x}h,0{model["namespace"]:x}h\n' in owner_pool,
              'MHIP2 and MHIS must use the same source domain')
    for item in model['rows']:
        ptr = 'OFFSET ' + item['handler'] if item['handler'] else '0'
        line = f' DWORD {item["kind"]},{item["original_declaration_uid"]}\n QWORD {ptr}\n'
        V.require(owner_pool.count(line) == 1, 'Owner declaration or handler differs')
    result = {}
    for key, source, prefix in (
            ('resolver', resolver, f' DWORD 4,{uid},15,0\n QWORD OFFSET mhsi_name4,'),
            ('owner_pool', owner_pool, f' DWORD 4,{uid}\n QWORD ')):
        V.require(HANDLER not in source, 'Duplicate handler binding')
        result[key] = _project(source, [
            ('option casemap:none\n', f'option casemap:none\nEXTERN {HANDLER}:PROC\n'),
            (prefix + '0\n', prefix + 'OFFSET ' + HANDLER + '\n')])
    return result


def owner_assembly(previous):
    """Admit kind 4 in MHIP and in published records. Kind 5 remains disabled."""
    return _project(previous, [
        (f' cmp {reg},3\n je {label}\n cmp {reg},6\n',
         f' cmp {reg},3\n je {label}\n cmp {reg},4\n je {label}\n cmp {reg},6\n')
        for reg, label in [('ecx', 'mhi_pv_handler_next'), ('eax', 'mhi_record_kind')]])


# R9 is caller-owned Row32 storage. It never aliases the catalog or a shared
# selector. A declaration slot is meaningful only within its original holder.
SOURCE_QUERY = ''' cmp DWORD PTR [rsp+52],4
 jne mids_query_virtual
 lea r9,[rsp+MID_INTERFACE_ROW]
 call boom_mhn_interface_source_query
 test rax,rax
 jz mids_unsupported
 lea rdx,[rsp+MID_INTERFACE_ROW]
 cmp rax,rdx
 jne mids_bad
 mov r10,QWORD PTR [rsp+104]
 mov ecx,DWORD PTR [r10+24]
 cmp QWORD PTR [rax+16],rcx
 jne mids_bad
 jmp mids_check_declaration
mids_query_virtual:
 call boom_mhn_virtual_source_query
 test rax,rax
 jz mids_unsupported
mids_check_declaration:
'''

# Header fields after the magic and sorted (UID, reserved, entry) rows have
# the same ABI. Never search the class directory for an interface miss.
DIRECTORY_QUERY = '''mids_virtual_directory:
 cmp DWORD PTR [rsp+52],4
 jne mids_class_directory
 mov r10,QWORD PTR [rdi+80]
 cmp DWORD PTR [r10],04449484Dh
 jne mids_bad
 jmp mids_directory_header
mids_class_directory:
 mov r10,QWORD PTR [rdi+72]
 cmp DWORD PTR [r10],04456484Dh
 jne mids_bad
mids_directory_header:
'''


def typed_assembly():
    source = V.render()
    start = source.index('mids_select_ordinary_virtual:\n')
    end = source.index('mids_select_constructor:\n', start)
    ordinary = source[start:end]
    # Reject an incorrect reference kind before looking up the normal RMN.
    # Its complete flags are compared with both the RMN and the source row.
    ordinary4, _ = _project(ordinary, [
        (' ; Shared source authorizer verifies canonical kind7/-2 including real mods,\n',
         ' ; Revalidate the canonical virtual or interface declaration, modifiers,\n'),
        (' call boom_mhn_virtual_source_query\n test rax,rax\n jz mids_unsupported\n', SOURCE_QUERY),
        (' cmp ecx,05010000h\n jne mids_unsupported\n',
         ''' cmp DWORD PTR [rsp+52],4
 jne mids_class_flags
 cmp ecx,09010000h
 jne mids_unsupported
 jmp mids_declaration_epoch
mids_class_flags:
 cmp ecx,05010000h
 jne mids_unsupported
mids_declaration_epoch:
'''),
        ('mids_virtual_directory:\n mov r10,QWORD PTR [rdi+72]\n'
         ' cmp DWORD PTR [r10],04456484Dh\n jne mids_bad\n', DIRECTORY_QUERY)])
    return _project(source, [
        ('option casemap:none\n',
         f'option casemap:none\nEXTERN {DIRECTORY}:BYTE\nEXTERN {QUERY}:PROC\n'),
        (' DWORD 05044494Dh,3,128,32\n', ' DWORD 05044494Dh,4,128,32\n'),
        ('OFFSET boom_mhn_virtual_dispatch_directory\n QWORD 6 DUP(0)\n',
         f'OFFSET boom_mhn_virtual_dispatch_directory,OFFSET {DIRECTORY}\n QWORD 5 DUP(0)\n'),
        (' cmp r12d,1\n jne mids_shape_bad\nmids_shape_receiver:',
         ' cmp r12d,4\n je mids_shape_receiver\n cmp r12d,1\n jne mids_shape_bad\nmids_shape_receiver:'),
        ('MID_FRAME EQU 2840\n', 'MID_INTERFACE_ROW EQU 2840\nMID_FRAME EQU 2872\n'),
        ('PUBLIC boom_mhn_intrinsic_dispatch_virtual\n',
         f'PUBLIC {HANDLER}\n{HANDLER} PROC\n mov r9d,4\n jmp mids_dispatch\n{HANDLER} ENDP\n'
         'PUBLIC boom_mhn_intrinsic_dispatch_virtual\n'),
        (' cmp DWORD PTR [rdi+4],3\n', ' cmp DWORD PTR [rdi+4],4\n'),
        (' cmp ecx,80\n jb mids_pool_pointers\n mov ecx,80\n',
         ' cmp ecx,88\n jb mids_pool_pointers\n mov ecx,88\n'),
        ('mids_entry_not_virtual:\n',
         f'mids_entry_not_virtual:\n cmp eax,4\n jne mids_entry_other\n lea rax,{HANDLER}\n'
         ' jmp mids_entry_check\nmids_entry_other:\n'),
        ('mids_target_not_virtual:\n', '''mids_target_not_virtual:
 cmp DWORD PTR [rsp+52],4
 jne mids_target_other
 cmp eax,09010000h
 jne mids_unsupported
 jmp mids_target_kind_valid
mids_target_other:
'''),
        (' je mids_select_ordinary_virtual\n',
         ' je mids_select_ordinary_virtual\n cmp DWORD PTR [rsp+52],4\n je mids_select_ordinary_virtual\n'),
        (ordinary, ordinary4),
        ('mids_receiver_ready:\n',
         'mids_receiver_ready:\n cmp DWORD PTR [rsp+52],4\n je mids_ordinary_receiver\n')])


def render():
    return typed_assembly()[0]
