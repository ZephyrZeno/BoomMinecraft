"""Readonly MHIS128 source projection and intrinsic resolver composition.

This module does not select Java, create a synthetic MethodUID, modify Frames,
assemble code, or establish callable/game acceptance. Runtime behavior is in
the separately supplied ASM fragment and must be tested as native code.
"""
import re


KINDS = ('linkToVirtual', 'linkToStatic', 'linkToSpecial', 'linkToInterface', 'linkToNative')
HANDLERS = {2: 'boom_mhn_intrinsic_dispatch_static', 3: 'boom_mhn_intrinsic_dispatch_special'}


def require(value, message):
    if not value:
        raise ValueError(message)


def metadata(catalogue, types, methods):
    require(catalogue['schema'] == 'mhn_signature_intrinsic_source_v1' and catalogue['ABI'] == 1,
            'Unknown original signature-polymorphic catalogue')
    require(types['schema'] == 'BSPC128_original_type_sorts_v1', 'Unknown canonical type-sort model')
    epoch = types['source_epoch']
    require(epoch == catalogue['boundary']['canonical_method_owner_epoch'] == methods['source_epoch_token'],
            'Source epochs differ')
    require(0 < types['namespace_token'] < 2**64 and types['maximum_parameter_slots'] == 255,
            'Explicit namespace/slot bound required')
    holder = catalogue['holder']
    require(holder['name'] == 'java/lang/invoke/MethodHandle' and
            holder['class_id'] == catalogue['types'][holder['name']]['id'] and
            holder['Class_SHA256'] == catalogue['types'][holder['name']]['source_sha256'],
            'Original MethodHandle identity differs')
    for name in ('java/lang/Object', 'java/lang/invoke/MemberName', 'java/lang/invoke/ResolvedMethodName'):
        row = catalogue['types'][name]
        require(methods['owners'][name] == dict(class_id=row['id'], source_sha256=row['source_sha256']),
                'Original MHRM type differs: '+name)
    canonical = types['canonical_type_ids']
    require(canonical['Object'] == catalogue['types']['java/lang/Object']['id'] and
            canonical['MemberName'] == catalogue['types']['java/lang/invoke/MemberName']['id'],
            'Basic signature canonical reference types differ')
    require(catalogue['RMN']['payload_bytes'] == catalogue['RMN']['reference_prefix'] == 0 and
            catalogue['RMN']['injected_Java_fields'] == [], 'RMN must retain its zero-field normal ABI')
    require(len(catalogue['specifications']) == 5, 'Five original intrinsic declarations required')
    rows = []
    for kind, (name, spec) in enumerate(zip(KINDS, catalogue['specifications']), 1):
        declaration = spec['original_declaration_provenance']
        frame = declaration['Frame']
        uid = declaration['method_id']
        require(spec['name'] == name and declaration['Class_SHA256'] == holder['Class_SHA256'] and
                declaration['descriptor'] == '([Ljava/lang/Object;)Ljava/lang/Object;' and
                declaration['modifiers'] == 0x188 and
                'Ljava/lang/invoke/MethodHandle$PolymorphicSignature;' in declaration['annotations'] and
                0 <= uid < methods['original_method_capacity'], 'Original polymorphic declaration differs')
        require((frame['method'], frame['class_id'], frame['code_bytes'], frame['flags']) ==
                (uid, holder['class_id'], 0, 96) and frame['reserved'] == 0,
                'Original Code0 ignored native Frame differs')
        require(spec['synthetic_method_flags'] == 0x1118 and spec['MemberName_flags'] == 0x06011118 and
                spec['vmindex'] == -2 and spec['ordinary_MethodUID'] is None and spec['NMTH144_row'] is None,
                'Signature-specific target cannot masquerade as an ordinary method')
        rows.append(dict(kind=kind, name=name, original_declaration_uid=uid, handler=HANDLERS.get(kind)))
    require(len({row['original_declaration_uid'] for row in rows}) == 5, 'Duplicate declaration provenance')
    return dict(schema='MHIS128_intrinsic_resolver_v1', source_epoch=epoch,
                namespace=types['namespace_token'], holder=holder['class_id'],
                RMN=catalogue['RMN']['class_id'], MemberName_flags=0x06011118,
                maximum_parameter_slots=255, rows=rows, additional_oop_roots=[],
                original_Java_Code_changed=False, original_Frame_changed=False,
                original_declarations_directly_callable=False, whole_game_acceptance=False)


def render_rom(model):
    require(model['schema'] == 'MHIS128_intrinsic_resolver_v1' and len(model['rows']) == 5,
            'Unknown resolver ROM model')
    lines = ['option casemap:none']
    lines += ['EXTERN '+symbol+':BYTE' for symbol in
              ('boom_mhn_method_pool', 'boom_mhn_basic_signature_pool', 'boom_mhn_intrinsic_owner')]
    lines += ['EXTERN '+symbol+':PROC' for symbol in HANDLERS.values()]
    lines += ['.const', 'ALIGN 8', 'PUBLIC boom_mhn_intrinsic_resolver_pool',
              'boom_mhn_intrinsic_resolver_pool DWORD 05349484Dh,1,128,'+str(model['holder']),
              ' QWORD OFFSET boom_mhn_method_pool,OFFSET boom_mhn_basic_signature_pool',
              ' QWORD OFFSET boom_mhn_intrinsic_owner,OFFSET mhsi_declarations',
              ' DWORD 5,06011118h',
              ' QWORD 0'+format(model['source_epoch'], 'x')+'h,0'+format(model['namespace'], 'x')+'h',
              ' DWORD '+str(model['RMN'])+',255', ' QWORD 0,0,0,0,0,0',
              'mhsi_declarations LABEL BYTE']
    for kind, row in enumerate(model['rows'], 1):
        require(row['kind'] == kind and row['name'] == KINDS[kind-1] and
                row['handler'] == HANDLERS.get(kind), 'Intrinsic handler/name domain differs')
        lines += [' DWORD '+','.join(str(n) for n in (kind, row['original_declaration_uid'], len(row['name']), 0)),
                  ' QWORD OFFSET mhsi_name'+str(kind)+','+('OFFSET '+row['handler'] if row['handler'] else '0')]
    for row in model['rows']:
        lines += ['mhsi_name'+str(row['kind'])+' WORD '+','.join(str(ord(c)) for c in row['name'])]
    return '\n'.join(lines)+'\nEND\n'


def render_runtime(fragment):
    require(isinstance(fragment, str) and '\r' not in fragment and fragment.endswith('\n'),
            'Complete LF runtime fragment required')
    require(not re.search(r'^\s*END\s*$', fragment, re.M | re.I), 'Standalone END in runtime fragment')
    local = set(re.findall(r'^(\w+) PROC', fragment, re.M))
    calls = set(re.findall(r'^\s*call (\w+)\s*$', fragment, re.M))-local
    data = {'boom_mhn_method_pool', 'boom_mhn_intrinsic_owner',
            'boom_mhn_intrinsic_resolver_pool', 'boom_mhn_basic_signature_pool'}
    require(not calls & data, 'Procedure/data import collision')
    return ('option casemap:none\n'+'\n'.join('EXTERN '+s+':PROC' for s in sorted(calls))+'\n'+
            '\n'.join('EXTERN '+s+':BYTE' for s in sorted(data))+'\n'+fragment+'\nEND\n')


def routing_assembly(original):
    require('MHRG_NATIVE_COUNT EQU 13\n' in original and
            'boom_mhn_bindings_cells BYTE 312 DUP(?)\n' in original,
            'Original binding table capacity differs')
    expected = {47023: ('boom_mhn_mixed_resolve_external', 'boom_mhn_intrinsic_resolve_external'),
                47027: ('boom_mhn_mixed_vm_info_external', 'boom_mhn_intrinsic_vm_info_external')}
    result = original
    for uid, (before, after) in expected.items():
        require(re.search(r'^ DWORD '+str(uid)+r',4966,\d+,1\n QWORD OFFSET boom_m'+str(uid)+
                          r'_native,OFFSET '+before+r',OFFSET boom_trace_method'+str(uid)+r'$', original, re.M),
                'Original resolve/VMInfo native binding differs')
        require(len(re.findall(r'\b'+before+r'\b', original)) == 2 and after not in original,
                'Unexpected handler use in original binding source')
        result = re.sub(r'\b'+before+r'\b', after, result)
    return result


def entry_assembly(original):
    """Add native-only owner lifecycle; keep existing root spans/reports intact."""
    imports = ('EXTERN boom_mhn_intrinsic_owner:BYTE\n'
               'EXTERN boom_mhn_intrinsic_owner_pool:BYTE\n'
               'EXTERN boom_mhn_intrinsic_owner_open:PROC\n'
               'EXTERN boom_mhn_intrinsic_owner_close:PROC\n')
    open_anchor = ('vpe_mhn_method_owner_opened:\n'
                   ' or DWORD PTR [boom_mhn_method_entry_status+12],2\n')
    opened = ''' or DWORD PTR [boom_mhn_intrinsic_entry_status+12],1
 lea rcx,boom_mhn_intrinsic_owner
 lea rdx,boom_mhn_intrinsic_owner_pool
 call boom_mhn_intrinsic_owner_open
 mov DWORD PTR [boom_mhn_intrinsic_entry_status+16],eax
 test eax,eax
 jz vpe_mhn_intrinsic_owner_opened
 mov DWORD PTR [boom_vm_entry_report+68],eax
 jmp vpe_capture
vpe_mhn_intrinsic_owner_opened:
 or DWORD PTR [boom_mhn_intrinsic_entry_status+12],2
'''
    close_anchor = 'vpe_mhn_method_monitor_quiescent:\n'
    closed = ''' test DWORD PTR [boom_mhn_intrinsic_entry_status+12],1
 jz vpe_mhn_intrinsic_owner_closed
 or DWORD PTR [boom_mhn_intrinsic_entry_status+12],4
 lea rcx,boom_mhn_intrinsic_owner
 call boom_mhn_intrinsic_owner_close
 mov DWORD PTR [boom_mhn_intrinsic_entry_status+20],eax
 test eax,eax
 jnz vpe_native_owner_error
 or DWORD PTR [boom_mhn_intrinsic_entry_status+12],8
vpe_mhn_intrinsic_owner_closed:
'''
    status = '''.data
ALIGN 8
PUBLIC boom_mhn_intrinsic_entry_status
boom_mhn_intrinsic_entry_status DWORD 053494842h,1,64,0
 DWORD 0,0
 QWORD 0,0,0,0,0
'''
    for anchor in ('EXTERN boom_mhn_method_owner:BYTE\n', open_anchor, close_anchor, '\nEND\n'):
        require(original.count(anchor) == 1, 'Exact entry lifecycle anchor unavailable')
    require('boom_mhn_intrinsic' not in original, 'Entry already has intrinsic lifecycle')
    result = original.replace('EXTERN boom_mhn_method_owner:BYTE\n',
                              'EXTERN boom_mhn_method_owner:BYTE\n'+imports)
    result = result.replace(open_anchor, open_anchor+opened).replace(close_anchor, close_anchor+closed)
    result = result.replace('\nEND\n', '\n'+status+'\nEND\n')
    inverse = result.replace(imports, '').replace(opened, '').replace(closed, '').replace(status+'\n', '')
    require(inverse == original, 'Complete entry source inverse differs')
    return result
