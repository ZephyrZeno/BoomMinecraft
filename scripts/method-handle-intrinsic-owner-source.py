"""Pure independent MHIO/MHIP native intrinsic-owner source renderers."""
import re


KINDS = ('_linkToVirtual','_linkToStatic','_linkToSpecial','_linkToInterface','_linkToNative')


def require(value, message):
    if not value:
        raise ValueError(message)


def assembly(kernel):
    require(isinstance(kernel,str) and '\r' not in kernel and
            not re.search(r'^\s*END\s*$',kernel,re.M|re.I), 'Complete LF kernel fragment required')
    procedures={'AcquireSRWLockExclusive','ReleaseSRWLockExclusive','WaitOnAddress','WakeByAddressAll',
        'boom_mhn_method_owner_enter','boom_mhn_method_owner_leave','boom_mhn_method_scratch_acquire',
        'boom_mhn_method_scratch_set','boom_mhn_method_scratch_release','boom_mhn_basic_signature',
        'boom_mhn_intrinsic_dispatch_shape','boom_heap_contains','boom_object_check',
        'boom_java_class_typeid','boom_typed_multi_new'}
    data={'boom_mhn_intrinsic_owner_pool','boom_mhn_method_owner','boom_mhn_method_owner_pool','boom_mhn_method_pool'}
    return 'option casemap:none\n'+''.join('EXTERN '+s+':PROC\n'for s in sorted(procedures))+\
        ''.join('EXTERN '+s+':BYTE\n'for s in sorted(data))+kernel+'\nEND\n'


def pool_assembly(catalogue, type_model, *, object_array_type_id, capacity=1024):
    """Bind an explicitly verified fixed-image catalogue, BSPC and old VM pools.

    This is native owner provenance, not a new ordinary MethodUID namespace.
    The caller independently proves the named pointers/current image and the
    two typed handler providers before linking this readonly data unit.
    """
    require(catalogue.get('schema')=='mhn_signature_intrinsic_source_v1' and
            type_model.get('schema')=='BSPC128_original_type_sorts_v1','Known source schemas required')
    require(type(capacity)is int and 1<=capacity<=1024,'Owner capacity outside native bank')
    require(type(object_array_type_id)is int and 0<=object_array_type_id<type_model['type_capacity'],
            'Source-proven Object-array type ID required')
    holder=catalogue['types']['java/lang/invoke/MethodHandle']['id']
    rmn=catalogue['types']['java/lang/invoke/ResolvedMethodName']['id']
    for label,name in [('Object','java/lang/Object'),('MemberName','java/lang/invoke/MemberName'),
                       ('NativeEntryPoint','jdk/internal/foreign/abi/NativeEntryPoint')]:
        require(type_model['canonical_type_ids'][label]==catalogue['types'][name]['id'],
                'Canonical bootstrap ID differs')
    epoch=type_model['source_epoch']
    require(epoch==catalogue['boundary']['canonical_method_owner_epoch'] and 0<epoch<2**64,
            'Canonical owner source epoch differs')
    token=type_model['namespace_token']
    require(0<token<2**64,'Fixed namespace required')
    specs={s['intrinsic_id']:s for s in catalogue['specifications']}
    require(set(specs)==set(KINDS),'Five original intrinsic provenance records required')
    entries={2:'boom_mhn_intrinsic_dispatch_static',3:'boom_mhn_intrinsic_dispatch_special'}
    ptrs=['boom_mhn_intrinsic_owner','boom_mhn_intrinsic_records','boom_mhn_basic_signature_pool',
          'boom_mhn_method_owner','boom_mhn_method_owner_pool','boom_mhn_method_pool',
          'boom_heap_ptr','boom_java_class_pool','boom_runtime_type_map','boom_layout'+str(rmn),
          'boom_t'+str(object_array_type_id)]
    lines=['option casemap:none']
    lines+=['EXTERN '+s+':PROC'for s in entries.values()]
    lines+=['EXTERN '+s+':BYTE'for s in ptrs]
    lines+=['.const','ALIGN 8','PUBLIC boom_mhn_intrinsic_owner_pool',
            'boom_mhn_intrinsic_owner_pool DWORD 05049484Dh,1,192,'+str(capacity),
            ' QWORD '+','.join('OFFSET '+s for s in ptrs),
            ' QWORD OFFSET mhi_handler_rows',' DWORD '+str(holder)+','+str(rmn),
            ' QWORD 0'+format(epoch,'x')+'h,0'+format(token,'x')+'h',
            ' DWORD 1152,1084,5,32,192,0',' QWORD 0,0,0,0','mhi_handler_rows LABEL BYTE']
    for kind,iid in enumerate(KINDS,1):
        spec=specs[iid]
        require(spec['synthetic_method_flags']==0x1118 and spec['MemberName_flags']==0x06011118 and
                spec['vmindex']==-2 and spec['ordinary_MethodUID']is None and spec['NMTH144_row']is None,
                'Synthetic intrinsic/source method namespaces differ')
        uid=spec['original_declaration_provenance']['method_id']
        require(type(uid)is int and 0<=uid<2**32,'Original declaration provenance UID required')
        lines+=[' DWORD '+str(kind)+','+str(uid),' QWORD '+('OFFSET '+entries[kind]if kind in entries else'0')]
    return '\n'.join(lines)+'\nEND\n'
