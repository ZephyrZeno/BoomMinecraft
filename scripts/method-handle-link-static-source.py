"""Source-bound linkToStatic mode3 sites and a published-key runtime seam.

The erased native declaration is provenance. No ordinary native entry, RMN,
cache record or oop root is manufactured. The existing raw static dispatcher
remains responsible for the original Java target and its GC/lifecycle rules.
"""
import hashlib
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
HANDLER = 'boom_mhn_link_static_external'
POOL = 'boom_mhn_invoke_exact_pool'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def project_site(caller, raw_class, method_handle, raw_handle, constant, opcode,
                 selected_methods, bspc, sorts, *, sigpoly_api, ir_api, frame_api,
                 split_descriptor, resolve_type, canonicalize):
    """Retain the existing complete raw-Class/CP/annotation/source selection proof.

    canonicalize is the explicitly admitted production BSGN kernel/oracle. The
    returned signature is evidence; runtime generates a current-capacity key and
    strictly queries a previously published record. No static key is published.
    """
    base = sigpoly_api.project_site(caller, raw_class, method_handle, raw_handle,
        constant, opcode, selected_methods, bspc, sorts, ir_api=ir_api,
        frame_api=frame_api, split_descriptor=split_descriptor,
        resolve_type=resolve_type, canonicalize=canonicalize)
    require(base['name'] == 'linkToStatic' and base['opcode'] == 184 and
            base['intrinsic_kind'] == 2 and base['original_native_declaration']['Code'] is None,
            'Only original static signature-polymorphic linkToStatic is supported')
    ids = bspc['canonical_type_ids']; full = base['full_parameter_type_IDs']
    require(type(caller['id']) is int and 0 <= caller['id'] < bspc['type_capacity'],
            'Caller Type ID must be in the current fixed source namespace')
    require(full and full[-1] == ids['MemberName'], 'Original trailing MemberName control required')
    user = full[:-1]
    require(len(user) <= 31 and all(i in (ids['Object'], ids['I']) for i in user) and
            base['full_return_type_ID'] in (ids['Object'], ids['V']),
            'Mode3 supports basic Object/int user slots to Object or void')
    suffix = str(caller['id'])+'_'+str(constant)+'_'+str(opcode)
    return dict(base, schema='source_bound_link_static_mode3_v1', domain='static_member_control_frontend',
        mode=3, user_parameter_type_IDs=user, raw_argument_count=len(full), user_argument_count=len(user),
        site_symbol='boom_mhn_link_static_site_'+suffix,
        parameter_vector_symbol='boom_mhn_link_static_types_'+suffix,
        handler=HANDLER, pool_symbol=POOL, implicit_MethodHandle_receiver=False,
        type_capacity=bspc['type_capacity'],
        original_trailing_MemberName_is_control=True, new_static_BSGN_key_or_cache_record_emitted=False,
        missing_signature_record_must_not_create_success=True,
        target_invocation_and_GC_backend_unchanged=True)


def data_assembly(sites):
    """Emit only new Site64/user-type data; the canonical MHFE160 is reused."""
    require(sites and len({s['label'] for s in sites}) == len(sites), 'Unique nonempty source site list required')
    text = ['option casemap:none', '.const']
    for site in sites:
        require(site['schema'] == 'source_bound_link_static_mode3_v1' and site['mode'] == 3 and
                site['handler'] == HANDLER and site['pool_symbol'] == POOL and
                site['opcode'] == 184 and site['intrinsic_kind'] == 2 and
                site['implicit_MethodHandle_receiver'] is False and
                site['original_trailing_MemberName_is_control'] is True,
                'Source-bound mode3 static-control contract required')
        ids = site['user_parameter_type_IDs']; full = site['full_parameter_type_IDs']
        require(site['user_argument_count'] == len(ids) and site['raw_argument_count'] == len(ids)+1 and
                full[:-1] == ids and len(ids) <= 31, 'User/control/raw signature population differs')
        require(type(site['caller']['id']) is int and 0 <= site['caller']['id'] < site['type_capacity'],
                'Source caller Type ID outside current namespace')
        for name in (site['site_symbol'], site['parameter_vector_symbol']):
            require(re.fullmatch(r'boom_[A-Za-z_0-9]+', name) is not None, 'Safe source site symbol required')
        require(all(type(i) is int and 0 <= i < 2**32 for i in ids), 'Source parameter Type IDs required')
        require(all(type(i) is int and 0 < i < 2**64 for i in (site['source_epoch'],site['namespace_token'])),
                'Fixed source epoch/namespace required')
        label=site['site_symbol'];span=site['parameter_vector_symbol']
        text += ['ALIGN 4',span+' DWORD '+','.join(map(str,ids or [0])), 'ALIGN 8', 'PUBLIC '+label,
            label+' DWORD 04953484Dh,1,64,3',
            ' DWORD '+','.join(map(str,[len(ids),site['full_return_type_ID'],site['caller']['id'],site['constant']])),
            ' QWORD OFFSET '+span, ' QWORD '+str(site['source_epoch'])+','+str(site['namespace_token'])+',0']
    return '\n'.join(text+['END',''])


def wrapper_assembly(site):
    require(site['schema'] == 'source_bound_link_static_mode3_v1' and site['mode'] == 3,
            'Mode3 site required')
    label, model, pool = site['label'], site['site_symbol'], site['pool_symbol']
    for name in (label,model,pool):
        require(re.fullmatch(r'boom_[A-Za-z_0-9]+',name) is not None, 'Safe source label required')
    require(site['handler'] == HANDLER and pool == POOL, 'Canonical handler/pool required')
    return ('option casemap:none\nEXTERN '+HANDLER+':PROC\nEXTERN '+model+':BYTE\nEXTERN '+pool+':BYTE\n'
        'PUBLIC '+label+'\n.code\n'+label+' PROC FRAME\n .endprolog\n lea r8,'+model+
        '\n lea r9,'+pool+'\n jmp '+HANDLER+'\n'+label+' ENDP\nEND\n')


def batch_assembly(sites):
    """One data/thunk unit; only local Site EXTERN declarations are removed."""
    data=data_assembly(sites);require(data.endswith('END\n'), 'Complete site data required')
    bodies=[];inverses=[]
    for site in sites:
        original=wrapper_assembly(site);head,sep,body=original.partition('.code\n')
        require(sep and body.endswith('END\n'), 'Complete original wrapper source required')
        bodies.append(body[:-4])
        inverses.append(dict(label=site['label'],complete_original_source_SHA256=hashlib.sha256(original.encode()).hexdigest(),
            complete_original_header=head,body_SHA256=hashlib.sha256(body[:-4].encode()).hexdigest(),
            source_inverse_equal=head+'.code\n'+body==original))
    combined=('option casemap:none\nEXTERN '+HANDLER+':PROC\nEXTERN '+POOL+':BYTE\n'+
        data.removeprefix('option casemap:none\n')[:-4]+
        ''.join('PUBLIC '+s['label']+'\n'for s in sites)+'.code\n'+''.join(bodies)+'END\n')
    return combined,dict(all_original_wrapper_bodies_byte_exact=True,site_data_complete_source_inverse=True,
        only_header_adaptation='deduplicate handler/pool EXTERN; locally defined Site does not need EXTERN',
        wrapper_source_inverses=inverses)


def pool_gate(original):
    """Exact old MHFE160 gate, private namespace and explicit mode3-only change."""
    name = 'mhx_pool_valid';begin=original.index(name+' PROC');end=original.index(name+' ENDP',begin)+len(name+' ENDP')
    old=original[begin:end];new=old.replace('mhx_', 'mhls_')
    before=' mov eax,DWORD PTR [r15+12]\n dec eax\n cmp eax,1\n ja mhls_pv_no'
    after=' cmp DWORD PTR [r15+12],3\n jne mhls_pv_no'
    require(new.count(before) == 1, 'Original mode1/2 predicate differs')
    new=new.replace(before,after)
    require(new.replace(after,before).replace('mhls_','mhx_')==old, 'Complete original pool gate inverse differs')
    return new, dict(original_source_SHA256=hashlib.sha256(old.encode()).hexdigest(),
        exact_source_inverse=True, only_predicate_change='old mode1/2 -> explicit mode3',
        old_invoke_exact_frontend_source_changed=False)


def render_runtime(*, fragment=None, original_gate=None):
    if fragment is None:
        fragment=(ROOT/'native/providers/method_handle_link_static.asm.inc').read_text(encoding='utf-8')
    if original_gate is None:
        original_gate=(ROOT/'native/providers/method_handle_invoke_exact.asm.inc').read_text(encoding='utf-8')
    gate,inverse=pool_gate(original_gate)
    procedures=('boom_heap_contains','boom_object_check','boom_mhn_method_owner_enter',
        'boom_mhn_method_owner_leave','boom_mhn_basic_signature','boom_mhn_intrinsic_signature_invoke')
    source='option casemap:none\n'+''.join('EXTERN '+n+':PROC\n'for n in procedures)
    source+='EXTERN '+POOL+':BYTE\n.code\n'+gate+'\n'+fragment+'\nEND\n'
    return source, dict(original_pool_gate=inverse,no_ordinary_native_UID_implementation=True,
        existing_signature_query_and_static_backend_reused=True,new_oop_roots=[],auto_publish=False)
