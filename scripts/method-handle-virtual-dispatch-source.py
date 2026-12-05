"""Typed linkToVirtual through source-bound existing complete DSPV tables.

No Java UID, field, root bank, class definition, lookup access or executable
target is invented here. The current image must supply every referenced table
and its existing ordinary Java entries, including explicit diagnostic entries.
"""
import copy
import hashlib
import importlib.util
from pathlib import Path
import re

ROOT=Path(__file__).resolve().parents[1]


def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m


B=load('virtual_dispatch_previous_typed','method-handle-special-dispatch-source.py')
R=load('virtual_dispatch_original_resolver','method-handle-intrinsic-resolve-source.py')
V=load('virtual_dispatch_original_identities','method-handle-virtual-source.py')


def require(value,message):
    if not value:raise ValueError(message)


def directory_model(tables,virtual_model,namespace,*,table_symbols):
    """Join original UID/table identities with complete actual DSPV Source.

    The caller source-proves table IDs/resolution and all retained/extended
    receiver rows. Availability never filters those rows or their targets.
    """
    require(virtual_model['ABI']=='MHVR128/1'and virtual_model['original_Class_count']==namespace['type_capacity']and
        virtual_model['original_method_capacity']==namespace['method_capacity'],'Actual full namespace/MHVR capacities required')
    require(isinstance(table_symbols,set)and all(re.fullmatch(r'boom_batch_vtable\d+',name)for name in table_symbols),'Explicit current numeric table symbols required')
    rows=[];seen=set()
    for table in tables:
        uid=table['resolved_method'];symbol='boom_batch_vtable'+str(table['id'])
        require(table['interface']is False and symbol in table_symbols and type(uid)is int and 0<=uid<len(virtual_model['rows']),
            'Original ordinary UID and actual complete table required')
        facts=virtual_model['rows'][uid]
        if facts[5]!=1 or facts[3]&0x0f0f0000!=0x05010000 or facts[3]&0x100000:continue
        V.query(virtual_model,uid,holder=facts[1],slot=facts[2])
        require(uid not in seen,'One complete declaration table per original UID');seen.add(uid)
        rows.append(dict(method_uid=uid,holder=facts[1],declared_slot=facts[2],flags=facts[3],logical_selector=facts[4],
            table_id=table['id'],table_symbol=symbol,entry='boom_mhn_virtual_dispatch_'+str(uid)))
    rows.sort(key=lambda row:row['method_uid']);require(rows,'One or more existing complete virtual tables required')
    return dict(schema='source_bound_MHVD64_v1',source_epoch=virtual_model['source_epoch'],namespace_token=virtual_model['namespace_token'],
        type_capacity=namespace['type_capacity'],method_capacity=namespace['method_capacity'],rows=rows,
        old_DSPV_numeric_ids_and_receiver_rows_unchanged=True,new_method_selection_or_Java_Code=False,new_managed_roots=False)


def directory_assembly(model):
    require(model['schema']=='source_bound_MHVD64_v1'and model['rows'],'Source-bound virtual directory required')
    rows=model['rows'];require([r['method_uid']for r in rows]==sorted({r['method_uid']for r in rows}),'Unique ordered declaration UID directory')
    require(all(type(model[k])is int and 0<model[k]<2**64 for k in('source_epoch','namespace_token'))and
        all(type(model[k])is int and 0<model[k]<2**32 for k in('type_capacity','method_capacity')),'Exact directory domain scalars required')
    for row in rows:
        require(set(row)=={'method_uid','holder','declared_slot','flags','logical_selector','table_id','table_symbol','entry'}and
            all(type(row[k])is int and 0<=row[k]<2**32 for k in('method_uid','holder','declared_slot','flags','logical_selector','table_id'))and
            row['method_uid']<model['method_capacity']and row['holder']<model['type_capacity']and
            row['flags']&0x0f0f0000==0x05010000 and not row['flags']&0x100000 and
            row['table_symbol']=='boom_batch_vtable'+str(row['table_id'])and
            row['entry']=='boom_mhn_virtual_dispatch_'+str(row['method_uid']),'Complete numeric identity and compiler-owned directory symbols required')
    data={'boom_mhn_method_pool','boom_mhn_virtual_pool'}|{r['table_symbol']for r in rows}|{'boom_t'+str(r['holder'])for r in rows}
    text='option casemap:none\nEXTERN boom_batch_virtual_invoke:PROC\n'+''.join('EXTERN '+n+':BYTE\n'for n in sorted(data))
    text+='''.const
ALIGN 8
PUBLIC boom_mhn_virtual_dispatch_directory
boom_mhn_virtual_dispatch_directory DWORD 04456484Dh,1,64,'''+str(len(rows))+'''
 QWORD OFFSET boom_mhn_method_pool,OFFSET boom_mhn_virtual_pool,OFFSET midv_directory_rows
 QWORD '''+str(model['source_epoch'])+','+str(model['namespace_token'])+'\n DWORD '+str(model['type_capacity'])+','+str(model['method_capacity'])+'\nmidv_directory_rows LABEL BYTE\n'
    for row in rows:text+=' DWORD '+str(row['method_uid'])+',0\n QWORD OFFSET '+row['entry']+'\n'
    for row in rows:
        uid=row['method_uid'];text+=f'''ALIGN 8
midv_constraints_{uid} QWORD OFFSET boom_t{row['holder']},OFFSET boom_t{row['holder']}
.code
PUBLIC {row['entry']}
{row['entry']} PROC FRAME
 .endprolog
 lea r8,{row['table_symbol']}
 lea r9,midv_constraints_{uid}
 jmp boom_batch_virtual_invoke
{row['entry']} ENDP
.const
'''
    return text+'END\n'


VIRTUAL_DIRECTORY=r'''mids_virtual_directory:
 mov r10,QWORD PTR [rdi+72]
 cmp DWORD PTR [r10],04456484Dh
 jne mids_bad
 cmp DWORD PTR [r10+4],1
 jne mids_bad
 cmp DWORD PTR [r10+8],64
 jne mids_bad
 cmp QWORD PTR [r10+16],r13
 jne mids_bad
 mov r11,QWORD PTR [rdi+64]
 cmp QWORD PTR [r10+24],r11
 jne mids_bad
 mov rax,QWORD PTR [r11+48]
 cmp QWORD PTR [r10+40],rax
 jne mids_bad
 mov rax,QWORD PTR [r11+56]
 cmp QWORD PTR [r10+48],rax
 jne mids_bad
 mov eax,DWORD PTR [r13+208]
 cmp DWORD PTR [r10+56],eax
 jne mids_bad
 mov eax,DWORD PTR [r13+212]
 cmp DWORD PTR [r10+60],eax
 jne mids_bad
 cmp DWORD PTR [r10+12],eax
 ja mids_bad
 mov r11,QWORD PTR [r10+32]
 test r11,r11
 jz mids_bad
 xor ecx,ecx
 mov edx,DWORD PTR [r10+12]
mids_virtual_search:
 cmp ecx,edx
 jae mids_unsupported
 mov r8d,edx
 sub r8d,ecx
 shr r8d,1
 add r8d,ecx
 mov eax,r8d
 shl rax,4
 add rax,r11
 mov r9d,DWORD PTR [rsp+72]
 cmp r9d,DWORD PTR [rax]
 je mids_virtual_found
 jb mids_virtual_lower
 lea ecx,[r8+1]
 jmp mids_virtual_search
mids_virtual_lower:
 mov edx,r8d
 jmp mids_virtual_search
mids_virtual_found:
 cmp DWORD PTR [rax+4],0
 jne mids_bad
 mov rax,QWORD PTR [rax+8]
 test rax,rax
 jz mids_bad
 mov QWORD PTR [rsp+88],rax
 mov DWORD PTR [rsp+132],1
 jmp mids_canonical_signature

'''


def project_fragments(shape,kernel):
    """Preserve all old typed paths through explicit whole-Source inverses."""
    originals=dict(shape=shape,kernel=kernel);current=dict(originals);edits=[]
    def edit(kind,before,after,label):
        text=current[kind];require(text.count(before)==1,'One typed-dispatch Source seam: '+label);at=text.index(before)
        current[kind]=text[:at]+after+text[at+len(before):];edits.append(dict(kind=kind,offset=at,before=before,after=after,label=label))
    edit('shape',' cmp r12d,3\n jne mids_shape_bad\n',' cmp r12d,3\n je mids_shape_receiver\n cmp r12d,1\n jne mids_shape_bad\nmids_shape_receiver:\n','Virtual machine shape shares the receiver contract')
    stub='PUBLIC boom_mhn_intrinsic_dispatch_static\n'
    edit('kernel',stub,'PUBLIC boom_mhn_intrinsic_dispatch_virtual\nboom_mhn_intrinsic_dispatch_virtual PROC\n mov r9d,1\n jmp mids_dispatch\nboom_mhn_intrinsic_dispatch_virtual ENDP\n'+stub,'Actual virtual machine handler')
    edit('kernel',' cmp DWORD PTR [rdi+4],2\n',' cmp DWORD PTR [rdi+4],3\n','MIDP ABI3')
    edit('kernel',' cmp ecx,72\n jb mids_pool_pointers\n mov ecx,72\n',' cmp ecx,80\n jb mids_pool_pointers\n mov ecx,80\n','One actual virtual directory pointer')
    edit('kernel',' cmp eax,2\n jne mids_entry_special\n',' cmp eax,1\n jne mids_entry_not_virtual\n lea rax,boom_mhn_intrinsic_dispatch_virtual\n jmp mids_entry_check\nmids_entry_not_virtual:\n cmp eax,2\n jne mids_entry_special\n','Intrinsic cache handler identity')
    edit('kernel',' cmp DWORD PTR [rsp+52],2\n jne mids_target_special_kind\n',' cmp DWORD PTR [rsp+52],1\n jne mids_target_not_virtual\n cmp eax,05010000h\n jne mids_unsupported\n jmp mids_target_kind_valid\nmids_target_not_virtual:\n cmp DWORD PTR [rsp+52],2\n jne mids_target_special_kind\n','Genuine canonical virtual target')
    edit('kernel',' cmp DWORD PTR [rsp+52],3\n jne mids_select_static\n',' cmp DWORD PTR [rsp+52],1\n je mids_select_ordinary_virtual\n cmp DWORD PTR [rsp+52],3\n jne mids_select_static\n','Select source-qualified virtual declaration')
    a=kernel.index('mids_select_ordinary_special:\n');b=kernel.index('mids_select_constructor:\n',a);ordinary=kernel[a:b]
    virtual=ordinary.replace('mids_select_ordinary_special','mids_select_ordinary_virtual').replace('mids_special_type_ids','mids_virtual_type_ids')
    virtual=virtual.replace(' test eax,0500h\n jnz mids_unsupported\n','')
    virtual=virtual.replace(' cmp ecx,07010000h\n',' cmp ecx,05010000h\n')
    before=' cmp QWORD PTR [rax+16],-2\n jne mids_bad\n';require(virtual.count(before)==1,'Original canonical selector seam')
    virtual=virtual.replace(before,' mov r10,QWORD PTR [rsp+104]\n mov rcx,QWORD PTR [rdi+64]\n mov rdx,QWORD PTR [r10+32]\n cmp QWORD PTR [rcx+48],rdx\n jne mids_bad\n')
    virtual=virtual.replace('jae mids_static_directory','jae mids_virtual_directory')
    edit('kernel','mids_select_constructor:\n',virtual+VIRTUAL_DIRECTORY+'mids_select_constructor:\n','Complete normal declaration checks and existing DSPV thunk directory')
    edit('kernel','mids_receiver_ready:\n cmp DWORD PTR [rsp+52],3\n','mids_receiver_ready:\n cmp DWORD PTR [rsp+52],1\n je mids_ordinary_receiver\n cmp DWORD PTR [rsp+52],3\n','Virtual null receiver remains NPE')
    for kind in originals:
        inverse=current[kind]
        for item in reversed([e for e in edits if e['kind']==kind]):
            at=item['offset'];require(inverse[at:at+len(item['after'])]==item['after'],'Typed dispatch Source inverse offset');inverse=inverse[:at]+item['before']+inverse[at+len(item['after']):]
        require(inverse==originals[kind],'Whole previous typed Source inverse')
    return current,dict(verified=True,edits=edits,whole_previous_Source_inverse=True,previous_SHA256={k:hashlib.sha256(v.encode()).hexdigest()for k,v in originals.items()},new_managed_roots=False,Java_UIDs_or_Code0_bodies_invented=False)


DEFAULT_SYMBOLS=dict(B.DEFAULT_SYMBOLS,virtual_directory='boom_mhn_virtual_dispatch_directory')


def render_pool(symbols=None):
    symbols=dict(DEFAULT_SYMBOLS if symbols is None else symbols)
    require(set(symbols)==set(DEFAULT_SYMBOLS)and all(re.fullmatch(r'[A-Za-z_]\w*',v)for v in symbols.values()),'Eight exact immutable bindings required')
    return '.const\nALIGN 8\nPUBLIC boom_mhn_intrinsic_dispatch_pool\nboom_mhn_intrinsic_dispatch_pool DWORD 05044494Dh,3,128,32\n QWORD '+','.join('OFFSET '+symbols[k]for k in DEFAULT_SYMBOLS)+'\n QWORD 6 DUP(0)\n'


def render(symbols=None):
    symbols=dict(DEFAULT_SYMBOLS if symbols is None else symbols);parts,_=project_fragments(B.SHAPE.read_text(encoding='utf8'),B.KERNEL.read_text(encoding='utf8'))
    return 'option casemap:none\n'+''.join('EXTERN '+name+':PROC\n'for name in sorted(B.PROCS))+''.join('EXTERN '+name+':BYTE\n'for name in sorted(set(symbols.values())))+render_pool(symbols)+parts['shape']+'\n'+parts['kernel']+'\nEND\n'


def resolver_model(previous):
    model=copy.deepcopy(previous)
    require(model['schema']=='MHIS128_intrinsic_resolver_v1'and len(model['rows'])==5 and
        model['rows'][0]==dict(kind=1,name='linkToVirtual',original_declaration_uid=46747,handler=None),'Original refused virtual declaration required')
    model['rows'][0]['handler']='boom_mhn_intrinsic_dispatch_virtual';return model


def resolver_assembly(model):
    handlers=dict(R.HANDLERS)
    handlers[1]='boom_mhn_intrinsic_dispatch_virtual'
    render=type(R.render_rom)(R.render_rom.__code__,dict(R.__dict__,HANDLERS=handlers),R.render_rom.__name__,R.render_rom.__defaults__)
    return render(model)


def owner_assembly(previous):
    """Extend the existing layout ABI2 owner's exact kind allowlists only.

    Pool and record geometry, locks, lifetime, roots and publication are kept.
    A nullable kind1 remains valid for older configurations; a non-null kind1
    must pass the same full signature/record/handler checks as other entries.
    """
    text=previous;edits=[]
    for before,after in [
        (' cmp ecx,2\n je mhi_pv_handler_next\n',' cmp ecx,1\n je mhi_pv_handler_next\n cmp ecx,2\n je mhi_pv_handler_next\n'),
        (' cmp eax,2\n je mhi_record_kind\n',' cmp eax,1\n je mhi_record_kind\n cmp eax,2\n je mhi_record_kind\n')]:
        require(text.count(before)==1,'One existing intrinsic owner kind guard');text=text.replace(before,after,1);edits.append(dict(before=before,after=after))
    inverse=text
    for edit in reversed(edits):require(inverse.count(edit['after'])==1,'One owner inverse');inverse=inverse.replace(edit['after'],edit['before'],1)
    require(inverse==previous,'Whole previous intrinsic-owner source inverse')
    return text,dict(verified=True,whole_previous_Source_inverse=True,edits=edits,original_SHA256=hashlib.sha256(previous.encode()).hexdigest(),layout_ABI=2,new_roots_or_Java_fields=False)


def owner_pool_assembly(previous):
    """Bind the actual MHIP2 kind1 row as well as the resolver's MHIS row.

    The canonical record publisher consults this independent handler table.
    All six provenance UIDs, pool geometry and invokeBasic data are retained.
    """
    require(isinstance(previous,str)and
        'boom_mhn_intrinsic_owner_pool DWORD 05049484Dh,2,192,'in previous and
        ' DWORD 1152,1084,6,32,192,0\n'in previous,
        'Complete six-kind MHIP2 source required')
    before=' DWORD 1,46747\n QWORD 0\n'
    after=' DWORD 1,46747\n QWORD OFFSET boom_mhn_intrinsic_dispatch_virtual\n'
    require(previous.count(before)==1 and
        'EXTERN boom_mhn_intrinsic_dispatch_virtual:PROC\n'not in previous,
        'Exact unbound original virtual provenance row required')
    text=previous.replace('option casemap:none\n','option casemap:none\nEXTERN boom_mhn_intrinsic_dispatch_virtual:PROC\n',1).replace(before,after,1)
    require(text.replace('EXTERN boom_mhn_intrinsic_dispatch_virtual:PROC\n','',1).replace(after,before,1)==previous,
        'Whole previous MHIP2 source inverse')
    return text,dict(verified=True,whole_previous_Source_inverse=True,
        original_SHA256=hashlib.sha256(previous.encode()).hexdigest(),
        bound_kind=1,original_declaration_uid=46747,layout_ABI=2,
        all_other_handler_rows_and_invokeBasic_data_exact=True)
