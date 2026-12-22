"""Source-owned ObjectMethods adaptation to normal x64 services.

Original instance methods retain their normal Java/trace envelopes. These
invokedynamic bodies use direct source field maps, Java reference operations
and the normal String concat kernel, propagating both Context error channels.
"""
import importlib.util
from pathlib import Path
import re

ROOT=Path(__file__).resolve().parents[1]


def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


F=load('record_assembly_source','normal-record-source.py')
V=load('record_normal_concat_data','verify-batch-concat.py')
require=F.require


def concat_plan(plan):
    parts=[];literal=[];index=0
    for unit in plan['recipe_utf16']:
        if unit==1:
            if literal:parts.append(dict(kind='literal',utf16=literal));literal=[]
            require(index < len(plan['components']), 'Excess record display argument')
            operation=1 if plan['components'][index]['descriptor']=='I' else 5
            parts.append(dict(kind='argument',index=index,operation=operation));index+=1
        else:literal.append(unit)
    if literal:parts.append(dict(kind='literal',utf16=literal))
    require(index==len(plan['components']),'Complete original record display recipe required')
    return dict(arguments=[f['descriptor']for f in plan['components']],parts=parts,conversions=[])


def body(plan,shape):
    label=plan['binding_label'];require(re.fullmatch(r'boom_batch_call_\d+_\d+_186',label),'Owned original binding symbol required')
    layout=F.component_layout(plan['components'])
    has_int=any(not reference for reference,_,_ in layout)
    require(plan['rule']==(F.INT_RULE if has_int else F.RULE), 'Record component rule differs')
    for f,(reference,width,offset) in zip(plan['components'],layout,strict=True):
        mapping=f['mapping']
        require(mapping['id']==f['field_id'] and mapping['reference'] is reference
                and mapping['storage_bytes']==width and mapping['rows']==[dict(receiver_class=plan['host']['class_id'],offset=offset)],
                'Record load does not match the field map')
    count=len(plan['components']);frame=(128+8*count+15)//16*16;name=plan['name'];out=''
    def guard():return f' cmp DWORD PTR [rbx],0\n jne {label}_zero\n cmp QWORD PTR [rbx+16],0\n jne {label}_zero\n'
    def ensure(cid):return f' lea rcx,boom_class{cid}\n mov rdx,rbx\n call boom_class_ensure32\n'+guard()+f' test eax,eax\n jnz {label}_zero\n'
    def field(f,receiver,offset):
        load='mov eax,DWORD PTR [rax]' if f['descriptor']=='I' else 'mov rax,QWORD PTR [rax]'
        return (f' mov rcx,{receiver}\n mov rdx,rbx\n call boom_field_map{f["field_id"]}\n'+guard()+
            f' test rax,rax\n jz {label}_bad\n {load}\n mov QWORD PTR [rsp+{offset}],rax\n')
    if name=='toString':out+=V.body(label+'_display',concat_plan(plan),plan['bootstrap_member']['class_id'],shape).partition('.code\n')[0]
    out+=f'''.code
PUBLIC {label}
{label} PROC FRAME
 push rbx
 .pushreg rbx
 push r12
 .pushreg r12
 push r13
 .pushreg r13
 sub rsp,{frame}
 .allocstack {frame}
 .endprolog
 mov rbx,rcx
 mov r12,rdx
 test rbx,rbx
 jz {label}_zero
'''+guard()+f''' test r12,r12
 jz {label}_bad
'''
    if name=='equals':out+=' mov r13,QWORD PTR [r12+8]\n'
    out+=ensure(plan['bootstrap_member']['class_id'])+f' mov r12,QWORD PTR [r12]\n'
    if name=='equals':
        # Preserve the direct bootstrap handle's null/same-object shortcuts.
        out+=f''' cmp r12,r13
 je {label}_true
 test r13,r13
 jz {label}_false
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,r13
 call boom_heap_contains
 test eax,eax
 jz {label}_bad
 mov rcx,r13
 lea rdx,boom_runtime_type_map
 lea r8,boom_t{plan['host']['class_id']}
 mov r9,rbx
 call boom_runtime_instanceof
'''+guard()+f' test eax,eax\n jz {label}_false\n'
    out+=f''' test r12,r12
 jz {label}_null
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,r12
 call boom_heap_contains
 test eax,eax
 jz {label}_bad
 mov rcx,r12
 lea rdx,boom_layout{plan['host']['class_id']}
 mov r8,rbx
 call boom_object_check
'''+guard()+f' test rax,rax\n jz {label}_bad\n'
    target=plan['reference_targets'][name] if any(ref for ref,_,_ in layout) else None
    # An earlier int mismatch can return before the first reference operation.
    # Preserve the original reference-only instruction sequence.
    first_reference=ensure(target['class_id']) if target else ''
    if not has_int:
        out+=first_reference
        first_reference=''
    if name=='toString':
        # Read all final fields before StringConcatFactory-style conversions.
        for i,f in enumerate(plan['components']):out+=field(f,'r12',128+8*i)
        for i,f in enumerate(plan['components']):
            if f['descriptor']=='I':continue
            out+=first_reference;first_reference=''
            offset=128+8*i
            out+=f' mov rcx,rbx\n lea rdx,[rsp+{offset}]\n call boom_m{target["method"]}\n'+guard()+f' mov QWORD PTR [rsp+{offset}],rax\n'
        out+=f' mov rcx,rbx\n lea rdx,[rsp+128]\n lea r8,{label}_display_pool\n call boom_java_concat\n'+guard()+f' jmp {label}_done\n'
    elif name=='hashCode':
        out+=' mov DWORD PTR [rsp+56],0\n'
        for f in plan['components']:
            out+=field(f,'r12',64)
            if f['descriptor']!='I':
                out+=first_reference;first_reference=''
                out+=f' mov rcx,rbx\n lea rdx,[rsp+64]\n call boom_m{target["method"]}\n'+guard()
            out+=' mov r10d,DWORD PTR [rsp+56]\n imul r10d,31\n add eax,r10d\n mov DWORD PTR [rsp+56],eax\n'
        out+=f' mov eax,DWORD PTR [rsp+56]\n jmp {label}_done\n'
    else:
        require(name=='equals','Qualified record operation required')
        for f in reversed(plan['components']):
            out+=field(f,'r12',64)+field(f,'r13',72)
            if f['descriptor']=='I':
                out+=f' mov eax,DWORD PTR [rsp+64]\n cmp eax,DWORD PTR [rsp+72]\n jne {label}_false\n'
                continue
            out+=first_reference;first_reference=''
            out+=f' mov rcx,rbx\n lea rdx,[rsp+64]\n call boom_m{target["method"]}\n'+guard()+f' test eax,eax\n jz {label}_false\n'
        out+=f'{label}_true:\n mov eax,1\n jmp {label}_done\n{label}_false:\n xor eax,eax\n jmp {label}_done\n'
    out+=f'''{label}_null:
 mov DWORD PTR [rbx],4
 jmp {label}_zero
{label}_bad:
 mov DWORD PTR [rbx],7
{label}_zero:
 xor eax,eax
{label}_done:
 add rsp,{frame}
 pop r13
 pop r12
 pop rbx
 ret
{label} ENDP
'''
    return out,dict(frame_bytes=frame,Context_kind_and_pending_checked=True,normal_Java_envelope_retained=True,
        component_order=plan['component_order'],direct_original_field_maps=[f['field_id']for f in plan['components']],
        original_reference_target=target,bootstrap_initialization_required=True,original_ObjectMethods_Java_body_executed=False,full_game_ready=False)


def render(sources,plans):
    parts=[];proofs=[];labels=[]
    for plan in plans:
        F.verify_contract(sources,plan);text,proof=body(plan,sources.summary['string_literals']['source_layout']);parts.append(text);proofs.append(proof);labels.append(plan['binding_label'])
    require(labels and len(labels)==len(set(labels)),'Nonempty unique original record bindings required')
    text='\n'.join(parts);definitions=set(re.findall(r'^(boom_\w+) (?:PROC(?: FRAME)?|LABEL|QWORD|DWORD|WORD|BYTE)\b',text,re.M))
    definitions.update(re.findall(r'^(boom_\w+):$',text,re.M))
    references=set(re.findall(r'\bboom_\w+\b',text));imports=sorted(references-definitions)
    calls=set(re.findall(r'^ call (boom_\w+)$',text,re.M))
    declarations=''.join('EXTERN '+n+':'+('PROC'if n in calls else'BYTE')+'\n'for n in imports)
    assembly='option casemap:none\n'+declarations+text+'\nEND\n'
    return dict(assembly=assembly,exports=labels,imports=imports,backend_proofs=proofs,full_game_ready=False)
