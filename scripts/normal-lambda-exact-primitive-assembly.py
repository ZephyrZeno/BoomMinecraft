"""Normal ASM source API for the verified reference/int Lambda machine domain.

body(generated, sources, binding) and module(manifest, sources, bindings) return
assembly/proof metadata. Existing public/private/static prefix items delegate to
the unchanged prior renderer. This API adds only original ordinary-static plans
with reference/int captures and exact SAM/instantiated (I)Z returning boolean.
An additive branch admits exact scalar/reference captures with a no-argument
reference SAM. It reuses the published pending/cleanup and actual-Class PC
mapper; all other primitive Class writer shapes remain outside its guard.

Int captures use four-byte fields, reference captures use eight-byte oop slots,
and only actual references form the GC prefix. Physical layout never reorders
the normal value-argv indexes. The generated Class supplies Context/Frame PCs;
the original class ensure and normal Java method envelope remain in the call.
No Pattern-specific business code, boxing or numeric adaptation is implemented.

Helpers retain generic descriptor structure, but helper availability is not a
capability claim: the checked entry guard limits new machine-domain admission.
Old zero/boolean/private capture paths retain their separate existing proofs.
This pure renderer writes no files, allocates no IDs and invokes no assembler,
linker, JVM or game. Complete COFF, parent/root and behavior validation is separate.
"""
import hashlib
import importlib.util
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

PREVIOUS=load('primitive_preserved_private_public_backend',ROOT/'scripts/normal-lambda-private-own-assembly.py')
C=PREVIOUS.C
check,pc_source=PREVIOUS.check,PREVIOUS.pc_source
WIDTHS={'Z':1,'B':1,'C':2,'S':2,'I':4,'J':8,'F':4,'D':8}
RULE='normal-lambda-static-exact-primitive-v1'

def reference(t):return t.startswith(('L','['))

def normalize_result(descriptor):
    if descriptor=='Z':return ' and eax,1\n'
    if descriptor=='B':return ' movsx eax,al\n'
    if descriptor=='C':return ' movzx eax,ax\n'
    if descriptor=='S':return ' movsx eax,ax\n'
    if descriptor in ('I','F'):return ' mov eax,eax\n'
    return ''

def field_store(field):
    descriptor,offset=field['descriptor'],field['offset']
    if field['reference']:return f' mov QWORD PTR [r14+{offset}],rax\n'
    size,value={1:('BYTE','al'),2:('WORD','ax'),4:('DWORD','eax'),8:('QWORD','rax')}[field['storage_bytes']]
    return normalize_result(descriptor)+f' mov {size} PTR [r14+{offset}],{value}\n'

def field_load(field):
    descriptor,offset=field['descriptor'],field['offset']
    if field['reference'] or descriptor in ('J','D'):return f' mov rax,QWORD PTR [r14+{offset}]\n'
    op={'Z':'movzx eax,BYTE','B':'movsx eax,BYTE','C':'movzx eax,WORD','S':'movsx eax,WORD',
        'I':'mov eax,DWORD','F':'mov eax,DWORD'}[descriptor]
    return f' {op} PTR [r14+{offset}]\n'

def argument_load(descriptor,offset):
    if reference(descriptor) or descriptor in ('J','D'):return f' mov rax,QWORD PTR [r12+{offset}]\n'
    return f' mov eax,DWORD PTR [r12+{offset}]\n'+normalize_result(descriptor)

def _primitive_template(g,sources,contract_module=None):
    plan=g['contract'];ident=g['type_id'];methods={m['name']:m for m in g['methods']}
    ctor=methods['<init>'];factory=methods['$capture'];sam=methods[plan['sam_name']]
    bootstrap=plan['bootstrap_member']['class_id'];impl=plan['implementation_member'];object_ctor=g['object_constructor']
    captures=g['layout']['fields'];argc=len(captures)
    text=f'''.const
ALIGN 8
PUBLIC boom_layout{ident}
boom_layout{ident} DWORD 04F424A43h,2
 QWORD {g['layout']['payload_bytes']}
 DWORD {g['layout']['reference_prefix']},{argc}
ALIGN 8
PUBLIC boom_t{ident}
boom_t{ident} DWORD 054595045h,1,1,0
 QWORD OFFSET boom_t{g['type']['parent_component']},OFFSET boom_ancestors{ident}
 DWORD {len(g['type']['ancestors'])},0
boom_ancestors{ident} LABEL QWORD
'''
    text+=''.join(f' QWORD OFFSET boom_t{n}\n' for n in g['type']['ancestors'])
    for field in captures:
        n=field['id'];text+=f'''ALIGN 8
PUBLIC boom_batch_field_record{n}
boom_batch_field_record{n} DWORD 0464D4150h,1,1,{field['storage_bytes']},{int(field['reference'])},0
 QWORD OFFSET boom_batch_field_rows{n}
boom_batch_field_rows{n} DWORD {ident},{field['offset']}
.code
PUBLIC boom_field_map{n}
boom_field_map{n} PROC
 lea r8,boom_batch_field_record{n}
 lea r9,boom_runtime_type_map
 jmp boom_field_address
boom_field_map{n} ENDP
.const
'''
    text+=f'''.data?
ALIGN 8
PUBLIC boom_lambda_failure_root{ident}
boom_lambda_failure_root{ident} QWORD ?
.data
ALIGN 8
PUBLIC boom_class{ident}
boom_class{ident} DWORD 0434C4153h,2,0,0
 QWORD OFFSET boom_lambda_initialize{ident}
 DWORD {ident},0
 QWORD 0,0,0,OFFSET boom_lambda_failure_root{ident}
.code
boom_lambda_initialize{ident} PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 lea rcx,boom_class{g['type']['parent_component']}
 mov rdx,rbx
 call boom_class_ensure32
'''
    for ancestor in g['type']['ancestors']:
        record=sources.types[ancestor]
        if record['kind']!=2:continue
        declared=sources.raw(sources.classes[ancestor]).methods
        if not any(m['name'] not in ('<clinit>','<init>') and not m['access']&(8|2|0x400) for m in declared):continue
        text+=f''' cmp DWORD PTR [rbx],0
 jne boom_lambda_initialize{ident}_done
 lea rcx,boom_class{ancestor}
 mov rdx,rbx
 call boom_class_ensure32
'''
    text+=f'''boom_lambda_initialize{ident}_done:
 mov eax,DWORD PTR [rbx]
 add rsp,32
 pop rbx
 ret
boom_lambda_initialize{ident} ENDP
PUBLIC {plan['binding_label']}
{plan['binding_label']} PROC
 jmp boom_m{factory['id']}
{plan['binding_label']} ENDP
'''
    def prologue(method):
        n=method['id']
        return f'''.code
PUBLIC boom_m{n}
boom_m{n} PROC
 jmp boom_m{n}_body
boom_m{n} ENDP
PUBLIC boom_m{n}_body
boom_m{n}_body PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push r12
 .pushreg r12
 push r13
 .pushreg r13
 push r14
 .pushreg r14
 push r15
 .pushreg r15
 sub rsp,352
 .allocstack 352
 .endprolog
 mov rbx,rcx
 mov r12,rdx
 mov QWORD PTR [rsp+256],0
 mov QWORD PTR [rsp+320],0
 test rbx,rbx
 jz lambda_m{n}_exit
 cmp DWORD PTR [rbx],0
 jne lambda_m{n}_exit
 cmp DWORD PTR [rbx+12],128
 jae lambda_m{n}_stack_limit
 inc DWORD PTR [rbx+12]
 lea rcx,boom_trace_pool
 lea rdx,[rsp+256]
 lea r8,boom_trace_method{n}
 mov r9,rbx
 call boom_trace_enter
 test eax,eax
 jnz lambda_m{n}_throw
'''
    def set_pc(method,pc):
        return f' mov DWORD PTR [rsp+280],{pc}\n mov DWORD PTR [rbx+4],{pc}\n mov DWORD PTR [rbx+8],{method["id"]}\n'
    def epilogue(method):
        n=method['id']
        return f''' jmp lambda_m{n}_done
lambda_m{n}_bad:
 mov DWORD PTR [rbx],7
 jmp lambda_m{n}_throw
lambda_m{n}_null:
 mov DWORD PTR [rbx],4
lambda_m{n}_throw:
 mov QWORD PTR [rsp+320],0
lambda_m{n}_done:
 lea rcx,boom_trace_pool
 lea rdx,[rsp+256]
 mov r8,rbx
 call boom_trace_leave
 dec DWORD PTR [rbx+12]
 jmp lambda_m{n}_exit
lambda_m{n}_stack_limit:
 mov DWORD PTR [rbx],10
 mov DWORD PTR [rbx+4],0
 mov DWORD PTR [rbx+8],{n}
lambda_m{n}_exit:
 mov rax,QWORD PTR [rsp+320]
 add rsp,352
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_m{n}_body ENDP
'''
    def checked_receiver(method):
        n=method['id']
        return f''' test r12,r12
 jz lambda_m{n}_bad
 mov r14,QWORD PTR [r12]
 test r14,r14
 jz lambda_m{n}_null
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,r14
 call boom_heap_contains
 test eax,eax
 jz lambda_m{n}_bad
 mov rcx,r14
 lea rdx,boom_layout{ident}
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz lambda_m{n}_throw
'''
    casts=[0]
    def ref_cast(method,operand,target,pc):
        target_id=sources.ty(plan['host']['origin']['loader'],target)['id']
        casts[0]+=1;label=f'lambda_cast_{method["id"]}_{casts[0]}'
        return set_pc(method,pc)+f''' mov rax,{operand}
 mov QWORD PTR [rsp+328],rax
 test rax,rax
 jz {label}_owned
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rax
 call boom_heap_contains
 test eax,eax
 jz lambda_m{method['id']}_bad
{label}_owned:
 mov rcx,QWORD PTR [rsp+328]
 lea rdx,boom_runtime_type_map
 lea r8,boom_t{target_id}
 mov r9,rbx
 call boom_runtime_cast
 cmp DWORD PTR [rbx],0
 jne lambda_m{method['id']}_throw
'''
    # Constructor executes the original Object constructor then initializes
    # reference fields. The actual generated classfile remains the source map.
    text+=prologue(ctor)+checked_receiver(ctor)+set_pc(ctor,1)+f''' mov QWORD PTR [rsp+64],r14
 mov rcx,rbx
 lea rdx,[rsp+64]
 call boom_m{object_ctor['method']}
 cmp DWORD PTR [rbx],0
 jne lambda_m{ctor['id']}_throw
'''
    for i,field in enumerate(captures):
        text+=f' mov rax,QWORD PTR [r12+{8*(i+1)}]\n'+field_store(field)
    text+=epilogue(ctor)
    text+=prologue(factory)+set_pc(factory,0)+f''' lea rcx,boom_class{bootstrap}
 mov rdx,rbx
 call boom_class_ensure32
 cmp DWORD PTR [rbx],0
 jne lambda_m{factory['id']}_throw
 lea rcx,boom_class{ident}
 mov rdx,rbx
 call boom_class_ensure32
 cmp DWORD PTR [rbx],0
 jne lambda_m{factory['id']}_throw
'''
    if captures:text+=f' test r12,r12\n jz lambda_m{factory["id"]}_bad\n'
    for i,field in enumerate(captures):
        if field['reference']:text+=ref_cast(factory,f'QWORD PTR [r12+{i*8}]',field['descriptor'],0)
    text+=f''' mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,boom_layout{ident}
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz lambda_m{factory['id']}_throw
 mov r14,rax
 mov QWORD PTR [rsp+64],rax
'''
    for i in range(argc):text+=f' mov rax,QWORD PTR [r12+{i*8}]\n mov QWORD PTR [rsp+{72+i*8}],rax\n'
    text+=set_pc(factory,4+2*argc)+f''' mov rcx,rbx
 lea rdx,[rsp+64]
 call boom_m{ctor['id']}
 cmp DWORD PTR [rbx],0
 jne lambda_m{factory['id']}_throw
 mov QWORD PTR [rsp+320],r14
'''+epilogue(factory)
    text+=prologue(sam)+checked_receiver(sam)
    for field in captures:
        text+=field_load(field)+f' mov QWORD PTR [rsp+{64+field["index"]*8}],rax\n'
    pc=5*argc
    for i,(erased,instantiated) in enumerate(zip(plan['sam_arguments'],plan['instantiated_arguments'])):
        pc+=2
        if erased!=instantiated:
            text+=ref_cast(sam,f'QWORD PTR [r12+{(i+1)*8}]',instantiated,pc);pc+=3
        else:text+=argument_load(erased,(i+1)*8)
        text+=f' mov QWORD PTR [rsp+{64+(argc+i)*8}],rax\n'
    text+=set_pc(sam,pc)+f''' lea rcx,boom_class{impl['class_id']}
 mov rdx,rbx
 call boom_class_ensure32
 cmp DWORD PTR [rbx],0
 jne lambda_m{sam['id']}_throw
 mov rcx,rbx
 lea rdx,[rsp+64]
 call boom_m{impl['method']}
 cmp DWORD PTR [rbx],0
 jne lambda_m{sam['id']}_throw
'''
    result=plan['instantiated_result']
    if result.startswith(('L','[')) and result!=plan['implementation_result']:
        text+=ref_cast(sam,'rax',result,pc+3)
    if result!='V':text+=normalize_result(result)+' mov QWORD PTR [rsp+320],rax\n'
    text+=epilogue(sam)
    return text


def actual_sam(g):
    ref=g['class_file'];blob=Path(ref['path']).read_bytes()
    check(len(blob)==ref['digest']['size'] and hashlib.sha256(blob).hexdigest()==ref['digest']['sha256'],'Actual primitive Class digest')
    raw=C.I.Source(blob);plan=g['contract']
    [decl]=[m for m in raw.methods if (m['name'],m['descriptor'])==(plan['sam_name'],plan['sam_descriptor'])]
    [method]=[m for m in g['methods'] if (m['name'],m['descriptor'])==(plan['sam_name'],plan['sam_descriptor'])]
    code=raw.code(decl)['bytes'];ops=list(C.I.stream(code))
    check(method['code_length']==len(code) and method['code_sha256']==hashlib.sha256(code).hexdigest(),'Actual primitive SAM Code identity')
    calls=[o for o in ops if o['opcode'] in (182,183,184,185)]
    check(len(calls)==1 and calls[0]['opcode']==184,'Exact static invocation opcode')
    check(raw.member(calls[0]['operand']['Constant'])=={k:plan['implementation'][k] for k in ('owner','name','descriptor','interface')},
        'Actual original static MethodRef')
    return method,code,ops,calls[0]['pc']

def primitive_body(g,sources):
    plan=g['contract'];target=plan['implementation_member'];ordinary=plan['ordinary_target']
    check(plan['rule']==RULE and plan['implementation']['reference_kind']==6 and plan['primitive_type_adaptation']=='exact_descriptor_identity_only',
        'Explicit original static exact primitive source rule')
    check(target['access']&8 and not target['access']&(0x100|0x400) and target['code_sha256'] and
        ordinary['CallerSensitive'] is False and ordinary['signature_polymorphic'] is False and
        ordinary['class_sha256']==target['class_sha256'],'Ordinary concrete original Java target only')
    check(all(reference(t) or t=='I' for t in plan['captures']) and plan['sam_arguments']==plan['instantiated_arguments']==['I']
        and plan['sam_result']==plan['instantiated_result']==plan['implementation_result']=='Z',
        'Active machine capability is reference/int captures and exact SAM(I)Z; other primitive writer shapes remain source-only')
    fields=g['layout']['fields'];captures=plan['captures']
    check([f['index'] for f in fields]==list(range(len(captures))) and [f['descriptor'] for f in fields]==captures,'Declared capture value order')
    physical=sorted(fields,key=lambda f:(not f['reference'],-f['storage_bytes']))
    cursor=0
    for f in physical:
        width=8 if reference(f['descriptor']) else WIDTHS[f['descriptor']]
        cursor=(cursor+width-1)&-width
        check(f['reference']==reference(f['descriptor']) and f['storage_bytes']==width and f['offset']==cursor,'Exact ABI2 primitive width/alignment')
        cursor+=width
    check(g['layout']['payload_bytes']==cursor and g['layout']['reference_prefix']==sum(f['reference'] for f in fields),'Only oop fields in GC prefix')
    method,code,ops,invoke_pc=actual_sam(g);mid=method['id']
    text=_primitive_template(g,sources)
    start=f'boom_m{mid}_body PROC FRAME\n';stop=f'boom_m{mid}_body ENDP\n'
    check(text.count(start)==text.count(stop)==1,'Unique primitive native SAM')
    at=text.index(start);end=text.index(stop,at)+len(stop);sam=text[at:end]
    before=[o['pc'] for o in ops if o['opcode']==192 and o['pc']<invoke_pc]
    after=[o['pc'] for o in ops if o['opcode']==192 and o['pc']>invoke_pc]
    expected=sum(a!=b for a,b in zip(plan['sam_arguments'],plan['instantiated_arguments']))
    check(len(before)==expected,'Actual argument cast map')
    pc=5*len(fields);mapping=[];cast=0
    for erased,instantiated in zip(plan['sam_arguments'],plan['instantiated_arguments']):
        pc+=2
        if erased!=instantiated:
            check(reference(erased) and reference(instantiated),'No primitive conversion/cast path')
            mapping.append((pc,before[cast],'argument_checkcast'));cast+=1;pc+=3
    mapping.append((pc,invoke_pc,'static_invoke'))
    result=plan['instantiated_result'];cast_result=reference(result) and result!=plan['implementation_result']
    check(len(after)==int(cast_result),'Actual result cast map')
    if cast_result:mapping.append((pc+3,after[0],'result_checkcast'))
    changes=[]
    for old,new,role in mapping:
        a,b=pc_source(mid,old),pc_source(mid,new)
        check(sam.count(a)==1,'Unique native primitive PC mapping')
        if a!=b:changes.append((sam.index(a),a,b,role))
    changes.sort();transformed=sam
    for offset,a,b,role in reversed(changes):transformed=transformed[:offset]+b+transformed[offset+len(a):]
    undo=[];delta=0
    for offset,a,b,role in changes:undo.append((offset+delta,b,a));delta+=len(b)-len(a)
    reconstructed=transformed
    for offset,b,a in reversed(undo):
        check(reconstructed[offset:offset+len(b)]==b,'Primitive PC inverse range')
        reconstructed=reconstructed[:offset]+a+reconstructed[offset+len(b):]
    check(reconstructed==sam,'Complete static template PC inverse')
    text=text[:at]+transformed+text[end:]
    check(f'call boom_m{target["method"]}\n' in transformed and f'lea rcx,boom_class{target["class_id"]}\n' in transformed
        and 'call boom_class_ensure32\n' in transformed,'Original static ensure and normal method envelope retained')
    return text,dict(original_handle_kind=6,invocation_opcode=184,actual_SAM_Code_sha256=hashlib.sha256(code).hexdigest(),
        actual_source_PC_mapping=[dict(template_pc=a,actual_pc=b,role=r) for a,b,r in mapping],
        actual_static_invoke_PC=invoke_pc,target_original_normal_entry='boom_m'+str(target['method']),
        exact_capture_widths_and_reference_prefix=True,normal_QWORD_value_cells_keep_declaration_order=True,
        original_Java_Code_changed=False,exact_template_PC_inverse=True,source_only=True)

def scalar_noarg_reference_domain(plan):
    """A descriptor family, independent of caller, ClassID or captured values."""
    return (plan.get('rule')==RULE and plan['implementation']['reference_kind']==6
        and bool(plan['captures']) and any(t in WIDTHS for t in plan['captures'])
        and all(reference(t) or t in WIDTHS for t in plan['captures'])
        and plan['sam_arguments']==plan['instantiated_arguments']==[]
        and all(reference(plan[k]) for k in ('sam_result','instantiated_result','implementation_result')))

def scalar_noarg_reference_body(g,sources,binding=None):
    """Reuse the unchanged scalar template through its maintained boundaries.

    The ref/Z renderer already derives full Context32/pending guards, balanced
    trace cleanup and all constructor/factory/SAM PCs from this same template.
    Its primitive-body projection changes only the capability predicate and
    template call, with a complete inverse to primitive_body above. Supplying
    this narrower noarg predicate adds no conversion or unrelated SAM shape.
    """
    plan=g['contract']
    check(scalar_noarg_reference_domain(plan),'Exact scalar captures and noarg reference SAM required')
    check(binding is None,'Static target uses the original normal entry, not virtual dispatch')
    boundaries=load('scalar_noarg_published_pending_and_PC_boundaries',ROOT/'scripts/normal-lambda-ref-z-static-assembly.py')
    source=boundaries.SOURCE
    actual=source.primitive_site(sources,sources.classes[plan['host']['class_id']],plan['constant'])
    check(actual==plan,'Exact original Class/Code/bootstrap/access/loader/module contract replay')
    obj=sources.lookup('bootstrap','java/lang/Object')
    check(g['object_constructor']==source.source_member(sources,obj,'<init>','()V'),
        'Exact original Object constructor normal entry')
    path=Path(g['class_file']['path']);blob=path.read_bytes();record=g['class_file']['digest']
    check(len(blob)==record['size'] and hashlib.sha256(blob).hexdigest()==record['sha256'],
        'Exact automatically generated Class bytes')
    class_proof=boundaries.VERIFY.semantics(blob,plan,g)
    spans=boundaries.marshal_bounds(plan)
    template,pending=boundaries._pending_template(g,sources)
    def template_once(record,inputs):
        check(record is g and inputs is sources,'Only this reverified generated Source record')
        return template
    scope=dict(boundaries.BASE.__dict__,_ref_z_domain=scalar_noarg_reference_domain,
        _ref_z_template=template_once)
    exec(compile(boundaries._projected,str(Path(__file__).resolve()),'exec'),scope)
    text,proof=scope['primitive_body'](g,sources)
    text,PCs=boundaries._all_method_PCs(g,text)
    return text,dict(proof,capability='static-exact-scalar-captures-noarg-reference-SAM-v1',
        published_body_Source_inverse=boundaries.SOURCE_INVERSE,
        maintained_boundary_Source=source.S.artifact(boundaries.__file__),
        new_template_inverse=pending,independent_actual_Class=class_proof,
        actual_three_method_PC_mapping=PCs,checked_marshal_spans=spans,
        source_rule_extended=False,old_ref_int_I_Z_branch_unchanged=True,
        exact_original_static_normal_entry=True,original_static_access=plan['implementation_member']['access'],
        complete_original_implementation_and_nested_calls_unchanged=True,
        new_boundaries_do_not_expand_old_nested_Java_or_Unsafe_pending_contracts=True,
        original_class_ensure_internal_kind_only_publication_protocol_unchanged=True,
        new_frame_pending_only_failure_returns_zero=True,actual_runtime_or_machine_admission=False)

def body(g,sources,binding):
    if scalar_noarg_reference_domain(g['contract']):
        return scalar_noarg_reference_body(g,sources,binding)
    if g['contract']['rule']==RULE:
        check(binding is None,'Primitive static target has no virtual binding')
        return primitive_body(g,sources)
    return PREVIOUS.body(g,sources,binding)

def module(manifest,sources,bindings):
    parts=['.data?\nALIGN 8\nPUBLIC boom_lambda_failure_roots\nboom_lambda_failure_roots LABEL QWORD\n'];proofs=[]
    for g in manifest['generated']:
        kind=g['contract']['implementation']['reference_kind']
        text,proof=body(g,sources,None if kind in (6,7) else bindings.get(g['contract']['binding_label']))
        parts.append(text);proofs.append(dict(type_id=g['type_id'],**proof))
    parts.append(f'.const\nPUBLIC boom_lambda_failure_root_count\nboom_lambda_failure_root_count QWORD {len(manifest["generated"])}\n')
    return '\n'.join(parts),proofs
