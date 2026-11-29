"""Pure normal ASM renderer for source-admitted public noarg REF8 Lambdas.

body(generated, sources) lowers actual new/dup/invokespecial/areturn Class Code.
It preserves the normal closure constructor/factory/type/initializer template,
replacing only the new SAM with the original allocating-Class ensure and genuine
target-layout allocation at PC0, then the normal constructor entry at PC4.
The new object is argv[0] and remains in nonvolatile r14 across the void ctor;
the returned value is that object rather than the constructor's RAX.

The factory initializes Object/LambdaMetafactory/functional interfaces/generated
Class through existing rules; it does not explicitly initialize or instantiate
the target. Allocation, constructor and pending/error paths use the existing
Context/Frame ABI. The generated zero-field closure layout is never used as the
allocated target's layout. No target business method is copied or substituted.

module(manifest, sources, bindings, prefix) composes this append with the checked
mixed/static prefix through the maintained bulk-static renderer. The prefix's
preserved_prefix_classes identifies that renderer's original mixed region.
It is not an arbitrary recursive append/version compatibility dispatcher.

Original public concrete noarg constructor eligibility, Class/Code selection,
module/loader/annotation rules and prefix/epoch policy compatibility are external
proof obligations. Actual original ctor entry/body/Class/layout/RTYP ownership,
all native instruction paths, roots and final graph/runtime admission also need
separate verification. Loader replacement or Class transformation invalidates
source facts. This API writes no files, allocates no IDs and starts no Sources
constructor, assembler, linker, JVM, game or other process.
"""
import hashlib
import importlib.util
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value);return value
PREFIX=load('constructor_unchanged_bulk_static_prefix_renderer',ROOT/'scripts/normal-lambda-bulk-static-assembly.py')
STATIC=PREFIX.STATIC
C=PREFIX.C
check,pc_source=PREFIX.check,PREFIX.pc_source
RULE='normal-lambda-public-noarg-constructor-v1'

def body(g,sources):
    plan=g['contract'];target=plan['implementation_member'];mid=next(m['id'] for m in g['methods'] if m['name']==plan['sam_name'])
    check(plan['rule']==RULE and plan['implementation']['reference_kind']==8 and plan['implementation']['name']=='<init>' and
        plan['implementation']['descriptor']=='()V' and plan['captures']==plan['sam_arguments']==plan['instantiated_arguments']==[],
        'Explicit checked noarg public constructor contract')
    check(target['access']&1 and not target['access']&(2|4|8|0x100|0x400) and target['code_sha256'] and
        g['layout']==dict(abi=2,payload_bytes=0,reference_prefix=0,fields=[]),'Concrete original ctor and separate zero-field closure')
    blob=Path(g['class_file']['path']).read_bytes()
    check(len(blob)==g['class_file']['digest']['size'] and hashlib.sha256(blob).hexdigest()==g['class_file']['digest']['sha256'],
        'Actual generated Class digest')
    raw=C.I.Source(blob)
    [decl]=[m for m in raw.methods if (m['name'],m['descriptor'])==(plan['sam_name'],plan['sam_descriptor'])]
    code=raw.code(decl)['bytes'];ops=list(C.I.stream(code))
    check([(op['pc'],op['opcode']) for op in ops]==[(0,187),(3,89),(4,183),(7,176)],'Actual noarg Class new/dup/invokespecial/areturn')
    check(raw.class_name(ops[0]['operand']['Constant'])==target['owner'] and
        raw.member(ops[2]['operand']['Constant'])==dict(owner=target['owner'],name='<init>',descriptor='()V',interface=False),
        'Actual Class allocates and constructs the exact original target')
    [method]=[m for m in g['methods'] if m['id']==mid]
    check(method['code_sha256']==hashlib.sha256(code).hexdigest() and method['code_length']==len(code),'Actual SAM Code identity')
    original=STATIC.body(g,sources)
    start=f'boom_m{mid}_body PROC FRAME\n';end=f'boom_m{mid}_body ENDP\n'
    check(original.count(start)==original.count(end)==1,'Unique original normal SAM template')
    a=original.index(start);b=original.index(end,a)+len(end);sam=original[a:b]
    header_end=f' test rax,rax\n jz lambda_m{mid}_throw\n'
    check(sam.count(header_end)==1,'Unique original checked closure receiver header')
    h=sam.index(header_end)+len(header_end)
    epilogue=f' jmp lambda_m{mid}_done\nlambda_m{mid}_bad:\n'
    check(sam.count(epilogue)==1,'Unique normal SAM epilogue')
    e=sam.index(epilogue)
    invocation=pc_source(mid,0)+f''' lea rcx,boom_class{target['class_id']}
 mov rdx,rbx
 call boom_class_ensure32
 cmp DWORD PTR [rbx],0
 jne lambda_m{mid}_throw
 mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,boom_layout{target['class_id']}
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz lambda_m{mid}_throw
 mov r14,rax
 mov QWORD PTR [rsp+64],r14
'''+pc_source(mid,4)+f''' mov rcx,rbx
 lea rdx,[rsp+64]
 call boom_m{target['method']}
 cmp DWORD PTR [rbx],0
 jne lambda_m{mid}_throw
 mov QWORD PTR [rsp+320],r14
'''
    changed=sam[:h]+invocation+sam[e:]
    result=original[:a]+changed+original[b:]
    check(result.replace(changed,sam,1)==original,'Complete original normal SAM template inverse')
    factory=next(m for m in g['methods'] if m['name']=='$capture')
    factory_start=f'boom_m{factory["id"]}_body PROC FRAME\n';factory_end=f'boom_m{factory["id"]}_body ENDP\n'
    f=original.index(factory_start);factory_source=original[f:original.index(factory_end,f)+len(factory_end)]
    check('boom_class'+str(target['class_id'])+'\n' not in factory_source and
        'boom_layout'+str(target['class_id'])+'\n' not in factory_source and
        'call boom_m'+str(target['method'])+'\n' not in factory_source,
        'Factory has no explicit allocated-target Class ensure, allocation or constructor call')
    check(f'lea rdx,boom_layout{g["type_id"]}\n' not in invocation and
        f'lea rdx,boom_layout{target["class_id"]}\n' in invocation,'Allocate actual inherited target layout, not the zero-field Lambda layout')
    return result,dict(reference_kind=8,actual_SAM_Code_SHA256=hashlib.sha256(code).hexdigest(),
        actual_new_PC=0,actual_constructor_PC=4,normal_target_Class='boom_class'+str(target['class_id']),
        actual_target_layout='boom_layout'+str(target['class_id']),original_normal_constructor_entry='boom_m'+str(target['method']),
        actual_target_layout_must_be_bound_to_verified_parent=True,target_initialization_in_factory=False,
        Class_ensure_before_allocation=True,constructor_receiver_argv_index=0,new_object_preserved_in_nonvolatile_r14_across_void_ctor=True,
        returned_reference_not_ctor_rax=True,complete_original_template_inverse=True,
        SAM_replacement=dict(offset=a,before=sam,after=changed),
        old_template_SHA256=hashlib.sha256(original.encode()).hexdigest(),source_SHA256=hashlib.sha256(result.encode()).hexdigest(),
        original_Java_Code_changed=False,business_logic_implemented_here=False,source_only=True,runtime_accepted=False)

def module(manifest,sources,bindings,prefix):
    count=len(prefix['generated']);check(manifest['generated'][:count]==prefix['generated'],'Complete source prefix remains immutable')
    text,proofs=PREFIX.module(prefix,sources,bindings,prefix['preserved_prefix_classes'])
    footer=f'.const\nPUBLIC boom_lambda_failure_root_count\nboom_lambda_failure_root_count QWORD {count}\n'
    check(text.endswith(footer),'Unique source-derived original prefix footer')
    parts=[text[:-len(footer)]]
    for g in manifest['generated'][count:]:
        source,proof=body(g,sources);parts.append(source);proofs.append(dict(type_id=g['type_id'],**proof))
    parts.append(f'.const\nPUBLIC boom_lambda_failure_root_count\nboom_lambda_failure_root_count QWORD {len(manifest["generated"])}\n')
    return '\n'.join(parts),proofs
