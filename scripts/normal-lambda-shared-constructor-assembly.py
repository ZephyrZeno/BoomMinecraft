"""Narrow self-owned Class-Code to ASM lowering for shared package REF8.

Validates the real Class/record and original constructor eligibility,then lowers
new/dup/invokespecial/areturn. The original normal derived data/initializer,
closure constructor,factory,Frames and wrappers remain the maintained template.
This rule does not relax or relabel the public-constructor renderer.
"""
import hashlib
import importlib.util
import re
from pathlib import Path
import sys

ROOT=next(p for p in Path(__file__).resolve().parents if(p/'Cargo.toml').is_file())


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec)
    sys.modules[name]=value;spec.loader.exec_module(value);return value


SOURCE=load('package_ctor701_original_Source',ROOT/'scripts/normal-lambda-shared-constructor-source.py')
VERIFY=load('package_ctor701_independent_Class',ROOT/'scripts/verify-normal-lambda-shared-constructor-source.py')
BATCH=load('package_ctor701_record_metadata',ROOT/'scripts/post-hidden-normal-batch-runtime-source.py')
TEMPLATE=load('package_ctor701_normal_template',ROOT/'scripts/normal-lambda-assembly.py')
PC=load('package_ctor701_normal_PC_writer',ROOT/'scripts/normal-lambda-instance-assembly.py').pc_source
check=SOURCE.require
LIVE_OOP_CELL=336
FRAME_BYTES=352


def actual_program(g,sources):
    plan=g['contract'];SOURCE.contract_shape(plan)
    SOURCE.verify_contract(sources,plan)
    check(g['layout']==dict(abi=2,payload_bytes=0,reference_prefix=0,fields=[]),'Separate zero-capture derived layout required')
    blob=Path(g['class_file']['path']).read_bytes()
    check(g['class_file']['digest']==dict(size=len(blob),sha256=hashlib.sha256(blob).hexdigest()),'Exact generated Class input')
    BATCH.normal_record(g,blob,g['type_id'],g['methods'][0]['id'],0)
    VERIFY.semantics(blob,plan,g)
    raw=SOURCE.I.Source(blob)
    decls=[m for m in raw.methods if(m['name'],m['descriptor'])==(plan['sam_name'],plan['sam_descriptor'])]
    check(len(decls)==1,'One actual SAM declaration')
    code=raw.code(decls[0])['bytes'];ops=list(SOURCE.I.stream(code))
    check([(o['pc'],o['opcode'])for o in ops]==[(0,187),(3,89),(4,183),(7,176)],'Actual finite constructor instruction program')
    owner=raw.class_name(ops[0]['operand']['Constant']);member=raw.member(ops[2]['operand']['Constant'])
    check(member==dict(owner=owner,name='<init>',descriptor='()V',interface=False),'Allocated owner and original constructor Methodref agree')
    original_cls=sources.lookup(plan['host']['origin']['loader'],owner)
    check(original_cls is not None and original_cls['id']==plan['host']['class_id']and original_cls['name']==owner,
        'Same original source lookup host and allocation class')
    original_member=SOURCE.C.source_member(sources,original_cls,'<init>','()V')
    check(original_member==plan['implementation_member']and original_member['access']==0,'Real own package constructor;no public eligibility relaxation')
    obj=sources.lookup('bootstrap','java/lang/Object')
    check(g['object_constructor']==SOURCE.C.source_member(sources,obj,'<init>','()V')and
        g['type']['parent_component']==obj['id'],'Actual original Object constructor and derived superclass')
    check(all(type(n)is int and 0<=n<=0xffffffff for n in[g['type_id'],original_cls['id'],original_member['method'],*[m['id']for m in g['methods']]]),
        'Explicit compiler identities fit actual DWORD metadata')
    method=next(m for m in g['methods']if(m['name'],m['descriptor'])==(plan['sam_name'],plan['sam_descriptor']))
    return method,code,ops,original_cls,original_member


def invocation_source(method_id,target_class_id,target_method_id):
    """Emit from parsed/resolved symbolic operands,never a hard-coded target UID."""
    return PC(method_id,0)+f''' lea rcx,boom_class{target_class_id}
 mov rdx,rbx
 call boom_class_ensure32
 cmp DWORD PTR [rbx],0
 jne lambda_m{method_id}_throw
 cmp QWORD PTR [rbx+16],0
 jne lambda_m{method_id}_throw
 mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,boom_layout{target_class_id}
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz lambda_m{method_id}_throw
 cmp DWORD PTR [rbx],0
 jne lambda_m{method_id}_throw
 cmp QWORD PTR [rbx+16],0
 jne lambda_m{method_id}_throw
 mov QWORD PTR [rsp+{LIVE_OOP_CELL}],rax
 mov r14,rax
'''+PC(method_id,3)+f''' mov rax,QWORD PTR [rsp+{LIVE_OOP_CELL}]
 mov QWORD PTR [rsp+64],rax
'''+PC(method_id,4)+f''' mov rcx,rbx
 lea rdx,[rsp+64]
 call boom_m{target_method_id}
 cmp DWORD PTR [rbx],0
 jne lambda_m{method_id}_throw
 cmp QWORD PTR [rbx+16],0
 jne lambda_m{method_id}_throw
'''+PC(method_id,7)+f''' mov rax,QWORD PTR [rsp+{LIVE_OOP_CELL}]
 mov QWORD PTR [rsp+320],rax
'''


def function(text,name):
    marker=name+' PROC FRAME\n';end=name+' ENDP\n'
    check(text.count(marker)==text.count(end)==1,'Unique complete normal method body '+name)
    a=text.index(marker);b=text.index(end,a)+len(end)
    return a,b,text[a:b]


def body(g,sources,binding=None):
    check(binding is None,'Constructor has no virtual/interface dispatch binding')
    method,code,ops,target,member=actual_program(g,sources)
    mid=method['id'];original=TEMPLATE.body(g,sources)
    left,right,sam=function(original,'boom_m'+str(mid)+'_body')
    checked_receiver=f' test rax,rax\n jz lambda_m{mid}_throw\n'
    check(sam.count(checked_receiver)==1,'One real closure receiver check')
    start=sam.index(checked_receiver)+len(checked_receiver)
    epilogue=f' jmp lambda_m{mid}_done\nlambda_m{mid}_bad:\n'
    check(sam.count(epilogue)==1,'One normal SAM epilogue')
    finish=sam.index(epilogue)
    header=sam[:start]
    zero=' mov QWORD PTR [rsp+320],0\n'
    check(header.count(zero)==1 and LIVE_OOP_CELL>=336 and LIVE_OOP_CELL+8<=FRAME_BYTES,'New private live-OOP cell is outside Trace/result/cast slots')
    header=header.replace(zero,zero+f' mov QWORD PTR [rsp+{LIVE_OOP_CELL}],0\n',1)
    entry_guard=f' cmp DWORD PTR [rbx],0\n jne lambda_m{mid}_exit\n'
    check(header.count(entry_guard)==1,'One unentered SAM entry Context guard')
    header=header.replace(entry_guard,entry_guard+f' cmp QWORD PTR [rbx+16],0\n jne lambda_m{mid}_exit\n',1)
    core=invocation_source(mid,target['id'],member['method'])
    changed=header+core+sam[finish:]
    result=original[:left]+changed+original[right:]
    check(result.replace(changed,sam,1)==original,'Whole normal template inverse including unchanged ctor/factory/data/complement')
    factory=next(m for m in g['methods']if m['name']=='$capture')
    _,_,factory_source=function(original,'boom_m'+str(factory['id'])+'_body')
    check(all(token not in factory_source for token in('lea rcx,boom_class'+str(target['id'])+'\n',
        'lea rdx,boom_layout'+str(target['id'])+'\n','call boom_m'+str(member['method'])+'\n')),
        'Capture factory does not explicitly initialize/allocate/construct original target')
    check('call boom_m'+str(member['method'])+'_body\n'not in core and
        'call boom_m'+str(member['method'])+'\n'in core and 'boom_batch_call_'not in core,
        'Call exact original normal constructor envelope;no body/dispatch substitute')
    check(not re.search(r'^ (?:mov|xchg|and|or|xor|add|sub|inc|dec) (?:QWORD PTR )?\[rbx\+16\]',changed,re.M) and 'mov QWORD PTR [rsp+320],rax' in core,
        'Context pending is not overwritten;returned OOP comes from its live cell')
    return result,dict(verified=True,source_only=True,rule=SOURCE.RULE,
        generated_Class=g['class_file'],actual_SAM_Code_SHA256=hashlib.sha256(code).hexdigest(),
        actual_program=[dict(pc=o['pc'],opcode=o['opcode'])for o in ops],
        original_constructor=member,original_allocation_class=target,
        target_Class_symbol='boom_class'+str(target['id']),target_layout_symbol='boom_layout'+str(target['id']),
        original_normal_constructor_entry='boom_m'+str(member['method']),
        owner_initializer_before_allocation=True,target_initialization_at_factory=False,
        live_OOP_cell=dict(frame_bytes=FRAME_BYTES,stack_offset=LIVE_OOP_CELL,bytes=8,zero_before_calls=True,
            holds_new_reference_across_constructor=True,also_in_constructor_argv0=True,
            returned_from_cell_not_void_constructor_RAX=True,registered_global_root_span=False),
        GC_boundary='Existing nonmoving explicit quiescent heap;active-Frame automatic/concurrent collection not admitted',
        Context_kind_and_pending_propagate_without_pending_clear=True,
        pending_guards=dict(entry_before_depth_and_trace_enter=True,after_owner_ensure=True,after_allocation=True,after_constructor=True),
        allocation_failure_and_constructor_error_return_zero_via_original_Frame_epilogue=True,
        original_normal_Template=SOURCE.S.artifact(TEMPLATE.__file__),
        complete_normal_template_inverse=True,SAM_replacement=dict(offset=left,before=sam,after=changed),
        lowered_core=core,original_template_SHA256=hashlib.sha256(original.encode()).hexdigest(),
        assembly_body_SHA256=hashlib.sha256(result.encode()).hexdigest(),
        original_Java_Code_changed=False,assembled=False,executed=False)
