"""Lower actual zero-capture initializer SAM Class programs to normal x64 ASM.

The operand stack occupies private frame cells, separate from argv, trace,
result and cast scratch. Calls use selected original Java envelopes. Instance
calls require original non-overridability, never an incomplete receiver table.
The complete old ctor/factory/layout complement is retained and all Context
kind/pending guards are explicit. Automatic/concurrent active-frame GC is not
admitted by this existing runtime profile; graph admission remains separate.
"""
import hashlib
import importlib.util
from pathlib import Path
import re

ROOT=Path(__file__).resolve().parents[1]


def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


R=load('initializer_assembly_actual_Class','normal-lambda-initializer-runtime-source.py')
F=R.F
T=load('initializer_assembly_normal_template','normal-lambda-assembly.py')
PC=load('initializer_assembly_original_PC','normal-lambda-instance-assembly.py').pc_source
check=F.require
STACK_BASE=192
STACK_CELLS=8


def function(text,name):
    begin=name+' PROC FRAME\n';end=name+' ENDP\n'
    check(text.count(begin)==text.count(end)==1,'Unique normal method '+name)
    left=text.index(begin);right=text.index(end,left)+len(end);return left,right,text[left:right]


def lower(g,sources,raw,code):
    plan=g['contract'];mid=next(m['id']for m in g['methods']if m['name']==plan['sam_name'])
    loader=plan['host']['origin']['loader'];depth=0;maximum=0;parts=[];calls=[];program=[]
    def cell(index):
        check(0<=index<STACK_CELLS,'Actual operand stack exceeds separate private frame cells')
        return 'QWORD PTR [rsp+'+str(STACK_BASE+8*index)+']'
    def guards():return f' cmp DWORD PTR [rbx],0\n jne lambda_m{mid}_throw\n cmp QWORD PTR [rbx+16],0\n jne lambda_m{mid}_throw\n'
    def owner(name):
        cls=sources.lookup(loader,name);check(cls is not None and not cls['origin'].get('generated'),'Actual original declaring Class required');return cls
    def ensure(cid):return f' lea rcx,boom_class{cid}\n mov rdx,rbx\n call boom_class_ensure32\n'+guards()
    for op in F.C.I.stream(code):
        opcode=op['opcode'];pc=op['pc'];text=PC(mid,pc);before=depth
        if opcode==25:
            index=op['operand']['Local'];check(1<=index<=len(plan['sam_arguments']),'Only actual SAM parameter loads admitted')
            text+=f' mov rax,QWORD PTR [r12+{index*8}]\n mov {cell(depth)},rax\n';depth+=1
        elif opcode==89:
            check(depth>0,'Actual dup requires an operand');text+=f' mov rax,{cell(depth-1)}\n mov {cell(depth)},rax\n';depth+=1
        elif opcode==187:
            cls=owner(raw.class_name(op['operand']['Constant']));check(not cls['access']&(0x200|0x400|0x2000|0x4000|0x8000),'Actual concrete allocation Class required')
            text+=ensure(cls['id'])+f''' mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,boom_layout{cls['id']}
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz lambda_m{mid}_throw
'''+guards()+f' mov {cell(depth)},rax\n';depth+=1
        elif opcode==192:
            check(depth>0,'Actual cast requires an operand');name=raw.class_name(op['operand']['Constant']);descriptor=name if name.startswith('[')else'L'+name+';'
            target=sources.ty(loader,descriptor)['id'];label=f'lambda_initializer_owned_{mid}_{pc}'
            text+=f''' mov rax,{cell(depth-1)}
 test rax,rax
 jz {label}
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rax
 call boom_heap_contains
 test eax,eax
 jz lambda_m{mid}_bad
{label}:
 mov rcx,{cell(depth-1)}
 lea rdx,boom_runtime_type_map
 lea r8,boom_t{target}
 mov r9,rbx
 call boom_runtime_cast
'''+guards()+f' mov {cell(depth-1)},rax\n'
        elif opcode in (182,183,184):
            member=raw.member(op['operand']['Constant']);cls=owner(member['owner']);target=F.C.source_member(sources,cls,member['name'],member['descriptor'])
            args,result=F.C.P.signature(member['descriptor']);argc=len(args)+int(opcode!=184)
            check(not member['interface']and target['code_sha256']and not target['access']&(0x100|0x400),'Concrete original Java invocation required')
            check(bool(target['access']&8)==(opcode==184)and argc<=16 and depth>=argc,'Actual Java invocation shape required')
            check(opcode!=183 or member['name']=='<init>'and result=='V','Only exact original constructor invokespecial admitted')
            if opcode==182:
                check(target['access']&2 or target['access']&16 or cls['access']&16,'Instance invocation requires original private/final non-overridability')
                text+=f' cmp {cell(depth-argc)},0\n je lambda_m{mid}_null\n'
            if opcode==184:text+=ensure(cls['id'])
            for i in range(argc):text+=f' mov rax,{cell(depth-argc+i)}\n mov QWORD PTR [rsp+{64+8*i}],rax\n'
            text+=f' mov rcx,rbx\n lea rdx,[rsp+64]\n call boom_m{target["method"]}\n'+guards();depth-=argc
            if result!='V':
                if result=='B':text+=' movsx rax,al\n'
                elif result=='S':text+=' movsx rax,ax\n'
                elif result=='C':text+=' movzx eax,ax\n'
                elif result in ('I','Z'):text+=' movsxd rax,eax\n'
                check(F.C.reference(result)or result in ('B','S','C','I','Z'),'Only actual reference/int-width result admitted')
                text+=f' mov {cell(depth)},rax\n';depth+=1
            calls.append(dict(PC=pc,opcode=opcode,original_member=target,
                direct_normal_envelope=True,non_overridable_original_instance=opcode==182,
                declaring_owner_initialized=opcode==184,original_Java_Code_changed=False))
        elif opcode==176:
            check(depth==1 and F.C.reference(plan['sam_result']),'Actual reference return requires exactly one operand')
            text+=f' mov rax,{cell(0)}\n mov QWORD PTR [rsp+320],rax\n';depth=0
        else:check(False,'Unsupported actual initializer SAM opcode '+str(opcode))
        maximum=max(maximum,depth);program.append(dict(PC=pc,opcode=opcode,stack_before=before,stack_after=depth));parts.append(text)
    check(program and program[-1]['opcode']==176 and depth==0,'Complete actual SAM program ends in reference return')
    return ''.join(parts),dict(actual_program=program,maximum_operand_stack_cells=maximum,original_calls=calls,
        operand_stack=dict(base=STACK_BASE,cells=STACK_CELLS,argv_separate=True,trace_result_and_cast_scratch_separate=True),
        Context_kind_and_pending_propagate=True,all_actual_instruction_PCs_preserved=True)


def body(g,sources):
    plan=g['contract'];F.verify_contract(sources,plan)
    check(not plan['captures']and g['layout']==dict(abi=2,payload_bytes=0,reference_prefix=0,fields=[]),'Separate zero-capture closure layout required')
    blob=Path(g['class_file']['path']).read_bytes();R.normal_record(g,blob,g['type_id'],g['methods'][0]['id'],0)
    R.semantics(blob,plan,g);raw=F.C.I.Source(blob);method=next(m for m in raw.methods if(m['name'],m['descriptor'])==(plan['sam_name'],plan['sam_descriptor']))
    code=raw.code(method)['bytes'];mid=next(m['id']for m in g['methods']if m['name']==plan['sam_name'])
    core,proof=lower(g,sources,raw,code);original=T.body(g,sources)
    left,right,sam=function(original,'boom_m'+str(mid)+'_body')
    receiver=f' test rax,rax\n jz lambda_m{mid}_throw\n';epilogue=f' jmp lambda_m{mid}_done\nlambda_m{mid}_bad:\n'
    check(sam.count(receiver)==sam.count(epilogue)==1,'Exact normal receiver/epilogue seams')
    begin=sam.index(receiver)+len(receiver);end=sam.index(epilogue)
    replacement=sam[:begin]+core+sam[end:];changed=original[:left]+replacement+original[right:]
    check(changed.replace(replacement,sam,1)==original,'Complete old template/complement inverse')
    helper_guard=re.compile(r' call (?:boom_trace_enter\n test eax,eax\n jnz|boom_object_(?:new|check)\n test rax,rax\n jz) (lambda_m\d+_throw)\n(?! cmp DWORD PTR \[rbx\],0\n)')
    helper_edits=[]
    def helper_context(match):
        after=match[0]+' cmp DWORD PTR [rbx],0\n jne '+match[1]+'\n cmp QWORD PTR [rbx+16],0\n jne '+match[1]+'\n'
        helper_edits.append(dict(offset=match.start(),before=match[0],after=after));return after
    with_helpers=helper_guard.sub(helper_context,changed);restored=with_helpers;delta=0;helper_inverse=[]
    for edit in helper_edits:
        helper_inverse.append(dict(edit,changed_offset=edit['offset']+delta));delta+=len(edit['after'])-len(edit['before'])
    for edit in reversed(helper_inverse):
        at=edit['changed_offset'];check(restored[at:at+len(edit['after'])]==edit['after'],'Exact helper Context guard inverse')
        restored=restored[:at]+edit['before']+restored[at+len(edit['after']):]
    check(restored==changed and not helper_guard.search(with_helpers),'Every result-bearing Context helper has explicit kind and pending guards')
    guard=re.compile(r' cmp DWORD PTR \[rbx\],0\n jne (\w+)\n(?! cmp QWORD PTR \[rbx\+16\],0\n)')
    edits=[]
    def pending(match):
        after=match[0]+' cmp QWORD PTR [rbx+16],0\n jne '+match[1]+'\n'
        edits.append(dict(offset=match.start(),before=match[0],after=after));return after
    guarded=guard.sub(pending,with_helpers);restored=guarded;delta=0;inverse=[]
    for edit in edits:inverse.append(dict(edit,changed_offset=edit['offset']+delta));delta+=len(edit['after'])-len(edit['before'])
    for edit in reversed(inverse):
        at=edit['changed_offset'];check(restored[at:at+len(edit['after'])]==edit['after'],'Exact pending guard inverse')
        restored=restored[:at]+edit['before']+restored[at+len(edit['after']):]
    check(restored==with_helpers and not guard.search(guarded),'All admitted kind guards have matching pending guards')
    check(not re.search(r'^ (?:mov|xchg|and|or|xor|add|sub|inc|dec) (?:QWORD PTR )?\[rbx\+16\]',guarded,re.M),'Never clear or overwrite pending Throwable')
    return guarded,dict(verified=True,source_only=True,rule=plan['rule'],generated_Class=g['class_file'],
        actual_SAM_Code_SHA256=hashlib.sha256(code).hexdigest(),**proof,
        complete_old_template_inverse=True,SAM_replacement=dict(offset=left,before=sam,after=replacement),
        result_bearing_helper_Context_guard_edits=helper_inverse,pending_guard_edits=inverse,
        original_template_SHA256=hashlib.sha256(original.encode()).hexdigest(),assembly_SHA256=hashlib.sha256(guarded.encode()).hexdigest(),
        GC_boundary='Existing nonmoving explicit quiescent heap;active-Frame automatic/concurrent collection not admitted',
        assembled=False,executed=False,full_game_ready=False)
