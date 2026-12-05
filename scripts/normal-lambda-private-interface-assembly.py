"""Lower original private-interface Lambda Class programs to x64 assembly.

The unchanged normal closure template supplies layout/ctor/factory/trace ABI.
The SAM uses a separate16-cell operand stack; argv, cast/cleanup scratch and
trace never alias it. Private REF9 selects the original normal Java envelope.
Every Context-bearing helper propagates kind and pending, preserving the first
failure over trace cleanup. This producer returns Source, not graph acceptance.
"""
import hashlib
import importlib.util
from pathlib import Path
import re

ROOT=Path(__file__).resolve().parents[1]


def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


F=load('private_interface_assembly_source','normal-lambda-private-interface-source.py')
V=load('private_interface_assembly_Class_reader','verify-normal-lambda-shared-cp-source.py')
T=load('private_interface_normal_template','normal-lambda-private-own-assembly.py')
Q=load('private_interface_first_failure_cleanup','normal-lambda-ref-z-static-assembly.py')
check=F.require
FRAME_BYTES=480
STACK_BASE=352
STACK_CELLS=16


def lower(g,sources,raw,code):
    p=g['contract'];mid=g['methods'][2]['id'];stack=[];parts=[];program=[];maximum=0;calls=[]
    fields={f['name']:f for f in g['layout']['fields']}
    def cell(index):
        check(0<=index<STACK_CELLS,'Private operand stack exceeds16 separate cells')
        return f'QWORD PTR [rsp+{STACK_BASE+8*index}]'
    def guards():return f' cmp DWORD PTR [rbx],0\n jne lambda_m{mid}_throw\n cmp QWORD PTR [rbx+16],0\n jne lambda_m{mid}_throw\n'
    for op in F.C.I.stream(code):
        pc,opcode=op['pc'],op['opcode'];before=len(stack);text=T.pc_source(mid,pc)
        if opcode in(25,42):
            index=0 if opcode==42 else op['operand']['Local']
            check(0<=index<=len(p['sam_arguments']),'Actual reference local within SAM argv')
            text+=(' mov rax,r14\n'if index==0 else f' mov rax,QWORD PTR [r12+{8*index}]\n')+f' mov {cell(len(stack))},rax\n'
            stack.append('<closure>'if index==0 else p['sam_arguments'][index-1])
        elif opcode==180:
            member=raw.member(op['operand']['Constant']);field=fields.get(member['name'])
            check(stack and stack[-1]=='<closure>'and member['owner']==p['generated_name']and field is not None and field['descriptor']==member['descriptor'],
                'Actual getfield must read its checked closure and declared reference capture')
            text+=f' mov rax,{cell(len(stack)-1)}\n mov rax,QWORD PTR [rax+{field["offset"]}]\n mov {cell(len(stack)-1)},rax\n';stack[-1]=field['descriptor']
        elif opcode==192:
            check(stack and F.C.reference(stack[-1]),'Actual checkcast requires a reference operand')
            name=raw.class_name(op['operand']['Constant']);desc=name if name.startswith('[')else'L'+name+';'
            target=sources.ty(p['host']['origin']['loader'],desc)['id'];label=f'lambda_private_cast_{mid}_{pc}'
            text+=f''' mov rax,{cell(len(stack)-1)}
 test rax,rax
 jz {label}
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rax
 call boom_heap_contains
 test eax,eax
 jz lambda_m{mid}_bad
{label}:
 mov rcx,{cell(len(stack)-1)}
 lea rdx,boom_runtime_type_map
 lea r8,boom_t{target}
 mov r9,rbx
 call boom_runtime_cast
'''+guards()+f' mov {cell(len(stack)-1)},rax\n';stack[-1]=desc
        elif opcode==185:
            operand=op['operand']['Interface'];member=raw.member(operand['constant']);target=p['implementation_member']
            check(member=={k:p['implementation'][k]for k in('owner','name','descriptor','interface')},'Actual private InterfaceMethodref differs')
            args,result=F.C.P.signature(member['descriptor']);argc=1+len(args)
            check(operand['count']==argc and argc<=16 and len(stack)==argc,'Exact reference invokeinterface count and operand stack required')
            check(all(F.C.reference(t)for t in stack),'Private invocation receiver/arguments must be references')
            for i in range(argc):text+=f' mov rax,{cell(i)}\n mov QWORD PTR [rsp+{64+8*i}],rax\n'
            text+=f' cmp QWORD PTR [rsp+64],0\n je lambda_m{mid}_null\n mov rcx,rbx\n lea rdx,[rsp+64]\n call boom_m{target["method"]}\n'+guards()
            stack=[]
            if result!='V':text+=f' mov {cell(0)},rax\n';stack.append(result)
            calls.append(dict(PC=pc,opcode=185,original_member=target,private_non_overridable=True,normal_Java_envelope=True,owner_initialization=False))
        elif opcode in(87,88):
            check(len(stack)==1 and(opcode==88)==(stack[-1]in('J','D')),'Actual result discard has the original category');stack.pop()
        elif opcode in(172,173,174,175,176,177):
            expected=176 if F.C.reference(p['sam_result'])else{'V':177,'J':173,'F':174,'D':175}.get(p['sam_result'],172)
            check(opcode==expected and len(stack)==int(opcode!=177),'Actual return opcode/stack differs')
            if stack:text+=f' mov rax,{cell(0)}\n mov QWORD PTR [rsp+320],rax\n';stack=[]
        else:check(False,'Unsupported actual private-interface SAM opcode '+str(opcode))
        maximum=max(maximum,len(stack));program.append(dict(PC=pc,opcode=opcode,stack_before=before,stack_after=len(stack)));parts.append(text)
    check(program and program[-1]['opcode']in(172,173,174,175,176,177)and not stack and len(calls)==1,'Complete actual private-interface SAM program required')
    return ''.join(parts),dict(actual_program=program,maximum_operand_stack_cells=maximum,original_calls=calls)


def body(g,sources):
    p=g['contract'];F.verify_contract(sources,p);blob=Path(g['class_file']['path']).read_bytes()
    check(len(blob)==g['class_file']['digest']['size']and hashlib.sha256(blob).hexdigest()==g['class_file']['digest']['sha256'],'Actual generated Class changed')
    V.semantics(blob,p,g);fields=g['layout']['fields'];check(g['layout']==dict(abi=2,payload_bytes=8*len(fields),reference_prefix=len(fields),fields=fields),
        'All captures must occupy the exact reference prefix')
    check([f['descriptor']for f in fields]==p['captures']and all(f['offset']==8*i and f['index']==i and f['storage_bytes']==8 and f['reference']for i,f in enumerate(fields)),
        'Capture fields must retain declaration order and exact eight-byte slots')
    check(len(fields)<=15 and len(p['implementation_arguments'])<=16,'Factory/SAM argv must end before cleanup scratch192')
    raw=F.C.I.Source(blob);sam=raw.methods[2];code=raw.code(sam)['bytes'];mid=g['methods'][2]['id']
    core,proof=lower(g,sources,raw,code);original=T._private_template(g,sources);text=original;edits=[]
    def replace(before,after,role):
        nonlocal text
        check(text.count(before)==1,'Unique normal closure seam '+role);at=text.index(before)
        edits.append(dict(offset=at,before=before,after=after,role=role));text=text[:at]+after+text[at+len(before):]
    start=f'boom_m{mid}_body PROC FRAME\n';end=f'boom_m{mid}_body ENDP\n';left=text.index(start);right=text.index(end,left)+len(end);old_sam=text[left:right]
    receiver=f' test rax,rax\n jz lambda_m{mid}_throw\n';finish=f' jmp lambda_m{mid}_done\nlambda_m{mid}_bad:\n'
    check(old_sam.count(receiver)==old_sam.count(finish)==1,'Exact normal checked closure and return seams')
    begin=old_sam.index(receiver)+len(receiver);stop=old_sam.index(finish)
    replace(old_sam,old_sam[:begin]+core+old_sam[stop:],'actual_SAM_operand_program')
    for method in g['methods']:
        uid=method['id'];a=text.index(f'boom_m{uid}_body PROC FRAME\n');b=text.index(f'boom_m{uid}_body ENDP\n',a)+len(f'boom_m{uid}_body ENDP\n');before=text[a:b]
        after=before.replace(' sub rsp,352\n',' sub rsp,480\n').replace(' .allocstack 352\n',' .allocstack 480\n').replace(' add rsp,352\n',' add rsp,480\n')
        check(before.count(' sub rsp,352\n')==before.count(' add rsp,352\n')==1,'Normal method Frame shape')
        cleanup=f''' lea rcx,boom_trace_pool
 lea rdx,[rsp+256]
 mov r8,rbx
 call boom_trace_leave
 dec DWORD PTR [rbx+12]
 jmp lambda_m{uid}_exit
'''
        check(after.count(cleanup)==1,'Normal trace cleanup seam');after=after.replace(cleanup,Q._cleanup(method),1)
        replace(before,after,'separate_operand_Frame_and_first_failure_'+str(uid))
    init='boom_lambda_initialize'+str(g['type_id'])
    replace(' mov rbx,rcx\n lea rcx,boom_class',f' mov rbx,rcx\n test rbx,rbx\n jz {init}_null\n cmp DWORD PTR [rbx],0\n jne {init}_done\n cmp QWORD PTR [rbx+16],0\n jne {init}_done\n lea rcx,boom_class','initializer_incoming_Context')
    replace(f'{init}_done:\n mov eax,DWORD PTR [rbx]\n add rsp,32\n pop rbx\n ret\n',
        f'{init}_done:\n mov eax,DWORD PTR [rbx]\n test eax,eax\n jnz {init}_return\n cmp QWORD PTR [rbx+16],0\n setne al\n jmp {init}_return\n{init}_null:\n mov eax,1\n{init}_return:\n add rsp,32\n pop rbx\n ret\n','initializer_pending_result')
    # Add Context checks immediately after every helper which accepts Context32.
    current=None;lines=[];context_calls=[]
    for line in text.splitlines(keepends=True):
        match=re.fullmatch(r'(boom_\w+) PROC(?: PRIVATE)? FRAME\n',line)
        if match:current=match[1]
        lines.append(line)
        call=re.fullmatch(r' call (boom_(?:trace_enter|class_ensure32|object_new|object_check|runtime_cast|m\d+))\n',line)
        if call:
            target=init+'_done'if current==init else'lambda_m'+re.fullmatch(r'boom_m(\d+)_body',current)[1]+'_throw'
            lines.append(f' cmp DWORD PTR [rbx],0\n jne {target}\n cmp QWORD PTR [rbx+16],0\n jne {target}\n');context_calls.append(dict(procedure=current,callee=call[1],target=target))
    guarded=''.join(lines)
    # All remaining incoming kind guards also reject an existing pending Throwable.
    incoming=re.compile(r' cmp DWORD PTR \[rbx\],0\n jne (lambda_m\d+_exit)\n(?! cmp QWORD PTR \[rbx\+16\],0\n)')
    guarded=incoming.sub(lambda m:m[0]+' cmp QWORD PTR [rbx+16],0\n jne '+m[1]+'\n',guarded)
    restored=text
    for edit in reversed(edits):
        at=edit['offset'];check(restored[at:at+len(edit['after'])]==edit['after'],'Complete normal closure inverse position')
        restored=restored[:at]+edit['before']+restored[at+len(edit['after']):]
    check(restored==original,'Complete normal closure template inverse')
    check('boom_batch_virtual_invoke'not in guarded,'Private target cannot select receiver overrides')
    return guarded,dict(verified=True,source_only=True,rule=p['rule'],generated_Class=g['class_file'],**proof,
        actual_SAM_Code_SHA256=hashlib.sha256(code).hexdigest(),frame_bytes=FRAME_BYTES,
        operand_stack=dict(base=STACK_BASE,cells=STACK_CELLS,argv_separate=True,trace_cast_and_cleanup_separate=True),
        target_original_normal_entry='boom_m'+str(p['implementation_member']['method']),
        private_REF9_preserved=True,virtual_override_selection_required=False,owner_initialization_at_SAM=False,
        first_failure_preserved_over_trace_cleanup=True,Context_kind_and_pending_guarded_calls=context_calls,
        template_edits=edits,complete_normal_template_inverse=True,assembly_SHA256=hashlib.sha256(guarded.encode()).hexdigest(),
        GC_boundary='Existing explicit quiescent heap; automatic or concurrent active-Frame collection not admitted',
        assembled=False,executed=False,full_game_ready=False)
