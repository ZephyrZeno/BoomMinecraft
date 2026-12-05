"""Lower actual constructor/unboxing bytecodes with separate value64 operands."""
import importlib.util
from pathlib import Path
import types

ROOT=Path(__file__).resolve().parents[1]
def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value

R=load('unboxing_assembly_semantics','normal-lambda-unboxing-constructor-runtime-source.py')
F=R.F
P=load('unboxing_assembly_Frame_template','normal-lambda-private-interface-assembly.py')
OLD=load('unboxing_assembly_old_initializer','normal-lambda-initializer-assembly.py')
check=F.require


def lower(g,sources,raw,code):
    plan=g['contract'];mid=g['methods'][2]['id'];stack=[];maximum=0;parts=[];program=[];calls=[];loader=plan['host']['origin']['loader']
    unbox={a['unbox']['method']:a['unbox']for a in plan['constructor_adapters']if a['unbox']is not None}
    def cell(i):
        check(0<=i<16,'Constructor operand stack exceeds16 cells');return f'QWORD PTR [rsp+{352+8*i}]'
    def guards():return f' cmp DWORD PTR [rbx],0\n jne lambda_m{mid}_throw\n cmp QWORD PTR [rbx+16],0\n jne lambda_m{mid}_throw\n'
    for op in F.C.I.stream(code):
        pc,opcode=op['pc'],op['opcode'];before=len(stack);text=P.T.pc_source(mid,pc)
        if opcode==187:
            cls=sources.lookup(loader,raw.class_name(op['operand']['Constant']));check(cls['id']==plan['implementation_member']['class_id'],'Actual allocated declaring Class differs')
            text+=f''' lea rcx,boom_class{cls['id']}
 mov rdx,rbx
 call boom_class_ensure32
'''+guards()+f''' mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,boom_layout{cls['id']}
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz lambda_m{mid}_throw
'''+guards()+f' mov {cell(len(stack))},rax\n';stack.append('L'+cls['name']+';')
        elif opcode==89:
            check(stack,'Actual dup needs an operand');text+=f' mov rax,{cell(len(stack)-1)}\n mov {cell(len(stack))},rax\n';stack.append(stack[-1])
        elif opcode==25:
            i=op['operand']['Local'];check(1<=i<=len(plan['sam_arguments']),'Actual reference SAM local required')
            text+=f' mov rax,QWORD PTR [r12+{8*i}]\n mov {cell(len(stack))},rax\n';stack.append(plan['sam_arguments'][i-1])
        elif opcode==192:
            check(stack and F.C.reference(stack[-1]),'Actual cast requires a reference')
            name=raw.class_name(op['operand']['Constant']);desc=name if name.startswith('[')else'L'+name+';';target=sources.ty(loader,desc)['id'];label=f'lambda_constructor_owned_{mid}_{pc}'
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
        elif opcode in(182,183):
            member=raw.member(op['operand']['Constant']);cls=sources.lookup(loader,member['owner']);target=F.C.source_member(sources,cls,member['name'],member['descriptor'])
            args,result=F.C.P.signature(member['descriptor']);argc=1+len(args);check(argc<=16 and len(stack)>=argc,'Actual normal invocation argv bound')
            if opcode==182:
                check(target['method']in unbox and unbox[target['method']]==target and not args and cls['access']&0x10,'Only original final-wrapper unboxing invocation admitted')
                text+=f' cmp {cell(len(stack)-argc)},0\n je lambda_m{mid}_null\n'
            else:check(target==plan['implementation_member']and member['name']=='<init>'and result=='V','Only original target constructor invokespecial admitted')
            for i in range(argc):text+=f' mov rax,{cell(len(stack)-argc+i)}\n mov QWORD PTR [rsp+{64+8*i}],rax\n'
            text+=f' mov rcx,rbx\n lea rdx,[rsp+64]\n call boom_m{target["method"]}\n'+guards();stack=stack[:-argc]
            if result!='V':
                if result=='B':text+=' movsx rax,al\n'
                elif result=='S':text+=' movsx rax,ax\n'
                elif result=='C':text+=' movzx eax,ax\n'
                elif result=='I':text+=' movsxd rax,eax\n'
                elif result in('Z','F'):text+=' mov eax,eax\n'
                check(result in F.WRAPPERS,'Only exact original primitive unboxing result allowed')
                text+=f' mov {cell(len(stack))},rax\n';stack.append(result)
            calls.append(dict(PC=pc,opcode=opcode,original_member=target,normal_Java_envelope=True,unboxing=opcode==182,primitive_widening=False))
        elif opcode==176:
            check(len(stack)==1 and F.C.reference(stack[-1]),'Actual allocated object return required')
            text+=f' mov rax,{cell(0)}\n mov QWORD PTR [rsp+320],rax\n';stack=[]
        else:check(False,'Unsupported actual constructor SAM opcode '+str(opcode))
        maximum=max(maximum,len(stack));program.append(dict(PC=pc,opcode=opcode,stack_before=before,stack_after=len(stack)));parts.append(text)
    check(program and program[-1]['opcode']==176 and not stack,'Complete actual constructor SAM required')
    return ''.join(parts),dict(actual_program=program,maximum_operand_stack_cells=maximum,original_calls=calls,allocated_object_return_preserved=True)


_body,FRAME_SOURCE_INVERSE=F.BASE.project(P.body,[
    ('private_REF9_preserved=True','constructor_REF8_and_exact_unboxing_preserved=True'),
    ('owner_initialization_at_SAM=False','allocated_constructor_owner_initialized=True')],
    dict(F=F,V=types.SimpleNamespace(semantics=R.semantics),lower=lower))


def body(record,sources):
    if record['contract']['rule']!=F.RULE:return OLD.body(record,sources)
    return _body(record,sources)
