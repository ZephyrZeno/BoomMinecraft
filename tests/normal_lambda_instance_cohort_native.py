"""Run actual instance SAM COFF with explicit controlled invocation peers.

The original Java entries, Class query and virtual invocation services are
peers. This checks emitted factory/SAM behavior, not original game execution.
"""
from pathlib import Path
import argparse,importlib.util,re,subprocess

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('instance_cohort_preserved_native_test',ROOT/'tests/normal_lambda_public_instance_native.py')
BASE=importlib.util.module_from_spec(spec);spec.loader.exec_module(BASE)
H=BASE.H


def expected_result(plan,bits):
    result=plan['sam_result']
    if result=='V':return 0
    if result=='Z':return bits&1
    if result in ('I','F'):return bits&0xffffffff
    assert result in ('J','D')or re.fullmatch(r'L.+;|\[.+',result)
    return bits


def fixture(imports,records,bindings):
    targets={g['contract']['implementation_member']['method']:len(g['contract']['implementation_arguments'])for g in records}
    labels={bindings[g['contract']['binding_label']]['label']:g['contract']['implementation_member']['method']for g in records}
    ctors={g['object_constructor']['method']for g in records};assert len(ctors)==1;object_ctor=next(iter(ctors))
    producer,inverse=H.project(BASE.I.fixture,[
        ("target=record['contract']['implementation_member']['method'];object_ctor=record['object_constructor']['method']",'# Explicit complete instance cohort bindings.'),
        ("match=re.fullmatch(r'boom_m(\\d+)',name)","match=re.fullmatch(r'boom_m(\\d+)',name) or ({1:labels[name]}if name in labels else None)"),
        ("assert uid in(target,object_ctor)","assert uid in targets or uid==object_ctor"),
        ('if uid==target:','if uid in targets:'),
        ("range(len(record['contract']['implementation_arguments']))","range(targets[uid])"),
        ("code+=' mov rax,QWORD PTR [test_result]\\n'", "code+=f' cmp QWORD PTR [rdx],0\\n jne test_target_live_{name}\\n mov DWORD PTR [r10],4\\n xor eax,eax\\n jmp test_target_record_{name}\\ntest_target_live_{name}:\\n mov rax,QWORD PTR [test_result]\\ntest_target_record_{name}:\\n'"),
        ("'count','fail_event','fail_kind','fail_pending','alloc_index','cleanup_failure','result'","'count','fail_event','fail_kind','fail_pending','alloc_index','cleanup_failure','result','heap_reject'"),
        ("mov eax,1\\n'","mov eax,1\\n sub rax,QWORD PTR [test_heap_reject]\\n'"),
    ],dict(targets=targets,labels=labels,object_ctor=object_ctor))
    return producer(imports,None),inverse


def link_response(command,argv,out):
    path=out/'link.rsp'
    path.write_text('\n'.join(subprocess.list2cmdline([arg])for arg in argv[1:])+'\n',encoding='utf8')
    command([argv[0],'@'+str(path)],'link')


_link="""command([str(TOOL/'link.exe'),'/nologo','/DLL','/NOENTRY','/NODEFAULTLIB','/MACHINE:X64','/OUT:'+str(dllpath),str(obj),str(pin(code['object'])),str(pin(bank['object']))]+['/EXPORT:'+n for n in exports],'link')"""
_edge="""        if p['sam_result']in ('I','J','F','D','V'):
            for bits in (0,1,0x80000000,0xffffffff,0x123456789abcdef0):
                reset();globals_['result'].value=bits;ctx=context()
                good('exact_result_bits_'+hex(bits),invoke(sam,ctx,sam_args)==expected_callee_result(p,bits)and ctx.kind==ctx.pending==0)
"""
run,RUN_INVERSE=H.project(BASE.run,[
    ("def expected_result():return globals_['result'].value&1 if p['sam_result']=='Z'else globals_['result'].value","def expected_result():return expected_callee_result(p,globals_['result'].value)"),
    (_link,"link_response(command,[str(TOOL/'link.exe'),'/nologo','/DLL','/NOENTRY','/NODEFAULTLIB','/MACHINE:X64','/OUT:'+str(dllpath),str(obj),str(pin(code['object'])),str(pin(bank['object']))]+['/EXPORT:'+n for n in exports],out)"),
    ('        # The first effective argument is the original instance receiver.\n',_edge+'        # The first effective argument is the original instance receiver.\n'),
    ('dict(CP=cp,case=name)',"dict(host=p['host']['class_id'],CP=cp,case=name)"),
    ('dict(CP=cp,target=target,recipe=',"dict(host=p['host']['class_id'],CP=cp,target=target,recipe="),
    ("for path in(__file__,I.__file__,H.__file__,TOOL/'ml64.exe',TOOL/'link.exe'):","for path in(__file__,BASE.__file__,I.__file__,H.__file__,TOOL/'ml64.exe',TOOL/'link.exe'):"),
    ('proof=dict(verified=True,cases=cases,cohorts=cohorts,','proof=dict(verified=True,cases=cases,cohorts=cohorts,cohort_run_Source_inverse=RUN_INVERSE,Class_query_and_source_owned_invocations_controlled_peers=True,'),
],dict(fixture=fixture,expected_callee_result=expected_result,link_response=link_response,__file__=__file__,BASE=BASE))
run.__globals__['RUN_INVERSE']=RUN_INVERSE


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('source','compiled','output'):p.add_argument('--'+name,type=Path,required=True)
    run(p.parse_args())
