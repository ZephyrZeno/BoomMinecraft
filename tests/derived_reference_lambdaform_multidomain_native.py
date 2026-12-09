"""Execute complete multidomain ASM with controlled peers, not original MH/GC."""
from pathlib import Path
import argparse,importlib.util,json
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
C=load('multidomain_native_composition_suite',ROOT/'tests/derived_lambdaform_reference_composition_native.py')
F=load('multidomain_native_contract',ROOT/'scripts/derived-reference-lambdaform-multidomain-source.py')
def peers(imports,slots):
    text,ids,names,inverse=C.peers(imports,slots);extra=['argument3','argc1','argc2','mode1','mode2','caller1','caller2'];before='.data\n';after=before+''.join(f'PUBLIC test_{n}\ntest_{n} QWORD 0\n'for n in extra)
    assert text.count(before)==1;text=text.replace(before,after,1)
    edits=[]
    for stage,before in[(1,' mov QWORD PTR [test_argument1],rax\n'),(2,' mov QWORD PTR [test_argument2],rax\n')]:
        after=before+(' mov rax,QWORD PTR [rdx+16]\n mov QWORD PTR [test_argument3],rax\n'if stage==2 else'')+f' mov eax,DWORD PTR [r8+12]\n mov QWORD PTR [test_mode{stage}],rax\n mov eax,DWORD PTR [r8+16]\n mov QWORD PTR [test_argc{stage}],rax\n mov eax,DWORD PTR [r8+24]\n mov QWORD PTR [test_caller{stage}],rax\n'
        assert text.count(before)==1;text=text.replace(before,after,1);edits.append(dict(before=before,after=after))
    return text,ids,names+extra,dict(parent=inverse,multidomain_capture=edits,extra_controls=extra)
_run,SOURCE_INVERSE=F.H.project(C.run,[
    ('argv=(U64*2)(T.addressof(receiver),argument)','argv=(U64*4)(T.addressof(receiver),0xDEADBEEFDEADBEEF,argument,data)'),
    ('for mid,final in((intermediate,result),(0,result),(intermediate,0),(argument,argument)):',
     'for passed,mid,final,extra,dropped in((argument,intermediate,result,data,0xDEADBEEFDEADBEEF),(argument,0,result,data,0),(argument,intermediate,0,data,argument),(argument,argument,argument,data,0xDEADBEEFDEADBEEF),(0,intermediate,result,data,0),(argument,intermediate,result,0,0),(data,intermediate,result,argument,0),(0,0,0,0,0)):'),
    ('actual=call(name,ctx)\n                good','actual=call(name,ctx,(U64*4)(T.addressof(receiver),dropped,passed,extra))\n                good'),
    ("('poly_count','receiver1','argument1','receiver2','argument2','mode','argc','return_type','caller')]==[2,first,argument,second,mid,2,1,4591,cid]",
     "('poly_count','receiver1','argument1','receiver2','argument2','argument3','mode1','argc1','caller1','mode2','argc2','caller2','return_type')]==[2,first,passed,second,mid,extra,2,1,cid,2,2,cid,4591]"),
    ('(U64*2)(0,argument)','(U64*4)(0,0xDEADBEEFDEADBEEF,argument,data)')
],dict(peers=peers,__file__=__file__))
def run(args):
    ns=F.N.read(F.A.artifact(args.namespace));proof=F.N.read(ns['definition_source']);shape=proof['entry_shape']
    assert shape['parameter_count']==4 and shape['invoke_PCs']==[17,36]and shape['dropped_parameter_locals']==[1]
    assert [(r['holder'],r['offset'])for r in proof['field_bindings']]==[(4876,40),(4876,32)]
    _run(args);path=args.output/'verification.json';value=json.loads(path.read_bytes());value.update(multidomain_fixture_inverse=SOURCE_INVERSE,first_argument_count=1,second_argument_count=2,both_callers_checked=True,intermediate_reference_and_second_input_checked=True,unused_parameter_poisoned=True)
    value['inputs'] += [F.A.artifact(C.__file__),F.A.artifact(F.__file__),ns['definition_source']]
    for ref in value['inputs']:F.A.checked(ref)
    path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8')
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in('namespace','compiled','output'):p.add_argument('--'+name,type=Path,required=True)
    run(p.parse_args())
