"""Execute four-input reference projection Code with controlled ASM peers.

The second input is discarded; the third and fourth must both reach the one
two-argument invokeBasic. This is not an original MethodHandle/heap/GC test.
"""
from pathlib import Path
import argparse,importlib.util,json,types
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
P=load('binary_projection_native_previous',ROOT/'tests/derived_lambdaform_reference_projection_native.py')
F=load('binary_projection_native_contract',ROOT/'scripts/derived-reference-lambdaform-source.py')
C=P.C

def peers(imports,slots):
    text,ids,names,inverse=C.peers(imports,slots)
    before=' mov rax,QWORD PTR [rdx+8]\n mov QWORD PTR [test_argument1],rax\n'
    after=before+' mov rax,QWORD PTR [rdx+16]\n mov QWORD PTR [test_argument2],rax\n'
    assert text.count(before)==1;text=text.replace(before,after,1)
    return text,ids,names,dict(parent=inverse,binary_projection_capture=dict(before=before,after=after))

_run,SOURCE_INVERSE=F.H.project(P.run,[
    ('argv=(U64*3)(T.addressof(receiver),ignored,forwarded)',
     'argv=(U64*4)(T.addressof(receiver),0xDEADBEEFDEADBEEF,ignored,forwarded)'),
    ('for dropped,passed,returned in[(ignored,forwarded,result),(0,forwarded,result),(0xABCDEF0123456789,forwarded,result),(ignored,0,result),(ignored,forwarded,0),(forwarded,ignored,forwarded)]:',
     'for dropped,passed,other,returned in[(ignored,forwarded,ignored,result),(0,forwarded,ignored,result),(0xDEADBEEFDEADBEEF,forwarded,ignored,result),(ignored,0,forwarded,result),(ignored,forwarded,0,result),(ignored,forwarded,ignored,0),(forwarded,ignored,forwarded,forwarded),(ignored,0,0,0)]: '),
    ('(U64*3)(T.addressof(receiver),dropped,passed)','(U64*4)(T.addressof(receiver),dropped,passed,other)'),
    ("('poly_count','receiver1','argument1','mode','argc','return_type','caller')]==[1,handle,passed,2,1,4591,cid]",
     "('poly_count','receiver1','argument1','argument2','mode','argc','return_type','caller')]==[1,handle,passed,other,2,2,4591,cid]"),
    ('(U64*3)(0,ignored,forwarded)','(U64*4)(0,0xDEADBEEFDEADBEEF,ignored,forwarded)')
],dict(__file__=__file__,C=types.SimpleNamespace(**dict(C.__dict__,peers=peers))))

def run(args):
    nsref=F.A.artifact(args.namespace);ns=F.N.read(nsref);proof=F.N.read(ns['definition_source']);shape=proof['entry_shape']
    assert shape['parameter_count']==4 and shape['invoke_PCs']==[16]and shape['used_parameter_locals']==[0,2,3]and shape['dropped_parameter_locals']==[1]
    assert [(r['holder'],r['offset'])for r in proof['field_bindings']]==[(4874,32)]
    _run(args)
    path=args.output/'verification.json';value=json.loads(path.read_bytes())
    value.update(fixture_source_inverse=SOURCE_INVERSE,unused_input_is_poison_sentinel=True,both_declared_inputs_forwarded_in_order=True,one_two_argument_invokeBasic=True)
    value['inputs'] += [F.A.artifact(P.__file__),F.A.artifact(C.__file__),F.A.artifact(F.__file__),ns['definition_source']]
    for ref in value['inputs']:F.A.checked(ref)
    path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in('namespace','compiled','output'):p.add_argument('--'+name,type=Path,required=True)
    run(p.parse_args())
