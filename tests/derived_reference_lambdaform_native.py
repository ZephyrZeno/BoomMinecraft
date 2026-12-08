"""Execute the new three-input/two-call Code with controlled ASM services.

The unused second declared input is a poison sentinel. The third input must
reach the first call and its result must reach the second. This is not an
original MethodHandle, managed-heap, GC, or full-game test.
"""
from pathlib import Path
import argparse,importlib.util,json
ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m

T=load('reference_native_previous_tests',ROOT/'tests/derived_lambdaform_reference_composition_native.py')
F=load('reference_native_contract',ROOT/'scripts/derived-reference-lambdaform-source.py')
_run,SOURCE_INVERSE=F.H.project(T.run,[
    ('argv=(U64*2)(T.addressof(receiver),argument)','argv=(U64*3)(T.addressof(receiver),0xDEADBEEFDEADBEEF,argument)'),
    ('(U64*2)(0,argument)','(U64*3)(0,0xDEADBEEFDEADBEEF,argument)')],dict(__file__=__file__))

def run(args):
    ns=F.N.read(F.A.artifact(args.namespace));proof=F.N.read(ns['definition_source']);shape=proof['entry_shape']
    assert shape['parameter_count']==3 and shape['invoke_PCs']==[15,33]and shape['used_parameter_locals']==[0,2]and shape['dropped_parameter_locals']==[1]
    assert [(r['holder'],r['offset'])for r in proof['field_bindings']]==[(4876,40),(4876,32)]
    _run(args)
    path=args.output/'verification.json';value=json.loads(path.read_bytes())
    value.update(fixture_source_inverse=SOURCE_INVERSE,unused_input_is_poison_sentinel=True,third_input_forwarded_to_first_call=True,intermediate_reference_forwarded_to_second_call=True)
    value['inputs'] += [F.A.artifact(T.__file__),F.A.artifact(F.__file__),ns['definition_source']]
    for ref in value['inputs']:F.A.checked(ref)
    path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in('namespace','compiled','output'):p.add_argument('--'+name,type=Path,required=True)
    run(p.parse_args())
