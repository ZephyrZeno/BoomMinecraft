"""Check shared intake gates and the actual MH composition's field domains."""
from pathlib import Path
import argparse,importlib.util,json,types
ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


M=load('reference_typed_prepare_test_API',ROOT/'scripts/generated-reference-typed-prepare.py')
T=load('reference_typed_prepare_test_common',ROOT/'tests/generated_reference_int_prepare.py')


def run(args):
    old,old_run=T.M,T._run;T.M=M;T._run=types.FunctionType(old_run.__code__,dict(old_run.__globals__,M=M,__file__=__file__),old_run.__name__)
    try:T.run(args.output)
    finally:T.M,T._run=old,old_run
    F=M.F;ref=F.A.artifact(args.preparation);prep=F.N.read(ref);ns=F.N.read(prep['namespace']);old=F.N.read(ns['old_namespace']);proof=F.N.read(prep['definition_source']);bindings=F.N.read(prep['original_bindings'])
    assert prep['analyze_exit_code']==0 and prep['analyze_CreateNoWindow']and prep['compiler_gate']['compiler_input_count']==447
    assert M.planned_dimensions(old,len(ns['slots']))==M.dimensions(ns)==prep['candidate_dimensions']and prep['actual_authority_unchanged']
    assert proof['raw_class_name']=='java/lang/invoke/LambdaForm$MH'and proof['entry_result_descriptor']=='V'and proof['signature_domains']==2
    assert proof['original_field_holder']['name']=='java/lang/invoke/BoundMethodHandle$Species_LL'and len(proof['field_bindings'])==2
    normal=F.N.read(bindings['classdata_source']);assert normal['actual_parent']==prep['actual_parent']and normal['original_member']==proof['classdata_member']and len(normal['compiled_original_functions'])==2
    assert F.N.read(bindings['field_bindings'])['rows']==proof['field_bindings']
    file=args.output/'verification.json';value=json.loads(file.read_bytes());value.update(real_MH_preparation=ref,distinct_original_field_and_call_domains_checked=True,no_actual_Class_state_or_Code_installed=True)
    value['inputs'] += [ref,prep['namespace'],prep['definition_source'],prep['original_bindings'],bindings['classdata_source'],bindings['field_bindings'],F.A.artifact(M.__file__),F.A.artifact(T.__file__),F.A.artifact(__file__)]
    for pin in value['inputs']:F.A.checked(pin)
    file.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,proof=F.A.artifact(file))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--preparation',type=Path,required=True);parser.add_argument('--output',type=Path,required=True);run(parser.parse_args())
