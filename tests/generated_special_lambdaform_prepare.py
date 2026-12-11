"""Replay shared intake gates and check the real special preparation receipt."""
from pathlib import Path
import argparse,importlib.util,json,types
ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


M=load('special_prepare_tests_API',ROOT/'scripts/generated-special-lambdaform-prepare.py')
T=load('special_prepare_existing_tests',ROOT/'tests/generated_reference_int_prepare.py')
common=types.SimpleNamespace(**dict(M.Q.__dict__,__file__=M.__file__,F=M.F))


def run(args):
    # Exercise exactly the unchanged shared admission functions, rather than
    # making a second capacity/PE/observation implementation for this family.
    old,old_run=T.M,T._run;T.M=common
    T._run=types.FunctionType(old_run.__code__,dict(old_run.__globals__,M=common,__file__=__file__),old_run.__name__)
    try:T.run(args.output)
    finally:T.M,T._run=old,old_run
    F=M.F;prep_ref=F.A.artifact(args.preparation);prep=F.N.read(prep_ref);ns=F.N.read(prep['namespace']);old=F.N.read(ns['old_namespace']);proof=F.N.read(prep['definition_source']);originals=F.N.read(prep['original_bindings'])
    assert prep['analyze_exit_code']==0 and prep['analyze_CreateNoWindow']and prep['compiler_gate']['compiler_input_count']==447
    assert M.Q.planned_dimensions(old,len(ns['slots']))==M.Q.dimensions(ns)==prep['candidate_dimensions']and prep['actual_authority_unchanged']
    assert set(originals['normal_sources'])=={'internal_member','classdata_member'}
    for key,ref in originals['normal_sources'].items():
        normal=F.N.read(ref);assert normal['actual_parent']==prep['actual_parent']and normal['original_member']==proof[key]and len(normal['compiled_original_functions'])==2
    before,after=F.N.read(prep['old_BSPC']),F.N.read(prep['new_BSPC']);a,b=F.A.checked(before['type_sort_table']).read_bytes(),F.A.checked(after['type_sort_table']).read_bytes()
    assert b==a+b'\1'*len(ns['slots'])and before['canonical_type_ids']==after['canonical_type_ids']and M.B.pool_assembly(after,b)==F.A.checked(prep['new_BSPC_assembly']).read_text('utf8')
    target=args.output/'verification.json';value=json.loads(target.read_bytes());value.update(real_special_preparation=prep_ref,original_helper_selection_and_canonical_type_extension_checked=True,no_game_code_or_Class_state_installed=True)
    value['inputs'] += [prep_ref,prep['namespace'],prep['definition_source'],prep['original_bindings'],prep['old_BSPC'],prep['new_BSPC'],prep['new_BSPC_assembly'],F.A.artifact(M.__file__),F.A.artifact(T.__file__),F.A.artifact(__file__)]
    for ref in value['inputs']:F.A.checked(ref)
    target.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,receipt=F.A.artifact(target))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--preparation',type=Path,required=True);parser.add_argument('--output',type=Path,required=True);run(parser.parse_args())
