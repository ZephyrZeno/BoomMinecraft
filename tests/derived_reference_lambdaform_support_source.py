"""Check dataflow support/Context reconstruction and damaged compiler carriers.

Reuse the maintained corruption suite with PCs and root sets discovered from
the actual Code. This is a Source check, not original MethodHandle execution.
"""
from pathlib import Path
import argparse,importlib.util,json
ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m

T=load('reference_support_previous_tests',ROOT/'tests/derived_lambdaform_reference_projection_support_source.py')
S=load('reference_support_new_contract',ROOT/'scripts/derived-reference-lambdaform-support-source.py')
F=S.F
def run(args):
    ns=F.N.read(F.A.artifact(args.namespace));proof=F.N.read(ns['definition_source']);shape=proof['entry_shape'];maps={r['pc']:r for r in shape['expected_reference_maps']}
    call_pc=shape['invoke_PCs'][0];call_map=maps[call_pc];assert call_map['local_slots']and len(call_map['operand_values'])>=2
    declared=maps[0]['local_slots'];dropped=next(iter(shape['dropped_parameter_locals']),declared[-1])
    initial_roots=[n for n in declared if n!=dropped];saved_roots=call_map['local_slots'][:-1];operand_roots=call_map['operand_values'][:-1]
    run_,inverse=F.H.project(T.run,[
        ("text.count('    call '+slot['call_sites'][0]['label']+'\\n')==1","text.count('    call '+slot['call_sites'][0]['label']+'\\n')=="+str(len(shape['invoke_PCs']))),
        ('map_(s,0).update(local_slots=[0,2])','map_(s,0).update(local_slots='+repr(initial_roots)+')'),
        ('map_(s,13).update(local_slots=[0,1,2])','map_(s,'+str(call_pc)+').update(local_slots='+repr(saved_roots)+')'),
        ('map_(s,13).update(operand_values=[0])','map_(s,'+str(call_pc)+').update(operand_values='+repr(operand_roots)+')'),
        ('map_(s,16).update(operand_values=[])','map_(s,'+str(shape['return_PC'])+').update(operand_values=[])'),
        ("s['call_sites'][0]['occurrences'][0].update(PC=12)","s['call_sites'][0]['occurrences'][0].update(PC="+str(call_pc+1)+')'),
        ('one_original_call_retained=True','all_original_calls_retained=True')],dict(S=S,F=F,__file__=__file__))
    run_(args)
    path=args.output/'verification.json';value=json.loads(path.read_bytes())
    value['corruption_suite_source_inverse']=inverse;value['inputs'].append(F.A.artifact(T.__file__))
    for ref in value['inputs']:F.A.checked(ref)
    path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in('namespace','compiler-slots','support-source','code-source','output'):p.add_argument('--'+name,type=Path,required=True)
    run(p.parse_args())
