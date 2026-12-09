"""Replay both independent call domains and reject damaged complete carriers."""
from pathlib import Path
import argparse,importlib.util,json
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
T=load('multidomain_support_old_suite',ROOT/'tests/derived_lambdaform_reference_projection_support_source.py')
S=load('multidomain_support_contract',ROOT/'scripts/derived-reference-lambdaform-multidomain-support-source.py');F=S.F
def run(args):
    ns=F.N.read(F.A.artifact(args.namespace));proof=F.N.read(ns['definition_source']);shape=proof['entry_shape'];maps={r['pc']:r for r in shape['expected_reference_maps']};pc=shape['invoke_PCs'][0];roots=maps[pc]
    extra="""('second signature domain erased',lambda s:s['call_sites'].pop()),('second binding domain erased',lambda s:s['bindings'].pop(next(i for i,b in enumerate(s['bindings'])if b['kind']=='SignaturePolymorphic'and b['constant']==28))),
            ('second domain CP aliased',lambda s:s['call_sites'][1].update(constant=22)),('second signature descriptor collapsed',lambda s:s['call_sites'][1].update(invocation_descriptor=s['call_sites'][0]['invocation_descriptor'])),
            ('second vector count collapsed',lambda s:s['call_sites'][1].update(user_argument_count=1)),('second raw vector count collapsed',lambda s:s['call_sites'][1].update(raw_argument_count=2)),
            ('second input erased',lambda s:s['call_sites'][1].update(user_parameter_type_ids=[4591])),('second call label aliased',lambda s:s['call_sites'][1].update(label=s['call_sites'][0]['label'])),
            ('second original PC erased',lambda s:s['call_sites'][1]['occurrences'].clear()),('second PC moved to first',lambda s:s['call_sites'][1]['occurrences'][0].update(PC=17)),
            ('invokeBasic mode changed',lambda s:s['call_sites'][0].update(mode=1))"""
    run_,inverse=F.H.project(T.run,[
        ("text.count('    call '+slot['call_sites'][0]['label']+'\\n')==1","all(text.count('    call '+site['label']+'\\n')==len(site['occurrences'])for site in slot['call_sites'])"),
        ('map_(s,0).update(local_slots=[0,2])','map_(s,0).update(local_slots='+repr(maps[0]['local_slots'][:-1])+')'),
        ('map_(s,13).update(local_slots=[0,1,2])',f'map_(s,{pc}).update(local_slots='+repr(roots['local_slots'][:-1])+')'),
        ('map_(s,13).update(operand_values=[0])',f'map_(s,{pc}).update(operand_values='+repr(roots['operand_values'][:-1])+')'),
        ('map_(s,16).update(operand_values=[])',f'map_(s,{shape["return_PC"]}).update(operand_values=[])'),
        ("s['call_sites'][0]['occurrences'][0].update(PC=12)",f"s['call_sites'][0]['occurrences'][0].update(PC={pc+1})"),
        ("('invokeBasic mode changed',lambda s:s['call_sites'][0].update(mode=1))",extra),
        ('one_original_call_retained=True','all_independent_original_calls_retained=True')],dict(S=S,F=F,__file__=__file__))
    run_(args);path=args.output/'verification.json';value=json.loads(path.read_bytes());value['multidomain_suite_inverse']=inverse;value['inputs'].append(F.A.artifact(T.__file__))
    for ref in value['inputs']:F.A.checked(ref)
    path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8')
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in('namespace','compiler-slots','support-source','code-source','output'):p.add_argument('--'+name,type=Path,required=True)
    run(p.parse_args())
