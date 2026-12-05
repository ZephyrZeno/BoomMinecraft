"""Replay actual static-init Code/support and retain complete refusal coverage."""
import argparse
import copy
import importlib.util
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
V=load('static_init_source_existing_tests',ROOT/'tests/derived_lambdaform_virtual_source.py')
S=load('static_init_source_actual_support',ROOT/'scripts/derived-lambdaform-static-init-support-source.py')
def _map_refusals(sources,namespace,carrier,reject):
    source=S.F;proof=source.N.read(namespace['definition_source']);descriptor=namespace['slots'][0]['methods'][0]['descriptor'];shape=source.entry_shape(descriptor,proof['original_entry_program']);parameters=source.entry_parameters(descriptor);integer_slots=[index for index,value in enumerate(parameters)if value=='I']
    cases=[('missing MemberName root',lambda rows:next(row for row in rows if row['pc']==shape['static_PC'])['local_slots'].remove(len(parameters))),
        ('foreign map PC',lambda rows:rows[0].update(pc=proof['original_entry_program'][-1]['next'])),
        ('duplicate map PC',lambda rows:rows.append(copy.deepcopy(rows[0])))]
    if integer_slots:
        cases +=[('int local treated as reference',lambda rows:rows[0]['local_slots'].append(integer_slots[0])),
            ('int operand treated as reference',lambda rows:next(row for row in rows if row['pc']==shape['static_PC'])['operand_values'].insert(0,integer_slots[0]-1))]
    for name,change in cases:
        bad=copy.deepcopy(carrier);change(bad['slots'][0]['methods'][0]['reference_maps']);reject(name,lambda bad=bad:S.validate(sources,namespace,bad,namespace['definition_source']))
run,SOURCE_INVERSE=S.H.project(V.run,[
    ("shape['virtual_PC']","shape['static_PC']"),
    ("b['kind']=='StaticVirtualSignaturePolymorphic'","b['kind']=='StaticKeySignaturePolymorphic'"),
    ("    key=carrier['slots'][0]['call_sites'][0]['key_model']","        _map_refusals(sources,ns,carrier,reject)\n    key=carrier['slots'][0]['call_sites'][0]['key_model']")],
    dict(S=S,F=S.F,C=S.F.C,K=S.K,_map_refusals=_map_refusals,__file__=__file__))
if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('preparation','compiler-slots','support','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
