"""Replay actual spread provenance and reject extra/missing binding domains."""
from pathlib import Path
import argparse,copy,importlib.util,json
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
S=load('spread_support_Source_suite',ROOT/'scripts/derived-lambdaform-spread-support-source.py')
F=S.F
def run(args):
    refs=[F.A.artifact(args.namespace),F.A.artifact(args.carrier),F.A.artifact(args.preparation)]
    namespace,carrier,prep=[F.N.read(ref) for ref in refs]
    require=F.require;require(namespace['definition_source']==prep['definition_source'],'Original spread source required')
    prefix=F.N.read(namespace['base_prefix']);cases=[]
    with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
        result=S.validate(sources,namespace,carrier,namespace['definition_source']);require(len(result)==len(namespace['slots']),'Complete spread support required')
        cases.append(dict(case='whole actual Source bindings and compiler GC maps',verified=True))
        def rejected(label,mutate):
            value=copy.deepcopy(carrier);mutate(value['slots'][0])
            try:S.validate(sources,namespace,value,namespace['definition_source'])
            except (ValueError,KeyError):cases.append(dict(case=label,verified=True,rejected=True))
            else:raise AssertionError('Accepted '+label)
        for label,change in [
            ('missing original array',lambda row:row.update(retained_arrays=[])),
            ('primitive array substitution',lambda row:row['retained_arrays'][0].update(descriptor='[I')),
            ('new array identity',lambda row:row['retained_arrays'][0].update(runtime_type_id=namespace['old_type_capacity'])),
            ('wrong component',lambda row:row['retained_arrays'][0].update(component_type_id=4941)),
            ('wrong array metadata pointer',lambda row:row['retained_arrays'][0].update(metadata_pointer='/retained_arrays/1')),
            ('missing ordinary check',lambda row:row.update(ordinary_static_calls=[])),
            ('duplicate ordinary check',lambda row:row['ordinary_static_calls'].append(copy.deepcopy(row['ordinary_static_calls'][0]))),
            ('different ordinary UID',lambda row:row['ordinary_static_calls'][0].update(method_uid=46746)),
            ('different ordinary descriptor',lambda row:row['ordinary_static_calls'][0].update(invocation_descriptor='(Ljava/lang/Object;)V')),
            ('ordinary call changed to virtual',lambda row:row['ordinary_static_calls'][0].update(source_opcode=182)),
            ('ordinary call loses original PC',lambda row:row['ordinary_static_calls'][0]['occurrences'][0].update(PC=65535)),
            ('missing original field binding',lambda row:row['bindings'].pop(next(i for i,b in enumerate(row['bindings']) if b['kind']=='InstanceField'))),
            ('different original field offset',lambda row:next(b for b in row['bindings'] if b['kind']=='InstanceField').update(offset=4096)),
            ('changed original Code',lambda row:row['methods'][0].update(code_sha256='0'*64)),
            ('lost original instruction PC',lambda row:row['methods'][0]['original_PC_sequence'].pop()),
            ('lost reference root map',lambda row:row['methods'][0]['reference_maps'][0].update(local_slots=[])),
            ('missing invokeBasic domain',lambda row:row['call_sites'].pop()),
            ('unbound ordinary target',lambda row:next(b for b in row['bindings'] if b['kind']=='NormalStatic' and b['method_uid']==46816).update(holder=4972)),
        ]:rejected(label,change)
    inputs=[*refs,F.A.artifact(__file__),F.A.artifact(S.__file__),F.A.artifact(F.__file__),namespace['definition_source']]
    for ref in inputs:F.A.checked(ref)
    output=Path(args.output);require(output.resolve().is_relative_to(ROOT/'.boom') and not output.exists(),'Fresh ignored test output required');output.mkdir()
    target=output/'verification.json';target.write_text(json.dumps(dict(verified=True,cases=cases,case_count=len(cases),inputs=inputs,Source_only=True,original_Class_Code_and_current_bindings_replayed=True,Native_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,cases=len(cases),receipt=F.A.artifact(target))),flush=True)
if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ['namespace','carrier','preparation','output']:parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
