"""Replay special support/Context sources and reject carrier/key/root corruption."""
from pathlib import Path
import argparse,copy,importlib.util,json,types
ROOT=Path(__file__).resolve().parents[1]


def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


S=load('special_support_tests','derived-lambdaform-special-support-source.py');X=load('special_Context_tests','derived-lambdaform-special-context-source.py');F=S.F


def run(args):
    refs={key:F.A.artifact(getattr(args,key))for key in('namespace','compiler_slots','support_source','code_source')}
    ns,carrier,support,code=[F.N.read(refs[key])for key in('namespace','compiler_slots','support_source','code_source')];assert carrier['namespace']==support['namespace']==code['namespace']==refs['namespace']
    proof=F.N.read(ns['definition_source']);prefix=F.N.read(ns['base_prefix']);shape=proof['entry_shape']
    with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']));result=S.assembly(sources,ns,carrier,ns['definition_source'],support['source_epoch'],support['namespace_token'],support['root_span']['symbol'])
        assert result.pop('assembly').encode()==F.A.checked(support['assembly']).read_bytes()and all(result[key]==support[key]for key in result)
        def qualified(actual_sources,parent,capture):
            assert actual_sources is sources and parent==ns['parent']and capture==ns['capture'];return proof
        private_f=types.SimpleNamespace(**dict(F.__dict__,qualify=qualified));validate=types.FunctionType(S.validate.__code__,dict(S.__dict__,F=private_f),S.validate.__name__)
        rejected=[]
        def reject(label,mutate):
            bad=copy.deepcopy(carrier);mutate(bad['slots'][0])
            try:validate(sources,ns,bad,ns['definition_source'])
            except ValueError:rejected.append(label);return
            raise AssertionError('Accepted '+label)
        def map_at(slot,pc):return next(row for row in slot['methods'][0]['reference_maps']if row['pc']==pc)
        for label,mutate in [
            ('I parameter marked GC local',lambda row:map_at(row,0).update(local_slots=[0,1,2,3])),
            ('I call operand marked reference',lambda row:map_at(row,shape['special_PC']).update(operand_values=[0,1,2,3])),
            ('MemberName control root lost',lambda row:map_at(row,shape['special_PC']).update(operand_values=[0,1])),
            ('void return made GC value',lambda row:map_at(row,shape['return_PC']).update(operand_values=[0])),
            ('void type changed to I',lambda row:row['call_sites'][0].update(return_type_id=109940)),
            ('int user type erased',lambda row:row['call_sites'][0].update(raw_parameter_type_ids=[4591,4591,4591,4939])),
            ('MemberName tail erased',lambda row:row['call_sites'][0].update(raw_parameter_type_ids=[4591,4591,109940,4591])),
            ('implicit MethodHandle added',lambda row:row['call_sites'][0].update(raw_argument_count=5)),
            ('special made virtual',lambda row:row['call_sites'][0].update(signature_kind=1)),
            ('original special PC erased',lambda row:row['call_sites'][0]['occurrences'].clear()),
            ('wrong key result',lambda row:row['call_sites'][0]['key_model'].update(full_return_type_ID=109940)),
            ('stale key capacity',lambda row:row['call_sites'][0]['key_model'].update(type_capacity=ns['old_type_capacity'])),
            ('key epoch changed',lambda row:row['call_sites'][0]['key_model'].update(source_epoch=1)),
            ('caller identity changed',lambda row:row['call_sites'][0].update(caller_type_id=4591)),
            ('original Code changed',lambda row:row['methods'][0].update(code_sha256='0'*64)),
            ('original instruction erased',lambda row:row['methods'][0]['original_PC_sequence'].pop()),
            ('original helper erased',lambda row:row['bindings'].pop(next(i for i,b in enumerate(row['bindings'])if b['kind']=='NormalStatic'))),
        ]:reject(label,mutate)
    parts=[]
    for slot in carrier['slots']:
        text,inverse=X.project(F.A.checked(slot['assembly']).read_text('utf8'),slot);assert inverse['complete_original_Source_inverse']and not inverse['new_external_helpers']
        assert text.count('    call '+slot['call_sites'][0]['label']+'\n')==1;parts.append(text)
    assert F.A.checked(code['assembly']).read_text('utf8').split('.code\n',1)[1]=='\n'.join(parts)+'\nEND\n'
    inputs=[*refs.values(),ns['definition_source'],support['assembly'],code['assembly'],*[slot['assembly']for slot in carrier['slots']],F.A.artifact(__file__),F.A.artifact(S.__file__),F.A.artifact(X.__file__)]
    for ref in inputs:F.A.checked(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);target=out/'verification.json';target.write_text(json.dumps(dict(verified=True,rejected=rejected,whole_support_and_Context_producers_replayed=True,inputs=inputs,inputs_before_after_equal=True,Native_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,rejected=len(rejected),receipt=F.A.artifact(target))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('namespace','compiler-slots','support-source','code-source','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
