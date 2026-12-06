"""Check retained real predicate fields and restoration of the temporary checker."""
from pathlib import Path
import argparse,copy,importlib.util,json
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
R=load('retained_hidden_projection_test',ROOT/'scripts/derived-class-retained-runtime-source.py')
A=load('retained_hidden_projection_pins',ROOT/'scripts/original-source-delta.py')

def run(args):
    source_ref=A.artifact(args.projection);source=json.loads(A.checked(source_ref).read_bytes());nsref=source['namespace'];ns=json.loads(A.checked(nsref).read_bytes())
    assert source['verified']and source['all_old_PROCs_exact']and len(source['units'])==19
    model=json.loads(A.checked(source['model']).read_bytes());qualified=model['retained_field_qualification']
    assert qualified['checker']==A.artifact(R.P.__file__)and qualified['source_inverse']==R.P.SOURCE_INVERSE and qualified['original_checker_restored']
    candidates=[g for g in ns['all_normal_additions']if g['contract']['rule']==R.P.F.RULE and any(not f['reference']for f in g['layout']['fields'])]
    assert candidates
    rejected=[];inputs=[source_ref,nsref,source['model'],A.artifact(__file__),A.artifact(R.__file__),A.artifact(R.D.__file__),A.artifact(R.P.__file__)]
    for g in candidates:
        raw=R.P.F.I.Source(A.checked(g['class_file']).read_bytes());R.P.checked_layout(g,raw.fields);inputs.append(g['class_file'])
    g=candidates[0];raw=R.P.F.I.Source(A.checked(g['class_file']).read_bytes());index=next(i for i,f in enumerate(g['layout']['fields'])if not f['reference'])
    changes=[('unqualified scalar rule',lambda v:v['contract'].update(rule='unqualified')),
        ('different generator',lambda v:v['origin']['generated'].update(generator='unqualified')),
        ('field offset changed',lambda v:v['layout']['fields'][index].update(offset=0xffffffff)),
        ('scalar changed to root',lambda v:v['layout']['fields'][index].update(reference=True)),
        ('scalar width changed',lambda v:v['layout']['fields'][index].update(storage_bytes=8)),
        ('root prefix changed',lambda v:v['layout'].update(reference_prefix=v['layout']['reference_prefix']+1)),
        ('payload extent changed',lambda v:v['layout'].update(payload_bytes=v['layout']['payload_bytes']+8))]
    for label,mutate in changes:
        bad=copy.deepcopy(g);mutate(bad)
        try:R.P.checked_layout(bad,raw.fields)
        except ValueError:rejected.append(label)
        else:raise AssertionError('Accepted '+label)
    helper=R.D.R.module('normal-lambda-primitive-runtime-source');original_checker=helper.checked_layout;original_projector=R.D.project_units
    sentinel=RuntimeError('controlled projector failure')
    def fail(*args,**kwargs):
        assert helper.checked_layout is R.P.checked_layout
        raise sentinel
    try:
        R.D.project_units=fail
        try:R.project_units()
        except RuntimeError as error:assert error is sentinel
        else:raise AssertionError('Failure not propagated')
        assert helper.checked_layout is original_checker
        def success(*args,**kwargs):
            assert helper.checked_layout is R.P.checked_layout
            return ['unchanged-plan'],dict(original_model=True)
        R.D.project_units=success;plans,result=R.project_units()
        assert plans==['unchanged-plan']and result['original_model']and result['retained_field_qualification']==qualified and helper.checked_layout is original_checker
    finally:
        R.D.project_units=original_projector
    for ref in inputs:A.checked(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    path=out/'verification.json';path.write_text(json.dumps(dict(verified=True,runtime_projection=source_ref,retained_scalar_predicate_classes=len(candidates),
        complete_actual_retained_fields_replayed=True,rejected=rejected,original_checker_restored_on_success_and_failure=True,
        all_19_runtime_old_PROC_source_checks_retained=True,inputs=inputs,inputs_before_after_equal=True,Native_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,retained_classes=len(candidates),refusals=len(rejected),receipt=A.artifact(path))),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('projection','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
