"""Replay support/Context production and reject typed BMH carrier corruption."""
from pathlib import Path
import argparse,copy,importlib.util,json,types
ROOT=Path(__file__).resolve().parents[1]


def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


S=load('bound_support_tests','derived-lambdaform-bound-typed-support-source.py')
X=load('bound_Context_tests','derived-lambdaform-reference-composition-context-source.py');F=S.F


def run(args):
    refs={k:F.A.artifact(getattr(args,k))for k in('namespace','compiler_slots','support_source','code_source')}
    ns,carrier,support,code=[F.N.read(refs[k])for k in('namespace','compiler_slots','support_source','code_source')]
    proof=F.N.read(ns['definition_source']);prefix=F.N.read(ns['base_prefix']);rejected=[]
    assert carrier['namespace']==support['namespace']==code['namespace']==refs['namespace']
    with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
        result=S.assembly(sources,ns,carrier,ns['definition_source'],support['source_epoch'],support['namespace_token'],support['root_span']['symbol'])
        assert result.pop('assembly').encode()==F.N.checked(support['assembly']).read_bytes()and all(result[k]==support[k]for k in result)
        def qualified(actual,parent,capture):
            assert actual is sources and parent==ns['parent']and capture==ns['capture'];return proof
        private_f=types.SimpleNamespace(**dict(F.__dict__,qualify=qualified))
        validate=types.FunctionType(S._validate.__code__,dict(S._validate.__globals__,F=private_f),S._validate.__name__)
        def reject(label,mutate):
            bad=copy.deepcopy(carrier);mutate(bad['slots'][0])
            try:validate(sources,ns,bad,ns['definition_source'])
            except ValueError:rejected.append(label);return
            raise AssertionError('Accepted '+label)
        def field(slot):return next(row for row in slot['bindings']if row['kind']=='InstanceField')
        def at(slot,pc):return next(row for row in slot['methods'][0]['reference_maps']if row['pc']==pc)
        pc=proof['entry_shape']['invoke_PCs'][0]
        for label,mutate in[
            ('field offset',lambda s:field(s).update(offset=0)),('field identity',lambda s:field(s).update(field_id=1)),
            ('field width',lambda s:field(s).update(storage_bytes=4)),('field provenance row',lambda s:field(s).update(metadata_pointer='/rows/999')),
            ('void made Object',lambda s:s['call_sites'][0].update(return_type_id=4591)),
            ('void made int',lambda s:s['call_sites'][0].update(return_type_id=109940)),
            ('integer user made ref',lambda s:s['call_sites'][0]['user_parameter_type_ids'].__setitem__(1,4591)),
            ('integer raw made ref',lambda s:s['call_sites'][0]['raw_parameter_type_ids'].__setitem__(2,4591)),
            ('implicit receiver erased',lambda s:s['call_sites'][0].update(raw_argument_count=2)),
            ('invokeBasic made Exact',lambda s:s['call_sites'][0].update(mode=1)),
            ('call occurrence lost',lambda s:s['call_sites'][0]['occurrences'].clear()),
            ('caller identity',lambda s:s['call_sites'][0].update(caller_type_id=4591)),
            ('integer local GC root',lambda s:at(s,0).update(local_slots=[0,1,2])),
            ('integer operand GC root',lambda s:at(s,pc).update(operand_values=[0,1,2])),
            ('reference root lost',lambda s:at(s,pc).update(operand_values=[0])),
            ('void return operand root',lambda s:at(s,proof['entry_shape']['return_PC']).update(operand_values=[0])),
            ('initializer Code changed',lambda s:s['methods'][1].update(code_sha256='0'*64)),
            ('original instruction lost',lambda s:s['methods'][0]['original_PC_sequence'].pop()),
        ]:reject(label,mutate)
    parts=[]
    for slot in carrier['slots']:
        text,inverse=X.project(F.N.checked(slot['assembly']).read_text('utf8'),slot);assert inverse['complete_original_Source_inverse']and not inverse['new_external_helpers'];parts.append(text)
    assert F.N.checked(code['assembly']).read_text('utf8').split('.code\n',1)[1]=='\n'.join(parts)+'\nEND\n'
    inputs=[*refs.values(),ns['definition_source'],support['assembly'],code['assembly'],*[slot['assembly']for slot in carrier['slots']],F.A.artifact(S.__file__),F.A.artifact(X.__file__),F.A.artifact(__file__)]
    for ref in inputs:F.A.checked(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);file=out/'verification.json'
    file.write_text(json.dumps(dict(verified=True,rejected=rejected,whole_support_and_Context_replayed=True,exact_I_argument_and_void_result_checked=True,
        inputs=inputs,Native_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,rejected=len(rejected),proof=F.A.artifact(file))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('namespace','compiler-slots','support-source','code-source','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
