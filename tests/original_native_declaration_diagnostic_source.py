"""Check real unresolved native declarations and exact diagnostic-only appends."""
from pathlib import Path
import argparse,copy,importlib.util,json

ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

N=load('native_declaration_test_Source',ROOT/'scripts/original-native-declaration-diagnostic-source.py')


def run(args):
    A=N.A;ref=A.artifact(args.original);source=json.loads(A.checked(ref).read_bytes())
    current=json.loads(A.checked(source['new_source']).read_bytes());delta=source['source_delta']
    frontiers=json.loads(A.checked(A.artifact(args.frontiers)).read_bytes());rows=[r for r in frontiers['rows']if r['kind']=='method']
    assert rows and {r['symbol']for r in rows}<=set(delta['new_diagnostic_symbols'])
    namespace=json.loads(A.checked(A.artifact(args.namespace)).read_bytes());prefix=json.loads(A.checked(namespace['base_prefix']).read_bytes())
    previous=A.artifact(args.diagnostics);text=A.checked(previous).read_text(encoding='utf8');passed=[];rejected=[]
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    with N.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=N.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
        qualified=N.qualify(sources,current,delta,rows);passed.append('all real native declarations and original callers; current Code selection remains explicit')
        def reject(label,mutate,selection=None):
            trial=copy.deepcopy(rows);mutate(trial)
            try:N.qualify(sources,current if selection is None else selection,delta,trial)
            except ValueError:rejected.append(label)
            else:raise AssertionError('Accepted '+label)
        reject('changed source digest',lambda r:r[0].update(source_sha256='0'*64))
        reject('instance opcode relabel',lambda r:r[0]['binding'].update(opcode=182))
        reject('claimed native implementation',lambda r:r[0]['binding'].update(implemented=True))
        reject('changed native UID',lambda r:r[0]['binding'].update(resolved_method=1))
        reject('claimed Java Code',lambda r:r[0]['method'].update(code_sha256='0'*64))
        reject('claimed emitted declaration',lambda r:r[0]['method'].update(assembly_emitted=True))
        reject('wrong frontier kind',lambda r:r[0].update(kind='invokedynamic'))
        claimed=dict(current,selected_methods=dict(current['selected_methods']));claimed['selected_methods'][str(rows[0]['method']['id'])]={}
        reject('selected method cannot become a diagnostic',lambda r:None,claimed)
        appended=N.append(text,qualified['rows'],qualified);assert appended['provided_methods_added']==0 and appended['diagnostic_only']and not appended['catchable_Java_exception_added']
        assert len(appended['rows'])==len(rows)and appended['all_previous_procedures_exact']and appended['whole_Source_inverse']
        restored=appended['assembly']
        for change in reversed(appended['inverse_edits']):
            assert restored.count(change['after'])==1;restored=restored.replace(change['after'],change['before'],1)
        assert restored==text;passed.append('whole original diagnostic Source inverse and all old PROCs')
        for label,records,proof in [
            ('native implementation claim',qualified['rows'],dict(qualified,native_implementations_added=1)),
            ('unqualified native stop',qualified['rows'][:-1],qualified),
        ]:
            try:N.append(text,records,proof)
            except ValueError:rejected.append(label)
            else:raise AssertionError('Accepted '+label)
        passed.append('category2 native stops never supply Java or native semantics')
    inputs=[ref,source['new_source'],source['frontiers'],A.artifact(args.frontiers),A.artifact(args.namespace),namespace['base_prefix'],previous,
        A.artifact(__file__),A.artifact(N.__file__),A.artifact(N.F.__file__),A.artifact(N.H.__file__),*qualified['inputs']]
    for value in inputs:A.checked(value)
    proof=dict(verified=True,passed=passed,rejected=rejected,native_declarations=len(rows),qualification=qualified,
        appended_rows=appended['rows'],complete_appender_Source_inverse=N.APPEND_INVERSE,inputs=inputs,
        inputs_before_after_equal=True,native_implementations_added=0,Native_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(proof,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,groups=len(passed),refusals=len(rejected),native_declarations=len(rows),receipt=A.artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('original','frontiers','namespace','diagnostics','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
