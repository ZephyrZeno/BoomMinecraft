"""Replay automatic method discovery against original compiled Lambda cohorts."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def artifact(path):
    path = Path(path).resolve()
    with path.open('rb') as stream:
        sha = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))


def run(args):
    api = load('method_discovery_test_api', ROOT / 'scripts/normal-lambda-method-source.py')
    inputs, cases, rejected = {}, [], []

    def read(ref):
        assert artifact(ref['path']) == ref
        inputs[ref['path'].casefold()] = ref
        return json.loads(Path(ref['path']).read_bytes())

    for path in (__file__,api.__file__,api.C.__file__):
        row = artifact(path); inputs[row['path'].casefold()] = row
    for source_path in args.source:
        proof = read(artifact(source_path)); old = read(proof['old_namespace']); current = read(proof['namespace'])
        prefix = read(old['base_prefix']); records = current['new_normal_additions']
        host = records[0]['contract']['host']['class_id']
        method = records[0]['contract']['source_instruction']['method']
        trigger = min(row[1] for row in proof['requests'])
        with api.C.S.base_scope(Path(prefix['base']['batch']), Path(prefix['base']['plan'])):
            sources = api.C.Sources(Path(prefix['base']['batch']), Path(prefix['base']['plan']))
            before = copy.deepcopy(old)
            model = api.discover(sources,prefix,old,host,method,trigger)
            assert model['requests'] == proof['requests'] and model['contracts'] == [r['contract'] for r in records]
            assert old == before and not model['retained_contracts'] and not model['other_dynamic_sites']
            assert [m['method'] for m in model['implementation_method_requests']] == sorted(r['contract']['implementation_member']['method'] for r in records)
            cases.append(dict(source=artifact(source_path),host=host,method=method,sites=len(model['requests']),trigger_PC=model['trigger_PC']))

            def reject(name, expected, **overrides):
                values = dict(sources=sources,prefix=prefix,namespace=old,class_id=host,method_id=method,trigger_constant=trigger)
                values.update(overrides)
                try:
                    api.discover(**values)
                except ValueError as error:
                    assert expected in str(error),(name,str(error))
                    rejected.append(dict(host=host,case=name)); return
                raise AssertionError('Unexpected acceptance: '+name)

            reject('bool_Class_ID','Original Class identity',class_id=True)
            reject('method_from_another_holder','Original declared method',method_id=-1)
            reject('bool_CP','positive trigger CP',trigger_constant=True)
            reject('CP_absent_from_original_method','Trigger is not',trigger_constant=1)
            constructor = next(uid for uid,m in zip(sources.classes[host]['method_ids'],sources.raw(sources.classes[host]).methods) if m['name']=='<init>')
            reject('scan_is_method_scoped','Trigger is not',method_id=constructor)
            reject('provided_trigger','already provided',namespace=current)
            stale = copy.deepcopy(current)
            target = next(r for r in stale['all_normal_additions'] if r['contract']['constant']==trigger and r['contract']['host']['class_id']==host)
            target['contract']['source_instruction']['code_sha256'] = '0' * 64
            reject('changed_retained_original_Code','contract differs',namespace=stale)
            # The next real stop uses a reference capture, not a zero-capture initializer.
            captured = api.discover(sources,prefix,current,26659,221799,83)
            assert captured['method']['name']=='unit' and captured['trigger_PC']==1
            assert captured['contracts'][0]['captures']==['Ljava/lang/Object;'] and len(captured['requests'])==1
    out = args.output.resolve()
    assert out.is_relative_to(ROOT/'.boom') and not out.exists(); out.mkdir(parents=True)
    for ref in inputs.values():
        assert artifact(ref['path'])==ref
    receipt = dict(verified=True,cases=cases,rejected=rejected,rejected_count=len(rejected),
        captured_original_method=dict(owner='com/mojang/serialization/Decoder',method='unit',CP=83,PC=1,captures=['Ljava/lang/Object;']),
        inputs=list(inputs.values()),inputs_before_after_equal=True,Native_or_JVM_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(receipt,indent=2),encoding='utf8')
    print(json.dumps(dict(verified=True,original_cases=len(cases),rejected=len(rejected),receipt=artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',type=Path,action='append',required=True)
    parser.add_argument('--output',type=Path,required=True)
    run(parser.parse_args())
