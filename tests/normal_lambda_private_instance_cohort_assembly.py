"""Reject unselected or body-only private invocation recipes before lowering."""
from pathlib import Path
import argparse
import copy
import importlib.util
import json
ROOT = Path(__file__).resolve().parents[1]


def load(name,path):
    spec = importlib.util.spec_from_file_location(name,path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


M = load('private_instance_binding_tests',ROOT/'scripts/normal-lambda-private-instance-cohort-assembly.py')
A = load('private_instance_binding_test_IO',ROOT/'scripts/original-source-delta.py')


def run(args):
    def read(ref):
        return json.loads(A.checked(ref).read_bytes())
    source_ref = A.artifact(args.source)
    source = read(source_ref)
    ns = read(source['namespace'])
    prefix = read(ns['base_prefix'])
    selected = read(source['new_original_Source'])
    g, = [g for g in ns['new_normal_additions'] if g['contract']['host']['name'] == 'com/mojang/serialization/MapCodec' and g['contract']['constant'] == 79]
    p = g['contract']
    entry = 'boom_m'+str(p['implementation_member']['method'])
    available = set(selected['selected_function_sha256'])
    refused = []
    def reject(label,action):
        try:
            action()
        except (ValueError,AssertionError):
            refused.append(label)
            return
        raise AssertionError('Accepted '+label)
    with M.F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources = M.F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
        result = M.binding(sources,p,selected,available)
        assert result['label'] == entry and result['normal_entry_not_body'] and not result['declaring_owner_initialized']
        reject('unselected target',lambda:M.binding(sources,p,dict(selected,selected_methods={}),available))
        methods = dict(selected['selected_methods'])
        uid = str(p['implementation_member']['method'])
        methods[uid] = dict(methods[uid],code_sha256='0'*64)
        reject('changed selected original Code',lambda:M.binding(sources,p,dict(selected,selected_methods=methods),available))
        reject('only declaration body available',lambda:M.binding(sources,p,selected,{entry+'_body'}))
        reject('normal entry unavailable',lambda:M.binding(sources,p,selected,available-{entry}))
        functions = dict(selected['selected_function_sha256'])
        functions.pop(entry+'_body')
        reject('original body Source omitted',lambda:M.binding(sources,p,dict(selected,selected_function_sha256=functions),available))
        reject('unqualified available-symbol collection',lambda:M.binding(sources,p,selected,list(available)))
        q = copy.deepcopy(p)
        q['invocation']['direct_declared_Java_body_required'] = True
        reject('normal envelope bypass',lambda:M.binding(sources,q,selected,available))
        q = copy.deepcopy(p)
        q['ordinary_target']['CallerSensitive'] = True
        reject('caller-sensitive target substituted',lambda:M.binding(sources,q,selected,available))
    refs = [source_ref,source['namespace'],source['new_original_Source'],ns['base_prefix'],A.artifact(M.__file__),A.artifact(__file__)]
    for ref in refs:
        A.checked(ref)
    out = args.output.resolve()
    assert out.is_relative_to(ROOT/'.boom') and not out.exists()
    out.mkdir(parents=True)
    path = out/'verification.json'
    path.write_text(json.dumps(dict(verified=True,source=source_ref,qualified_binding=result,
        refusals=refused,inputs=refs,Native_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf-8')
    print(json.dumps(dict(verified=True,refusals=len(refused),receipt=A.artifact(path))),flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    run(parser.parse_args())
