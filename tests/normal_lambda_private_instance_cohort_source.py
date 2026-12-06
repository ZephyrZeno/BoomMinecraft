"""Replay all original private REF5 sites and reject broken access and Class facts."""
from pathlib import Path
import argparse
import copy
import hashlib
import importlib.util
import json
ROOT = Path(__file__).resolve().parents[1]


def load(name,path):
    spec = importlib.util.spec_from_file_location(name,path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


R = load('private_instance_test_runtime',ROOT/'scripts/normal-lambda-private-instance-cohort-runtime-source.py')
A = load('private_instance_test_IO',ROOT/'scripts/original-source-delta.py')
F = R.F


def run(args):
    def read(ref):
        return json.loads(A.checked(ref).read_bytes())
    phase_ref = A.artifact(args.source)
    phase = read(phase_ref)
    ns = read(phase['namespace'])
    prefix = read(ns['base_prefix'])
    records = ns['new_normal_additions']
    assert records and phase['invocation_Code_not_yet_emitted']
    refs = [phase_ref,phase['namespace'],ns['base_prefix'],phase['old_namespace'],*phase['inputs']]
    refused,shared = [],[]
    def reject(name, action):
        try:
            action()
        except (ValueError,AssertionError):
            refused.append(name)
            return
        raise AssertionError('Accepted '+name)
    with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources = F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
        for g in records:
            p = g['contract']
            rows = F.verify_contract(sources,p)
            assert rows == F.SHARED.occurrences(sources,sources.classes[p['host']['class_id']],p['constant'])
            blob = A.checked(g['class_file']).read_bytes()
            assert F.generated_class(p) == blob == F.PUBLIC.generated_class(p)
            semantics = R.semantics(blob,p,g)
            assert semantics['invocation_opcode'] == 182
            fid = g['layout']['fields'][0]['id'] if g['layout']['fields'] else ns['old_field_capacity']
            R.normal_record(g,blob,g['type_id'],g['methods'][0]['id'],fid,mirror_authority=sources.summary['class_literals']['index'])
            refs.append(g['class_file'])
            if len(rows)>1:
                shared.append(dict(type_id=g['type_id'],occurrences=len(rows)))
        p = records[0]['contract']
        for name, mutate in [
            ('changed original caller Code',lambda q:q['source_instruction'].update(code_sha256='0'*64)),
            ('changed original host',lambda q:q['host']['origin'].update(sha256='0'*64)),
            ('public target substituted',lambda q:q['implementation_member'].update(access=1)),
            ('static target substituted',lambda q:q['implementation_member'].update(access=10)),
            ('native target substituted',lambda q:q['implementation_member'].update(access=258)),
            ('private interface tag',lambda q:q['implementation'].update(interface=True)),
            ('historical REF7 substituted',lambda q:q['implementation'].update(reference_kind=7)),
            ('invented NestHost',lambda q:q['private_access'].update(raw_NestHost_invented=True)),
            ('receiver override search',lambda q:q['invocation'].update(virtual_override_selection_required=True)),
            ('target owner initialization',lambda q:q['invocation'].update(declaring_owner_initialization_requested=True)),
            ('declaration body bypass',lambda q:q['invocation'].update(direct_declared_Java_body_required=True)),
            ('normal Java entry omitted',lambda q:q['invocation'].update(exact_original_normal_member_entry_required=False))]:
            q = copy.deepcopy(p)
            mutate(q)
            reject(name,lambda q=q:F.verify_contract(sources,q))
        reject('unchanged public rule accepts private',lambda:F.PUBLIC.site(sources,sources.classes[p['host']['class_id']],p['constant']))
        reject('boolean constant index',lambda:F.site(sources,sources.classes[p['host']['class_id']],True))
        target = sources.classes[p['implementation_member']['class_id']]
        wrong = copy.deepcopy(target)
        wrong['origin']['loader'] = 'unqualified-loader'
        reject('different lookup loader',lambda:F.private_target(sources,wrong,target,p['implementation_member']))
        g = next(g for g in records if g['layout']['fields'])
        p,blob = g['contract'],A.checked(g['class_file']).read_bytes()
        for name,mutate in [
            ('unregistered nest host',lambda q:q['contract']['private_access']['lookup_host'].update(id=-1)),
            ('missing private access',lambda q:q['contract']['implementation_member'].update(access=1)),
            ('wrong target Code hash',lambda q:q['contract']['implementation_member'].update(code_sha256='bad')),
            ('unqualified generator',lambda q:q['origin']['generated'].update(generator='unqualified')),
            ('capture root omitted',lambda q:q['layout'].update(reference_prefix=0)),
            ('capture offset changed',lambda q:q['layout']['fields'][0].update(offset=8))]:
            q = copy.deepcopy(g)
            mutate(q)
            reject(name,lambda q=q:R.normal_record(q,blob,g['type_id'],g['methods'][0]['id'],g['layout']['fields'][0]['id'],mirror_authority=sources.summary['class_literals']['index']))
        raw = F.C.I.Source(blob)
        code = raw.code(raw.methods[2])['bytes']
        op, = [op for op in F.C.I.stream(code) if op['opcode'] == 182]
        offset = blob.find(code)
        assert offset>=0 and blob.find(code,offset+1)<0
        bad = bytearray(blob)
        bad[offset+op['pc']] = 183
        reject('actual private invocation changed to special',lambda:R.semantics(bytes(bad),p))
    refs += [A.artifact(m.__file__) for m in (R,F,F.PUBLIC,F.INTERFACE,F.SHARED,R.BASE,R.V)] + [A.artifact(__file__)]
    for ref in refs:
        A.checked(ref)
    out = args.output.resolve()
    assert out.is_relative_to(ROOT/'.boom') and not out.exists()
    out.mkdir(parents=True)
    receipt = dict(verified=True,source=phase_ref,namespace=phase['namespace'],sites=len(records),
        full_original_contracts_replayed=True,independent_Class_semantics=True,legacy_Class_bytes_equal=len(records),
        shared_CP=shared,refusals=refused,inputs=refs,Native_executed=False,full_game_ready=False)
    path = out/'verification.json'
    path.write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(dict(verified=True,sites=len(records),shared_CP=len(shared),refusals=len(refused),receipt=A.artifact(path))),flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    run(parser.parse_args())
