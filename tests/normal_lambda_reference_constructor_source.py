"""Check original REF8 provenance, legacy Class parity and mirror identity."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('reference_constructor_source_test',
                                            ROOT / 'scripts/normal-lambda-reference-constructor-runtime-source.py')
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)
F, A = R.F, R.MIRROR.A


def run(args):
    inputs = {}

    def pin(ref):
        key = json.dumps(ref, sort_keys=True)
        if key not in inputs:
            A.checked(ref)
            inputs[key] = ref
        return Path(ref['path'])

    source_ref = A.artifact(args.source)
    source = json.loads(pin(source_ref).read_bytes())
    ns = json.loads(pin(source['namespace']).read_bytes())
    old = json.loads(pin(source['old_namespace']).read_bytes())
    prefix = json.loads(pin(ns['base_prefix']).read_bytes())
    discovery = json.loads(pin(source['discovery']).read_bytes())
    records = ns['new_normal_additions']
    assert source['verified'] and records
    assert [g['contract'] for g in records] == discovery['contracts']
    assert source['original_target_selection_pending'] and not source['real_runtime_graph_admitted']
    rejected, shared, named, legacy = [], [], [], []

    def reject(label, action):
        try:
            action()
        except (ValueError, AssertionError):
            rejected.append(label)
            return
        raise AssertionError('Accepted ' + label)

    with F.C.S.base_scope(Path(prefix['base']['batch']), Path(prefix['base']['plan'])):
        sources = F.C.Sources(Path(prefix['base']['batch']), Path(prefix['base']['plan']))
        authority = sources.summary['class_literals']['index']
        pin(authority)
        cid, uid, fid = (old[k] for k in ('type_capacity', 'method_capacity', 'field_capacity'))
        for g in records:
            plan = g['contract']
            rows = F.verify_contract(sources, plan)
            host = sources.classes[plan['host']['class_id']]
            raw = sources.raw(host)
            bootstrap, _ = raw.cp[plan['constant']][1]
            _, constants = raw.bootstraps[bootstrap]
            assert F.C.handle(raw, constants[1]) == plan['implementation']
            for row in rows:
                method = raw.methods[host['method_ids'].index(row['method'])]
                code = raw.code(method)['bytes']
                assert hashlib.sha256(code).hexdigest() == row['code_sha256']
                op, = [op for op in F.C.I.stream(code) if op['pc'] == row['pc']]
                assert op['opcode'] == 186 and op['operand']['Constant'] == plan['constant']
            blob = pin(g['class_file']).read_bytes()
            assert F.generated_class(plan) == blob
            R.semantics(blob, plan, g)
            R.normal_record(g, blob, cid, uid, fid, mirror_authority=authority)
            if len(rows) > 1:
                shared.append(g)
            if R.MIRROR.PROVENANCE in g:
                named.append(g)
            # Exact comparison with the frozen earlier constructor writer.
            if len(rows) == 1 and plan['implementation_arguments']:
                before = F.BASE.site(sources, host, plan['constant'])
                assert before['rule'] == F.BASE.CTOR_RULE
                for key in ('host', 'constant', 'bootstrap', 'bootstrap_member', 'source_instruction',
                            'interface', 'factory_descriptor', 'captures', 'sam_name', 'sam_descriptor',
                            'sam_arguments', 'sam_result', 'instantiated_descriptor', 'instantiated_arguments',
                            'instantiated_result', 'implementation', 'implementation_member',
                            'implementation_arguments', 'implementation_result', 'generated_name',
                            'module_access', 'reference_loader_constraints', 'ordinary_target'):
                    assert before[key] == plan[key], key
                assert F.BASE.generated_class(before) == blob
                legacy.append(g['type_id'])
            cid += 1
            uid += 3
        assert (cid, uid, fid) == tuple(ns[k] for k in ('type_capacity', 'method_capacity', 'field_capacity'))
        assert legacy and named
        trigger, = [g for g in records if g['contract'] == discovery['actual_trigger']]
        assert trigger['contract']['implementation']['owner'] == 'com/mojang/authlib/GameProfile'
        for label, mutate in [
            ('constructor UID changed', lambda p: p['implementation_member'].update(method=0)),
            ('constructor Code changed', lambda p: p['implementation_member'].update(code_sha256='0' * 64)),
            ('caller PC changed', lambda p: p['source_instruction'].update(pc=999999)),
            ('handle kind changed', lambda p: p['implementation'].update(reference_kind=6)),
            ('bootstrap kind changed', lambda p: p['bootstrap'].update(reference_kind=5)),
            ('capture invented', lambda p: p['captures'].append('Ljava/lang/Object;')),
            ('constructor rule relabelled', lambda p: p.update(rule='invented')),
        ]:
            bad = copy.deepcopy(trigger['contract'])
            mutate(bad)
            reject(label, lambda bad=bad: F.verify_contract(sources, bad))
        if shared:
            bad = copy.deepcopy(shared[0]['contract'])
            bad['source_instructions'] = bad['source_instructions'][:1]
            reject('shared caller omitted', lambda: F.verify_contract(sources, bad))
        g = named[0]
        blob = pin(g['class_file']).read_bytes()

        def validate(bad, auth=authority):
            R.normal_record(bad, blob, g['type_id'], g['methods'][0]['id'], fid, mirror_authority=auth)

        for label, mutate in [
            ('named module mirror relabelled', lambda q: q['class_mirror'].update(module=0)),
            ('named module proof removed', lambda q: q.pop(R.MIRROR.PROVENANCE)),
            ('named module host changed', lambda q: q[R.MIRROR.PROVENANCE].update(host_type_id=0)),
        ]:
            bad = copy.deepcopy(g)
            mutate(bad)
            reject(label, lambda bad=bad: validate(bad))
        reject('named module authority omitted', lambda: validate(g, None))
        host = sources.classes[trigger['contract']['host']['class_id']]
        for constant in (0, -1, True, len(sources.raw(host).cp)):
            reject('invalid CP ' + str(constant), lambda constant=constant: F.site(sources, host, constant))
        # Remove allocation while keeping the remaining Class parseable.
        raw = F.C.I.Source(pin(trigger['class_file']).read_bytes())
        sam = raw.methods[2]
        code = raw.code(sam)['bytes']
        assert code[0] == 187
        blob = pin(trigger['class_file']).read_bytes()
        assert blob.count(code) == 1
        tampered = blob.replace(code, b'\0\0\0' + code[3:], 1)
        reject('new allocation removed from Class', lambda: R.semantics(tampered, trigger['contract']))
    for path in (__file__, R.__file__, F.__file__, F.BASE.__file__, R.MIRROR.__file__):
        pin(A.artifact(path))
    for ref in inputs.values():
        A.checked(ref)
    out = args.output.resolve()
    assert out.is_relative_to(ROOT / '.boom') and not out.exists()
    out.mkdir(parents=True)
    receipt = dict(verified=True, source=source_ref, sites=len(records),
                   shared_CP_sites=len(shared), named_bootstrap_records=len(named),
                   exact_legacy_Class_comparisons=len(legacy), rejected=rejected,
                   original_occurrences=sum(len(F.instructions(g['contract'])) for g in records),
                   inputs=list(inputs.values()), inputs_before_after_equal=True,
                   Source_only=True, original_game_executed=False, full_game_ready=False)
    path = out / 'verification.json'
    path.write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(dict(verified=True, sites=len(records), refusals=len(rejected),
                          legacy_comparisons=len(legacy), receipt=A.artifact(path))), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    run(parser.parse_args())
