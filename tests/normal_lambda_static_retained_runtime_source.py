"""Replay static candidates and retained scalar Class layouts in one epoch."""
from pathlib import Path
import argparse, copy, importlib.util, json

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


R = load('static_retained_test_runtime', ROOT / 'scripts/normal-lambda-static-retained-runtime-source.py')
A = load('static_retained_test_pins', ROOT / 'scripts/original-source-delta.py')


def run(args):
    inputs = []

    def pin(ref):
        path = A.checked(ref)
        if ref not in inputs:
            inputs.append(ref)
        return path

    sr = A.artifact(args.source)
    source = json.loads(pin(sr).read_bytes())
    ns = json.loads(pin(source['namespace']).read_bytes())
    old = json.loads(pin(source['old_namespace']).read_bytes())
    prefix = json.loads(pin(ns['base_prefix']).read_bytes())
    selection = json.loads(pin(source['new_original_Source']).read_bytes())
    records = ns['new_normal_additions']
    assert records and ns['all_slots'] == old['all_slots'] and ns['templates'] == old['templates']
    assert ns['all_normal_additions'] == old['all_normal_additions'] + records
    rejected = []

    def reject(label, action):
        try:
            action()
        except (ValueError, AssertionError):
            rejected.append(label)
        else:
            raise AssertionError('Accepted ' + label)

    with R.C.S.base_scope(Path(prefix['base']['batch']), Path(prefix['base']['plan'])):
        sources = R.C.Sources(Path(prefix['base']['batch']), Path(prefix['base']['plan']))
        authority = sources.summary['class_literals']['index']
        cid, uid, fid = (old[k] for k in ('type_capacity', 'method_capacity', 'field_capacity'))
        ASM = load('static_retained_test_assembly', ROOT / 'scripts/normal-lambda-static-module-cohort-assembly.py')
        for index, g in enumerate(records):
            plan = g['contract']; blob = pin(g['class_file']).read_bytes()
            R.S.F.verify_contract(sources, plan)
            R.S.normal_record(g, blob, cid, uid, fid, mirror_authority=authority)
            assert R.S.F.generated_class(plan) == blob
            for occurrence in R.S.F.instructions(plan):
                assert selection['selected_methods'][str(occurrence['method'])] == dict(
                    class_id=plan['host']['class_id'], name=occurrence['name'], descriptor=occurrence['descriptor'],
                    source_sha256=plan['host']['origin']['sha256'], code_sha256=occurrence['code_sha256'])
            assert str(plan['implementation_member']['method']) in selection['selected_methods']
            _, proof = ASM.body(g, sources)
            assert proof == source['assembly_proofs']['backend_proofs'][index]
            cid += 1; uid += 3; fid += len(g['layout']['fields'])
        assert (cid, uid, fid) == tuple(ns[k] for k in ('type_capacity', 'method_capacity', 'field_capacity'))
        rendered = R.S.render(records, sources, source['root_storage_plan']['spans'][0]['symbol'])
        assert rendered['code'].encode() == pin(source['code_assembly']).read_bytes()
        assert rendered['failure_storage'].encode() == pin(source['failure_storage_assembly']).read_bytes()
        sample = records[0]
        for label, mutate in [
            ('implementation Code identity', lambda g: g['contract']['implementation_member'].update(code_sha256='0' * 64)),
            ('caller PC identity', lambda g: g['contract']['source_instruction'].update(pc=999999)),
            ('method UID tail', lambda g: g['methods'][0].update(id=g['methods'][0]['id'] + 1)),
            ('mirror loader identity', lambda g: g['class_mirror'].update(loader=4294967295)),
        ]:
            bad = copy.deepcopy(sample); mutate(bad)

            def replay(bad=bad):
                R.S.F.verify_contract(sources, bad['contract'])
                R.S.normal_record(bad, pin(sample['class_file']).read_bytes(), sample['type_id'],
                                  sample['methods'][0]['id'], old['field_capacity'], mirror_authority=authority)
            reject(label, replay)

    candidates = [g for g in old['all_normal_additions'] if g['contract']['rule'] == R.P.F.RULE
                  and any(not f['reference'] for f in g['layout']['fields'])]
    assert candidates
    for g in candidates:
        raw = R.P.F.I.Source(pin(g['class_file']).read_bytes())
        R.P.checked_layout(g, raw.fields)
    sample = candidates[0]; raw = R.P.F.I.Source(pin(sample['class_file']).read_bytes())
    index = next(i for i, f in enumerate(sample['layout']['fields']) if not f['reference'])
    for label, mutate in [
        ('unqualified scalar rule', lambda v: v['contract'].update(rule='unqualified')),
        ('different generator', lambda v: v['origin']['generated'].update(generator='unqualified')),
        ('field offset changed', lambda v: v['layout']['fields'][index].update(offset=4294967295)),
        ('scalar changed to root', lambda v: v['layout']['fields'][index].update(reference=True)),
        ('scalar width changed', lambda v: v['layout']['fields'][index].update(storage_bytes=8)),
        ('root prefix changed', lambda v: v['layout'].update(reference_prefix=v['layout']['reference_prefix'] + 1)),
        ('payload extent changed', lambda v: v['layout'].update(payload_bytes=v['layout']['payload_bytes'] + 8)),
    ]:
        bad = copy.deepcopy(sample); mutate(bad)
        reject(label, lambda bad=bad: R.P.checked_layout(bad, raw.fields))

    helper = R.B.D.R.module('normal-lambda-primitive-runtime-source')
    checker, projector = helper.checked_layout, R.S.project_units
    sentinel = RuntimeError('controlled projector failure')
    try:
        def fail(*args, **kwargs):
            assert helper.checked_layout is R.P.checked_layout
            raise sentinel
        R.S.project_units = fail
        try:
            R.project_units()
        except RuntimeError as error:
            assert error is sentinel
        else:
            raise AssertionError('Projector failure not propagated')
        assert helper.checked_layout is checker

        def success(*args, **kwargs):
            assert helper.checked_layout is R.P.checked_layout
            return ['unchanged-plan'], dict(original_model=True)
        R.S.project_units = success
        plans, model = R.project_units()
        assert plans == ['unchanged-plan'] and model['original_model'] and helper.checked_layout is checker
    finally:
        R.S.project_units = projector
    for ref in source['inputs']:
        pin(ref)
    for module in (R, R.S, R.P, ASM):
        pin(A.artifact(module.__file__))
    pin(A.artifact(__file__))
    for ref in inputs:
        A.checked(ref)
    out = args.output.resolve()
    assert out.is_relative_to(ROOT / '.boom') and not out.exists()
    out.mkdir(parents=True)
    path = out / 'verification.json'
    path.write_text(json.dumps(dict(verified=True, source=sr, namespace=source['namespace'],
        static_candidates=len(records), retained_scalar_predicate_classes=len(candidates),
        complete_Class_Code_and_emitted_source_replay=True, rejected=rejected,
        checker_restored_on_success_and_failure=True, inputs=inputs, inputs_before_after_equal=True,
        Source_only=True, original_game_executed=False, full_game_ready=False), indent=2) + '\n', encoding='utf8')
    print(json.dumps(dict(verified=True, candidates=len(records), retained_classes=len(candidates),
                         refusals=len(rejected), receipt=A.artifact(path))), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    run(parser.parse_args())
