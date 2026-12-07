"""Replay original typed SAM Class semantics and the preserved mixed prefix."""
from pathlib import Path
import argparse, copy, importlib.util, types

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


T = load('typed_SAM_frozen_Source_checks', ROOT / 'tests/normal_lambda_static_retained_runtime_source.py')
R = load('typed_SAM_Source_runtime', ROOT / 'scripts/normal-lambda-static-primitive-sam-runtime-source.py')
H = load('typed_SAM_Source_inverse', ROOT / 'scripts/normal-lambda-initializer-source.py')
proxy = types.SimpleNamespace(**dict(R.__dict__, S=R))


def typed_class_checks(records):
    facts, rejected = [], []
    for g in records:
        p = g['contract']; assert R.F.primitive_sam_domain(p)
        blob = T.A.checked(g['class_file']).read_bytes(); raw = R.C.I.Source(blob)
        code = raw.code(raw.methods[2])['bytes']; ops = list(R.C.I.stream(code))
        loads = [op for op in ops if op['opcode'] in (21, 25)]
        assert len(loads) == len(p['sam_arguments'])
        for index, (descriptor, op) in enumerate(zip(p['sam_arguments'], loads), 1):
            assert op['operand']['Local'] == index and op['opcode'] == (25 if R.C.reference(descriptor) else 21)
        primitive = next(op for op in loads if op['opcode'] == 21)
        start = blob.find(code); assert start >= 0 and blob.count(code) == 1
        for label, at, value in [('reference load substituted for iload', primitive['pc'], 25),
                                  ('wrong primitive local', primitive['pc'] + 1, primitive['operand']['Local'] + 1)]:
            bad = bytearray(blob); bad[start + at] = value
            try:
                R.semantics(bytes(bad), p)
            except ValueError:
                rejected.append(label)
            else:
                raise AssertionError('Accepted ' + label)
        for unsupported in ('B', 'C', 'S', 'J', 'F', 'D'):
            bad = copy.deepcopy(p); bad['sam_arguments'][0] = unsupported
            assert not R.F.primitive_sam_domain(bad)
            rejected.append('unsupported SAM argument ' + unsupported)
        bad = copy.deepcopy(p); bad['ordinary_target']['CallerSensitive'] = True
        assert not R.F.primitive_sam_domain(bad); rejected.append('CallerSensitive expansion')
        facts.append(dict(type_id=g['type_id'], arguments=p['sam_arguments'], actual_loads=loads,
                          actual_Code_bytes=len(code), original_static_UID=p['implementation_member']['method']))
    return dict(verified=True, Class_programs=facts, rejected=rejected,
                original_Class_writer_and_independent_semantics_reused=True)


run, SOURCE_INVERSE = H.project(T.run, [
    ('scripts/normal-lambda-static-module-cohort-assembly.py', 'scripts/normal-lambda-static-primitive-sam-assembly.py'),
    ('checker, projector = helper.checked_layout, R.S.project_units', 'checker, projector = helper.checked_layout, R.S._project_units'),
    ('R.S.project_units = fail', 'R.S._project_units = fail'),
    ('R.S.project_units = success', 'R.S._project_units = success'),
    ('R.S.project_units = projector', 'R.S._project_units = projector'),
    ("    for ref in source['inputs']:", "    typed = typed_class_checks(records)\n    for ref in source['inputs']:"),
    ('for module in (R, R.S, R.P, ASM):', 'for module in (R, R.S.M, R.P, ASM, H):'),
    ('pin(A.artifact(__file__))', 'pin(A.artifact(__file__)); pin(A.artifact(CURRENT_FILE))'),
    ('path.write_text(json.dumps(dict(verified=True, source=sr, namespace=',
     'path.write_text(json.dumps(dict(verified=True, typed_argument_checks=typed, complete_Source_case_inverse=SOURCE_INVERSE, source=sr, namespace='),
], dict(R=proxy, H=H, typed_class_checks=typed_class_checks, CURRENT_FILE=__file__))
run.__globals__['SOURCE_INVERSE'] = SOURCE_INVERSE


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    run(parser.parse_args())
