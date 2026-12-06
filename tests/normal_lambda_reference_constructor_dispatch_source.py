"""Run complete inherited selection checks for the constructor cohort.

The frozen suite's extra-interface assertion targets its earlier dataset.
Constructor interfaces can have only Object and their declared interface;
retain every selection and rejection check without inventing an extra holder.
"""
import argparse
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


OLD = load('reference_constructor_preserved_dispatch_tests', ROOT / 'tests/normal_lambda_inherited_dispatch_source.py')
F = load('reference_constructor_dispatch_test_projection', ROOT / 'scripts/normal-lambda-reference-constructor-source.py')
_run, SOURCE_INVERSE = F.BASE.project(OLD.run, [
    ("assert overridden;passed.append('every_actual_concrete_inherited_declaration_resolved_from_original_Class_and_type_index')",
     "assert actual;passed.append('every_actual_concrete_inherited_declaration_resolved_from_original_Class_and_type_index')"),
    ('case=overridden[0];g=', 'case=(overridden or actual)[0];g='),
], dict(__file__=__file__))


def run(args):
    source = json.loads(args.source.read_bytes())
    ns = json.loads(OLD.M.A.checked(source['namespace']).read_bytes())
    assert source['verified'] and not source['original_target_selection_pending']
    assert all(g['contract']['rule'] == F.RULE and g['contract']['implementation']['reference_kind'] == 8
               for g in ns['new_normal_additions'])
    _run(args)
    path = args.output / 'constructor-profile-verification.json'
    proof = dict(verified=True, source=OLD.artifact(args.source),
                 base_suite=OLD.artifact(OLD.__file__), suite=OLD.artifact(__file__),
                 complete_function_inverse=SOURCE_INVERSE,
                 result=OLD.artifact(args.output / 'verification.json'),
                 all_actual_candidates_kept=True, fabricated_extended_cases=False,
                 actual_game_executed=False, full_game_ready=False)
    with path.open('x', encoding='utf-8') as stream:
        json.dump(proof, stream, indent=2)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    run(parser.parse_args())
