"""Run mature static Lambda ABI tests with explicitly named failure banks."""
from pathlib import Path
import argparse, importlib.util

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


T = load('static_named_bank_frozen_native_cases', ROOT / 'tests/normal_lambda_static_cohort_native.py')
H = load('static_named_bank_complete_inverse', ROOT / 'scripts/normal-lambda-initializer-source.py')
run, SOURCE_INVERSE = H.project(T.run, [
    ("u['role'].endswith('Lambda-failure-roots')", "u['role'].endswith('-failure-roots')"),
    ("value=dict(verified=True,cases=cases,", "value=dict(verified=True,complete_case_source_inverse=SOURCE_INVERSE,cases=cases,"),
    ("for path in(__file__,N.__file__", "for path in(__file__,CURRENT_FILE,H.__file__,N.__file__"),
], dict(H=H, CURRENT_FILE=__file__))
run.__globals__['SOURCE_INVERSE'] = SOURCE_INVERSE


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'compiled', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--all-sites', action='store_true')
    run(parser.parse_args())
