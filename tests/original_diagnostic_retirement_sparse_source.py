"""Replay fulfilled original stops for cohorts with fewer than eight entries."""
from pathlib import Path
import argparse, importlib.util

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


T = load('sparse_retirement_frozen_checks', ROOT / 'tests/original_diagnostic_retirement_source.py')
H = load('sparse_retirement_inverse', ROOT / 'scripts/normal-lambda-initializer-source.py')
run, SOURCE_INVERSE = H.project(T.run, [
    ('small=symbols[:4]+sorted(factories)[:4]', 'small=list(dict.fromkeys(symbols[:4]+sorted(factories)[:4]))'),
    ("'eight real stops equal frozen per-symbol output'", "'all sampled real stops equal frozen per-symbol output'"),
    ('inputs=[oref,nref,previous,A.artifact(S.__file__),A.artifact(__file__)]',
     'inputs=[oref,nref,previous,A.artifact(S.__file__),A.artifact(__file__),A.artifact(CURRENT_FILE),A.artifact(H.__file__)]'),
    ('result=dict(verified=True,original_Source=oref,', 'result=dict(verified=True,complete_case_source_inverse=SOURCE_INVERSE,original_Source=oref,'),
], dict(H=H, CURRENT_FILE=__file__))
run.__globals__['SOURCE_INVERSE'] = SOURCE_INVERSE


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('original', 'namespace', 'diagnostics', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    run(parser.parse_args())
