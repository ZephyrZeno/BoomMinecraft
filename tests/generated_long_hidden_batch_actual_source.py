"""Replay real reservations and retained-array checks for all three families."""
from pathlib import Path
import argparse
import importlib.util
import json

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BASE = load('long_actual_retained_suite', ROOT/'tests/generated_mixed_hidden_batch_actual_source.py')
C = load('long_actual_coupling', ROOT/'scripts/generated-long-hidden-coupling-source.py')
B = C.B
_run, SUITE_SOURCE_INVERSE = B.F.H.project(BASE.run, [
    ("set(prep['source_families'])=={'typed','spread'}",
     "set(prep['source_families'])=={'typed','spread','long'}"),
    ('api.review_sites.__code__==C.T.review_sites.__code__',
     "(api._review_sites if schema==B.SCHEMAS['long'] else api.review_sites).__code__==C.BASE.T.review_sites.__code__"),
], dict(B=B, C=C, __file__=__file__))


def run(args):
    _run(args)
    file = args.output/'verification.json'
    result = json.loads(file.read_bytes())
    result.update(three_source_families_replayed=True, shared_suite_Source_inverse=SUITE_SOURCE_INVERSE)
    result['inputs'] += [B.F.A.artifact(BASE.__file__), B.F.A.artifact(__file__)]
    for pin in result['inputs']:
        B.F.A.checked(pin)
    file.write_text(json.dumps(result, indent=2) + '\n', encoding='utf8')
    print(json.dumps(dict(verified=True, cases=result['case_count'], receipt=B.F.A.artifact(file))), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('actual-context', 'preparation', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    run(parser.parse_args())
