"""Bind constructor-stop retirement to one Code unit in a mixed batch.

The original retirement and refusal checks are preserved. Other units in the
batch are not treated as Java Code or substituted for the selected Code unit.
"""
from pathlib import Path
import argparse
import importlib.util

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


T = load('constructor_batch_retirement_checks', ROOT / 'tests/original_constructor_pending_retirement_source.py')
H = load('constructor_batch_retirement_inverse', ROOT / 'scripts/normal-lambda-initializer-source.py')
run, SOURCE_INVERSE = H.project(T.run, [
    ("unit,=code['units'];supplied=", "unit,=[u for u in code['units']if u['role']==receipt['Code_unit_role']];assert unit['complete_COFF_equal'];supplied="),
    ("assert source['verified']and code['Source']==receipt['original_Source']",
     "assert source['verified']and json.loads(A.checked(code['Source']).read_bytes())['Source']==receipt['original_Source']and unit['assembly']['digest']==source['assembly']['digest']"),
    ('A.artifact(__file__),A.artifact(F.__file__),A.artifact(F.HELPER)]',
     "code['Source'],A.artifact(__file__),A.artifact(F.__file__),A.artifact(F.HELPER),A.artifact(CURRENT_FILE),A.artifact(H.__file__)]"),
    ('dict(verified=True,retirement=receipt_ref,',
     'dict(verified=True,complete_case_source_inverse=SOURCE_INVERSE,retirement=receipt_ref,'),
], dict(H=H, CURRENT_FILE=__file__))
run.__globals__['SOURCE_INVERSE'] = SOURCE_INVERSE


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('retirement', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    run(parser.parse_args())
