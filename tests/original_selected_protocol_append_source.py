"""Check mixed diagnostic append with explicitly selected caller provenance."""
from pathlib import Path
import argparse
import importlib.util

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


BASE = load('selected_protocol_append_preserved_tests', ROOT / 'tests/original_protocol_diagnostic_source.py')
H = load('selected_protocol_append_inverse', ROOT / 'scripts/normal-lambda-initializer-source.py')


def selected_sites(rows):
    assert rows and all(row.get('caller_Code_selected') is True for row in rows), 'Every current caller must have selected original Code'
    return [{k: v for k, v in row.items() if k != 'caller_Code_selected'} for row in rows]


run, INVERSE = H.project(BASE.run, [
    ("result['original_sites']==proof['qualified_protocol_sites']", "result['original_sites']==selected_sites(proof['qualified_protocol_sites'])"),
    ('checked(artifact(__file__))', 'checked(artifact(__file__));checked(artifact(CURRENT_FILE));checked(artifact(H.__file__))'),
    ('rejected=rejected,\n        inputs=', 'rejected=rejected,complete_frozen_test_inverse=INVERSE,\n        inputs='),
], dict(selected_sites=selected_sites, CURRENT_FILE=__file__, H=H))
run.__globals__['INVERSE'] = INVERSE


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'output'):
        parser.add_argument('--'+name, type=Path, required=True)
    run(parser.parse_args())
