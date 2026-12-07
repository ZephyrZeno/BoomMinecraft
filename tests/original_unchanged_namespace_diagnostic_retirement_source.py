"""Replay method/contract retirements across original Class-state additions.

The actual parent's namespace must remain exact. Historical generated Classes
in that namespace are not new factory admissions. Class-state integration and
execution remain separate obligations; this test certifies only retirement.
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


T = load('unchanged_namespace_retirement_checks', ROOT / 'tests/original_diagnostic_retirement_source.py')
H = load('unchanged_namespace_retirement_inverse', ROOT / 'scripts/normal-lambda-initializer-source.py')
run, SOURCE_INVERSE = H.project(T.run, [
    ("factories={g['contract']['binding_label']:g for g in ns['new_normal_additions']};symbols=original['source_delta']['removed_diagnostic_symbols']+sorted(factories);allowed=set(factories)&set(original['source_delta']['new_diagnostic_symbols'])",
     "assert original['namespace']==nref and json.loads(A.checked(original['actual_parent']).read_bytes())['namespace']==nref;factories={};symbols=original['source_delta']['removed_diagnostic_symbols'];allowed=set()"),
    ("'eight real stops equal frozen per-symbol output'", "'sampled original stops equal frozen per-symbol output'"),
    ('inputs=[oref,nref,previous,A.artifact(S.__file__),A.artifact(__file__)]',
     'inputs=[oref,nref,previous,original[\'actual_parent\'],A.artifact(S.__file__),A.artifact(__file__),A.artifact(CURRENT_FILE),A.artifact(H.__file__)]'),
    ('result=dict(verified=True,original_Source=oref,',
     'result=dict(verified=True,complete_case_source_inverse=SOURCE_INVERSE,original_Source=oref,'),
], dict(H=H, CURRENT_FILE=__file__))
run.__globals__['SOURCE_INVERSE'] = SOURCE_INVERSE


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('original', 'namespace', 'diagnostics', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    run(parser.parse_args())
