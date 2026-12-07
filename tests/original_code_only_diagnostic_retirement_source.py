"""Run complete retirement checks for an unchanged-namespace Code-only batch."""
from pathlib import Path
import argparse, importlib.util

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


T = load('code_only_retirement_original_checks', ROOT / 'tests/original_diagnostic_retirement_source.py')
H = load('code_only_retirement_source_inverse', ROOT / 'scripts/normal-lambda-initializer-source.py')
run, SOURCE_INVERSE = H.project(T.run, [
    ("factories={g['contract']['binding_label']:g for g in ns['new_normal_additions']};symbols=original['source_delta']['removed_diagnostic_symbols']+sorted(factories);allowed=set(factories)&set(original['source_delta']['new_diagnostic_symbols'])",
     "assert original['namespace']==nref and not original['source_delta']['new_Class_states'];factories={};symbols=original['source_delta']['removed_diagnostic_symbols'];allowed=set()"),
    ("'eight real stops equal frozen per-symbol output'", "'real original method stops equal frozen per-symbol output'"),
    ('inputs=[oref,nref,previous,A.artifact(S.__file__),A.artifact(__file__)]',
     'inputs=[oref,nref,previous,A.artifact(S.__file__),A.artifact(__file__),A.artifact(CURRENT_FILE),A.artifact(H.__file__)]'),
    ('result=dict(verified=True,original_Source=oref,',
     'result=dict(verified=True,complete_case_source_inverse=SOURCE_INVERSE,original_Source=oref,'),
], dict(H=H, CURRENT_FILE=__file__))
run.__globals__['SOURCE_INVERSE'] = SOURCE_INVERSE


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('original', 'namespace', 'diagnostics', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    run(parser.parse_args())
