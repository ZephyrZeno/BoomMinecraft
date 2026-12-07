"""Check retirement of fulfilled factories without adding original Java Code."""
from pathlib import Path
import argparse, importlib.util

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


T = load('factory_retirement_frozen_checks', ROOT / 'tests/original_diagnostic_retirement_source.py')
H = load('factory_retirement_inverse', ROOT / 'scripts/normal-lambda-initializer-source.py')


def factory_delta(source, namespace_ref):
    assert source['verified'] and source['Source_only'] and source['namespace'] == namespace_ref
    assert source['no_new_original_Code'] is True and source['methods'] > 0
    T.A.checked(source['new_original_Source'])
    return dict(removed_diagnostic_symbols=[], new_diagnostic_symbols=[])


run, SOURCE_INVERSE = H.project(T.run, [
    ("factories={g['contract']['binding_label']:g for g in ns['new_normal_additions']};symbols=original['source_delta']['removed_diagnostic_symbols']+sorted(factories);allowed=set(factories)&set(original['source_delta']['new_diagnostic_symbols'])",
     "delta=factory_delta(original,nref);factories={g['contract']['binding_label']:g for g in ns['new_normal_additions']};symbols=delta['removed_diagnostic_symbols']+sorted(factories);allowed=set(factories)&set(delta['new_diagnostic_symbols'])"),
    ("small=symbols[:4]+sorted(factories)[:4]", "small=list(dict.fromkeys(symbols[:4]+sorted(factories)[:4]))"),
    ("'eight real stops equal frozen per-symbol output'", "'actual fulfilled factory stops equal frozen per-symbol output'"),
    ("inputs=[oref,nref,previous,A.artifact(S.__file__),A.artifact(__file__)]",
     "inputs=[oref,nref,previous,A.artifact(S.__file__),A.artifact(__file__),A.artifact(CURRENT_FILE),A.artifact(H.__file__)]"),
    ("result=dict(verified=True,original_Source=oref,", "result=dict(verified=True,complete_case_source_inverse=SOURCE_INVERSE,original_Source=oref,"),
], dict(factory_delta=factory_delta, CURRENT_FILE=__file__, H=H))
run.__globals__['SOURCE_INVERSE'] = SOURCE_INVERSE


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('original', 'namespace', 'diagnostics', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    run(parser.parse_args())
