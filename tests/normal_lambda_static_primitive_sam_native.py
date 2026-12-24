"""Execute typed SAM assembly with controlled callees and the full failure matrix."""
from pathlib import Path
import argparse, importlib.util

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


T = load('typed_SAM_frozen_native_matrix', ROOT / 'tests/normal_lambda_static_cohort_native.py')
H = load('typed_SAM_native_inverse', ROOT / 'scripts/normal-lambda-initializer-source.py')
F = load('typed_SAM_native_source', ROOT / 'scripts/normal-lambda-static-primitive-sam-source.py')

# Compare raw cells so that signed zeros, subnormals and NaN payloads are observable.
DOUBLE_BITS = (0, 0x8000000000000000, 0x7ff0000000000000, 0xfff0000000000000,
               0x7ff8123456789abc, 1)


def argument_cells(descriptors, objects, bits, iteration):
    cells, expected = [], []
    for i, (t, obj) in enumerate(zip(descriptors, objects, strict=True)):
        if F.C.reference(t):
            cell = value = T.ctypes.addressof(obj)
        elif t == 'D':
            cell = value = DOUBLE_BITS[(iteration + i) % len(DOUBLE_BITS)]
        else:
            assert t in ('I', 'Z')
            cell = 0xDEADBEEF00000000 | ((bits ^ (i * 0x13579BDF)) & 0xFFFFFFFF)
            value = cell & (1 if t == 'Z' else 0xFFFFFFFF)
        cells.append(cell)
        expected.append(value)
    return cells, expected


run, SOURCE_INVERSE = H.project(T.run, [
    ("selected=records if include_all else[g for g in records if g['contract']['rule']in(F.SHARED_RULE,F.E.RULE)]",
     "selected=records"),
    ("assert selected if include_all else len(selected)==6", "assert selected and include_all and all(F.primitive_sam_domain(g['contract'])for g in selected)"),
    ("dynamic=[ctypes.addressof(v)for v in dynamic_objects]",
     "dynamic=[];void_consumer=F.exact_void_consumer(p)"),
    ("for bits in patterns:\n            captured=arguments(bits)",
     "for iteration,bits in enumerate(patterns):\n            dynamic,normalized_dynamic=argument_cells(p['sam_arguments'],dynamic_objects,bits,iteration)\n            captured=arguments(bits)"),
    ("result==globals_['result'].value and list(target_argv)[:n+len(dynamic)]",
     "result==(0 if void_consumer else globals_['result'].value) and list(target_argv)[:n+len(dynamic)]"),
    ("==expected+dynamic and sum", "==expected+normalized_dynamic and sum"),
    ("good('nullable_reference_SAM',result==globals_['result'].value",
     "good('zero_SAM_arguments',result==(0 if void_consumer else globals_['result'].value)"),
    ("value=dict(verified=True,cases=cases,", "value=dict(verified=True,complete_case_source_inverse=SOURCE_INVERSE,typed_I_Z_SAM_arguments=True,double_patterns=DOUBLE_BITS if any('D' in g['contract']['sam_arguments'] for g in selected) else [],cases=cases,"),
    ("for path in(__file__,N.__file__", "for path in(__file__,CURRENT_FILE,H.__file__,N.__file__"),
], dict(F=F, H=H, CURRENT_FILE=__file__, argument_cells=argument_cells, DOUBLE_BITS=DOUBLE_BITS))
run.__globals__['SOURCE_INVERSE'] = SOURCE_INVERSE


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'compiled', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--all-sites', action='store_true')
    run(parser.parse_args())
