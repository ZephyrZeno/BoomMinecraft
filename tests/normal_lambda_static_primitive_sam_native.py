"""Execute real I/Z SAM assembly with the complete maintained failure matrix."""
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
run, SOURCE_INVERSE = H.project(T.run, [
    ("selected=records if include_all else[g for g in records if g['contract']['rule']in(F.SHARED_RULE,F.E.RULE)]",
     "selected=records"),
    ("assert selected if include_all else len(selected)==6", "assert selected and include_all and all(F.primitive_sam_domain(g['contract'])for g in selected)"),
    ("dynamic=[ctypes.addressof(v)for v in dynamic_objects]",
     """dynamic=[]
        def dynamic_values(bits):
            return [ctypes.addressof(v)if F.C.reference(t)else(0xDEADBEEF00000000|((bits^(i*0x13579BDF))&0xFFFFFFFF))
                    for i,(t,v)in enumerate(zip(p['sam_arguments'],dynamic_objects))]"""),
    ("for bits in patterns:\n            captured=arguments(bits)",
     "for bits in patterns:\n            dynamic=dynamic_values(bits);normalized_dynamic=[v if F.C.reference(t)else v&(1 if t=='Z'else 0xFFFFFFFF)for t,v in zip(p['sam_arguments'],dynamic)]\n            captured=arguments(bits)"),
    ("==expected+dynamic and sum", "==expected+normalized_dynamic and sum"),
    ("good('nullable_reference_SAM'", "good('zero_SAM_arguments'"),
    ("value=dict(verified=True,cases=cases,", "value=dict(verified=True,complete_case_source_inverse=SOURCE_INVERSE,typed_I_Z_SAM_arguments=True,cases=cases,"),
    ("for path in(__file__,N.__file__", "for path in(__file__,CURRENT_FILE,H.__file__,N.__file__"),
], dict(F=F, H=H, CURRENT_FILE=__file__))
run.__globals__['SOURCE_INVERSE'] = SOURCE_INVERSE


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'compiled', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--all-sites', action='store_true')
    run(parser.parse_args())
