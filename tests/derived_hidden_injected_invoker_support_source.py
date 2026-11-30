"""Original named InjectedInvoker support, typed arrays and NoWork boundaries."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]


def artifact(path):
    path = Path(path).resolve(strict=True)
    with path.open('rb') as f:
        sha = hashlib.file_digest(f, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=sha))


def run(args):
    spec = importlib.util.spec_from_file_location('tested_injected_support', args.api)
    api = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(api)
    ns = json.loads(args.namespace.read_bytes())
    model = json.loads(args.compiler_model.read_bytes())
    source = json.loads(args.definition_source.read_bytes())
    if ns['definition_source'] != artifact(args.definition_source) or source['verified'] is not True:
        raise ValueError('Original definition source identity differs')
    if (source['class_file'], source['capture'], source['parent_build']) != (ns['class_file'], ns['capture'], ns['parent']):
        raise ValueError('Original capture/parent/Classfile does not bind this namespace')
    text = api.definition_assembly_injected_invoker(ns, model, args.epoch, args.token, args.root_symbol)
    cases = []
    if args.root_symbol in text or 'boom_hidden_failure' in text or '.data?' in text or 'boom_derived_initialize' in text:
        raise ValueError('NoWork support acquired a fabricated initializer or persistent root bank')
    for current in model['slots']:
        typ = current['definition']['runtime_type_id']
        descriptor = f'boom_class{typ} DWORD 0434C4153h,2,0,0\n QWORD 0\n DWORD {typ},0\n QWORD 0,0,0,0\n'
        if descriptor not in text:
            raise ValueError('NoWork Descriptor64 must start uninitialized with NULL initializer and cause-root')
        for site in current['call_sites']:
            vector = ','.join(map(str, site['user_parameter_type_ids']))
            expected = f"boom_derived_sigpoly_types_{typ}_{site['constant']} DWORD {vector}\n"
            if expected not in text or site['mode'] != 1 or 58257 not in site['user_parameter_type_ids']:
                raise ValueError('Exact invocation lost the full original Object array identity')
        cases.append(dict(case='independent_NoWork_and_original_Exact_' + str(typ), verified=True))
    reordered = copy.deepcopy(model)
    reordered['slots'].reverse()
    for current in reordered['slots']:
        current['methods'].reverse()
    if api.definition_assembly_injected_invoker(ns, reordered, args.epoch, args.token, args.root_symbol) != text:
        raise ValueError('Record ordering changed support output')
    cases.append(dict(case='compiler_record_order_independent', verified=True))

    def rejected(name, mutate, namespace=False):
        n, m = copy.deepcopy(ns), copy.deepcopy(model)
        mutate(n if namespace else m['slots'][0])
        try:
            api.definition_assembly_injected_invoker(n, m, args.epoch, args.token, args.root_symbol)
        except (ValueError, KeyError):
            cases.append(dict(case=name, verified=True, rejected=True))
            return
        raise ValueError('Invalid named definition accepted: ' + name)

    rejected('old_LF_flags', lambda n: n.update(flags=10), True)
    rejected('lost_raw_name', lambda n: n.update(raw_class_name='OtherName'), True)
    rejected('loader_substitution', lambda n: n['slots'][0]['class_mirror'].update(loader=0), True)
    rejected('module_substitution', lambda n: n['slots'][0]['class_mirror'].update(module=0), True)
    rejected('Class_hidden_flags_substitution', lambda n: n['slots'][0]['class_mirror'].update(flags=3), True)
    rejected('raw_access_substitution', lambda n: n['slots'][0]['class_mirror'].update(raw_access=48), True)
    rejected('static_field_reservation', lambda s: s['definition'].update(fields=[195039]))
    rejected('fabricated_clinit', lambda s: s.update(initializer_body='boom_fabricated_clinit'))
    rejected('fabricated_static_bank', lambda s: s.update(static_symbol='boom_fabricated_static'))
    rejected('defined_name_substitution', lambda s: s['definition_name'].update(requested_binary_name='other/Host$$InjectedInvoker'))
    rejected('erased_Object_array', lambda s: s['retained_arrays'][0].update(runtime_type_id=4591))
    rejected('missing_loader_resolution', lambda s: s['retained_arrays'][0].update(loader_resolution=None))
    rejected('Basic_mode_cannot_replace_Exact', lambda s: s['call_sites'][0].update(mode=2))
    rejected('wrong_full_array_signature', lambda s: s['call_sites'][0].update(invocation_descriptor='(Ljava/lang/Object;)Ljava/lang/Object;'))
    rejected('lost_implicit_MH', lambda s: s['call_sites'][0].update(raw_argument_count=1))
    rejected('ordinary_Code0_call', lambda s: s['bindings'][0].update(kind='NormalVirtual'))
    rejected('initializer_method_claim', lambda s: s['methods'][0].update(clinit_uses_body_entry=True))
    rejected('wrong_original_PC', lambda s: s['call_sites'][0]['occurrences'][0].update(PC=65535))
    rejected('missing_second_Exact_site', lambda s: s['call_sites'].pop())
    try:
        api.definition_assembly(ns, model, args.epoch, args.token, args.root_symbol)
    except ValueError:
        cases.append(dict(case='legacy_LF_domain_remains_closed', verified=True, rejected=True))
    else:
        raise ValueError('Legacy LF support accepted the named caller-sensitive policy')
    return text, cases


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--api', type=Path, default=ROOT / 'scripts/derived-hidden-support-source.py')
    for name in ('namespace', 'compiler-model', 'definition-source', 'output'):
        p.add_argument('--' + name, type=Path, required=True)
    p.add_argument('--epoch', type=int, required=True)
    p.add_argument('--token', type=int, required=True)
    p.add_argument('--root-symbol', required=True)
    args = p.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    inputs = [artifact(path) for path in (__file__, args.api, args.namespace, args.compiler_model, args.definition_source)]
    text, cases = run(args)
    if inputs != [artifact(ref['path']) for ref in inputs]:
        raise ValueError('Direct source inputs changed during verification')
    (args.output / 'definition-data.asm').write_text(text, encoding='utf8', newline='\n')
    result = dict(verified=True, cases=cases, case_count=len(cases), inputs=inputs,
                  assembly=artifact(args.output / 'definition-data.asm'), inputs_before_after_equal=True,
                  scope='Source support only; actual definition/runtime/caller-sensitive execution remains separate',
                  no_Java_field_writes=True, ML64_or_native_or_Guest=False)
    proof = args.output / 'verification.json'
    proof.write_text(json.dumps(result, indent=2) + '\n', encoding='utf8', newline='\n')
    print(json.dumps(artifact(proof)), flush=True)
