"""Source-named LF static-entry, original array stores and typed Basic checks."""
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
    with path.open('rb') as stream:
        sha = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=sha))


def check(value, message):
    if not value:
        raise ValueError(message)


def run(args):
    spec = importlib.util.spec_from_file_location('static_entry_source', args.api)
    api = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(api)
    namespace = json.loads(args.namespace.read_bytes())
    model = json.loads(args.compiler_model.read_bytes())
    text = api.definition_assembly_mh_static_entry(namespace, model, args.epoch, args.token, args.root_symbol)
    cases = []
    for compiled in model['slots']:
        typ = compiled['definition']['runtime_type_id']
        entry, = [m for m in compiled['methods'] if not m['name'].startswith('<')]
        site, = compiled['call_sites']
        check(entry['name'] == 'collector' and entry['code_length'] == 37,
              'Expected the actual original collector Code')
        maps = {row['pc']: row for row in entry['reference_maps']}
        check(maps[13]['operand_values'] == [0], 'The I argument must not be an oop root')
        for pc in (28, 33):
            check(maps[pc]['local_slots'] == [0, 1, 2, 3, 4] and maps[pc]['operand_values'] == [0, 2],
                  'Original AASTORE must root the array/value and exclude its I index')
        check(maps[36]['operand_values'] == [0], 'The array result remains an oop')
        check(site['user_parameter_type_ids'] == [109940] and site['raw_argument_count'] == 2 and
              site['return_type_id'] == 4591 and site['invocation_descriptor'] == '(I)Ljava/lang/Object;',
              'Basic must keep exact I and its original MH receiver')
        field, = [b for b in compiled['bindings'] if b['kind'] == 'InstanceField']
        check((field['holder'], field['field_id'], field['declared_slot'], field['offset']) == (4874, 28433, 0, 32),
              'Original Species_L field was replaced by another Species shape')
        array, = compiled['retained_arrays']
        check((array['descriptor'], array['runtime_type_id'], array['component_type_id']) ==
              ('[Ljava/lang/Object;', 58257, 4591), 'Expected the retained original Object array')
        check(f"boom_derived_sigpoly_types_{typ}_{site['constant']} DWORD 109940\n" in text,
              'Site64 erased the I parameter')
        cases.append(dict(case='actual_collector_' + str(typ), verified=True))

    def rejected(name, mutate, renderer=None):
        ns, carrier = copy.deepcopy(namespace), copy.deepcopy(model)
        mutate(ns, carrier)
        fn = renderer or api.definition_assembly_mh_static_entry
        try:
            fn(ns, carrier, args.epoch, args.token, args.root_symbol)
        except ValueError:
            cases.append(dict(case=name, verified=True, rejected=True))
            return
        raise ValueError('Invalid static-entry source accepted: ' + name)

    def rename(ns, carrier, name):
        for method in ns['slots'][0]['methods'] + carrier['slots'][0]['methods']:
            if method['name'] == 'collector':
                method['name'] = name

    for name in ('', '.bad', 'bad;', '[bad', 'bad/name', '<init>', 'bad>', 'bad\0name'):
        rejected('invalid_name_' + repr(name), lambda n, m, name=name: rename(n, m, name))
    rejected('missing_explicit_namespace_profile', lambda n, m: n.pop('definition_profile'))
    rejected('different_reserved_slot_profile', lambda n, m: n['slots'][0].update(definition_profile='lambdaform-mh'))

    def reordered(ns, carrier):
        for method in ns['slots'][0]['methods'] + carrier['slots'][0]['methods']:
            method['ordinal'] = 1 - method['ordinal']
        carrier['slots'][0]['definition']['methods'].reverse()
    rejected('changed_original_method_ordinals', reordered)
    rejected('I_erased_to_Object', lambda n, m: m['slots'][0]['call_sites'][0].update(user_parameter_type_ids=[4591]))
    rejected('lost_implicit_MH', lambda n, m: m['slots'][0]['call_sites'][0].update(raw_argument_count=1))
    rejected('wrong_Basic_mode', lambda n, m: m['slots'][0]['call_sites'][0].update(mode=1))
    rejected('wrong_native_declaration', lambda n, m: m['slots'][0]['call_sites'][0].update(original_declaration_uid=46744))
    rejected('ordinary_Code0_substitution', lambda n, m: next(
        b for b in m['slots'][0]['bindings'] if b['kind'] == 'SignaturePolymorphic').update(kind='NormalVirtual'))
    rejected('different_retained_array_component', lambda n, m: m['slots'][0]['retained_arrays'][0].update(component_type_id=4941))
    rejected('primitive_array_substitution', lambda n, m: m['slots'][0]['retained_arrays'][0].update(descriptor='[I'))
    rejected('fresh_identity_as_original_array', lambda n, m: m['slots'][0]['retained_arrays'][0].update(runtime_type_id=n['slots'][0]['type_id']))
    rejected('bad_array_proof', lambda n, m: m['slots'][0]['retained_arrays'][0]['source_proof']['digest'].update(sha256='0'))
    for function in (api.definition_assembly, api.definition_assembly_mh_mixed, api.definition_assembly_mh_delegate,
                     api.definition_assembly_dmh, api.definition_assembly_dmh_special):
        rejected('old_profile_' + function.__name__, lambda n, m: None, function)
    return text, cases


def main(args):
    args.output.mkdir(parents=True, exist_ok=False)
    inputs = [artifact(p) for p in (__file__, args.api, args.namespace, args.compiler_model)]
    text, cases = run(args)
    check(inputs == [artifact(ref['path']) for ref in inputs], 'Source inputs changed during validation')
    assembly = args.output / 'definition-data.asm'
    assembly.write_text(text, encoding='utf8', newline='\n')
    proof = args.output / 'verification.json'
    proof.write_text(json.dumps(dict(verified=True, case_count=len(cases), cases=cases,
        assembly=artifact(assembly), inputs=inputs, inputs_before_after_equal=True,
        scope='Source/type/root-map validation only; original Java body execution is not claimed.',
        ML64_LINK_or_Guest=False), indent=2) + '\n', encoding='utf8', newline='\n')
    print(json.dumps(artifact(proof)), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--api', type=Path, default=ROOT / 'scripts/derived-hidden-support-source.py')
    for name in ('namespace', 'compiler-model', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--epoch', type=int, required=True)
    parser.add_argument('--token', type=int, required=True)
    parser.add_argument('--root-symbol', required=True)
    main(parser.parse_args())
