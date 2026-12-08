"""Validate source-bound instance Lambda support; no assembler or guest calls."""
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


def check(condition, message):
    if not condition:
        raise ValueError(message)


def run(args):
    spec = importlib.util.spec_from_file_location('captured_instance_support', args.api)
    api = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(api)
    namespace = json.loads(args.namespace.read_bytes())
    carrier = json.loads(args.compiler_model.read_bytes())
    field_metadata = getattr(args, 'field_metadata', [])
    views = [dict(artifact=artifact(path), document=json.loads(path.read_bytes())) for path in field_metadata]
    original_render = api.definition_assembly_captured_reference_lambda
    def render(*values):
        return original_render(*values, field_metadata_views=views)
    text = render(namespace, carrier, args.epoch, args.token, args.root_symbol)
    cases = []
    for slot, compiled in zip(namespace['slots'], carrier['slots']):
        typ = slot['type_id']
        methods = {m['ordinal']: m for m in compiled['methods']}
        check(set(methods) == {0, 1}, 'Expected two real original instance methods')
        ctor, run = methods[0], methods[1]
        check(ctor['access'] == 2 and ctor['name'] == '<init>' and ctor['code_length'] == 15 and
              run['access'] == 1 and run['name'] == 'run' and run['code_length'] == 12,
              'The captured methods were changed into static bodies or a factory')
        check(ctor['reference_maps'][0]['local_slots'] == [0, 1, 2] and
              run['reference_maps'][0]['local_slots'] == [0], 'The implicit receiver or captures lost roots')
        call_map = next(r for r in run['reference_maps'] if r['pc'] == 8)
        check(call_map['operand_values'] == [0, 1], 'Original static call must root both capture arguments')
        check('call boom_m42386\n' in ctor['assembly'] and 'call boom_m66198\n' in run['assembly'],
              'Real original constructor or CallerSensitive entry was bypassed')
        check(f'boom_layout{typ} DWORD 04F424A43h,2\n QWORD 16\n DWORD 2,2\n' in text,
              'Expected the complete two-reference ordinary instance layout')
        check(f'boom_derived_ancestors{typ} QWORD OFFSET boom_t4591,OFFSET boom_t5850\n' in text,
              'Original interface assignability was dropped')
        check(f'boom_class{typ} DWORD 0434C4153h,2,0,0\n QWORD 0\n DWORD {typ},0\n QWORD 0,0,0,0\n' in text,
              'NoWork must keep an independent, initially uninitialized descriptor')
        check(f'boom_m{ctor["method_uid"]} PROC' not in text and f'boom_m{run["method_uid"]} PROC' not in text,
              'Support data must not replace either Java method body')
        cases.append(dict(case='actual_instance_definition_' + str(typ), verified=True))
    check(args.root_symbol not in text and 'boom_s' not in text and 'boom_field_map' not in text,
          'This profile must not define or reference static roots or duplicate FMAP providers')
    check(render(namespace, carrier, args.epoch, args.token, 'boom_unused_NoWork_root_symbol') == text,
          'Unused root API parameter changed a NoWork definition')

    def rejected(name, mutation, renderer=render):
        ns, model = copy.deepcopy(namespace), copy.deepcopy(carrier)
        mutation(ns, model)
        try:
            renderer(ns, model, args.epoch, args.token, args.root_symbol)
        except (ValueError, KeyError):
            cases.append(dict(case=name, verified=True, rejected=True))
            return
        raise ValueError('Invalid instance-Lambda support accepted: ' + name)

    rejected('old_flags10_policy', lambda n, m: n.update(flags=10))
    rejected('missing_explicit_profile', lambda n, m: n.pop('definition_profile'))
    rejected('null_lookup_host', lambda n, m: n.update(lookup_type=0))
    rejected('boolean_lookup_host', lambda n, m: n.update(lookup_type=True))
    rejected('lookup_outside_original_namespace', lambda n, m: n.update(lookup_type=n['old_type_capacity']))
    rejected('compiler_lookup_host_substitution', lambda n, m: m.update(lookup_type_id=n['lookup_type'] + 1))
    rejected('domain_lookup_host_substitution', lambda n, m: m['definition_domain'].update(lookup_type_id=n['lookup_type'] + 1))
    rejected('slot_lookup_host_substitution', lambda n, m: n['slots'][0].update(lookup_type=n['lookup_type'] + 1))
    rejected('different_slot_profile', lambda n, m: n['slots'][0].update(definition_profile='lambdaform-mh'))
    rejected('ClassData_not_NULL', lambda n, m: m.update(class_data_type_id=4925))
    rejected('definition_ClassData_not_NULL', lambda n, m: m['slots'][0]['definition'].update(class_data_present=True))
    rejected('static_root_invention', lambda n, m: m['slots'][0].update(static_symbol='boom_fake_D0'))
    rejected('initializer_invention', lambda n, m: n['slots'][0].update(initializer='boom_fake_clinit'))
    rejected('NoWork_preinitialized_state_model', lambda n, m: n['slots'][0]['class_mirror'].update(flags=3))
    rejected('loader_erased_to_bootstrap', lambda n, m: n['slots'][0]['class_mirror'].update(loader=0))
    rejected('access_alias_changes_java_caller', lambda n, m: m['slots'][0]['caller_identity'].update(Java_caller='lookup_host'))
    rejected('Hidden_flag_invention', lambda n, m: n['slots'][0]['methods'][1].update(frame_flags=20))
    rejected('ForceInline_invention', lambda n, m: m['slots'][0]['caller_identity'].update(add_ForceInline=True))
    rejected('lost_interface', lambda n, m: n['slots'][0]['type'].update(ancestors=[4591]))
    rejected('lost_capture_root', lambda n, m: n['slots'][0]['layout'].update(reference_prefix=1))
    rejected('overlapping_capture', lambda n, m: n['slots'][0]['fields'][1].update(offset=0))
    rejected('wrong_field_width', lambda n, m: n['slots'][0]['fields'][0].update(width=4))
    rejected('wrong_field_identity', lambda n, m: m['slots'][0]['definition']['fields'].reverse())
    rejected('another_slot_field_metadata', lambda n, m: next(
        b for b in m['slots'][0]['bindings'] if b['kind'] == 'OwnInstanceField').update(metadata_pointer='/slots/1'))
    rejected('another_source_field_metadata', lambda n, m: next(
        b for b in m['slots'][0]['bindings'] if b['kind'] == 'OwnInstanceField')['metadata']['digest'].update(sha256='0' * 64))
    rejected('original_Class_relabel_of_own_field', lambda n, m: next(
        b for b in m['slots'][0]['bindings'] if b['kind'] == 'OwnInstanceField').update(kind='InstanceField'))
    rejected('wrong_Object_constructor', lambda n, m: next(
        b for b in m['slots'][0]['bindings'] if b['kind'] == 'NormalConstructor').update(method_uid=0))
    rejected('constructor_as_static', lambda n, m: m['slots'][0]['methods'][0].update(access=8))
    rejected('run_as_static', lambda n, m: m['slots'][0]['methods'][1].update(access=8))
    rejected('wrong_Source_Code', lambda n, m: m['slots'][0]['methods'][1].update(original_code_sha256='0' * 64))
    rejected('wrong_original_call_PC', lambda n, m: m['slots'][0]['normal_calls'][1].update(pc=9))
    rejected('wrong_original_call_entry', lambda n, m: m['slots'][0]['normal_calls'][1].update(entry_symbol='boom_fake_load'))
    rejected('Code0_body_substitution', lambda n, m: next(
        b for b in m['slots'][0]['bindings'] if b['kind'] == 'NormalStatic').update(kind='SignaturePolymorphic'))
    for fn in (api.definition_assembly, api.definition_assembly_mh_mixed,
               api.definition_assembly_mh_static_entry, api.definition_assembly_injected_invoker):
        rejected('old_domain_' + fn.__name__, lambda n, m: None, fn)
    if views:
        legacy = copy.deepcopy(carrier)
        for compiled in legacy['slots']:
            for binding in compiled['bindings']:
                if binding['kind'] == 'OwnInstanceField':
                    binding['metadata'] = legacy['namespace']
        check(original_render(namespace, legacy, args.epoch, args.token, args.root_symbol) == text,
              'Bounded view changed legacy NoWork assembly')
        rejected('bounded_view_not_supplied', lambda n, m: None, original_render)
        mutations = [
            ('bounded_view_namespace_substitution', lambda v: v[0]['document']['namespace']['digest'].update(sha256='0'*64)),
            ('bounded_view_missing_slot', lambda v: v[0]['document']['slots'].pop()),
            ('bounded_view_aliased_slot', lambda v: v[0]['document']['slots'][1].update(type_id=v[0]['document']['slots'][0]['type_id'])),
            ('bounded_view_different_Class', lambda v: v[0]['document']['original_captured_Class']['digest'].update(sha256='0'*64)),
            ('bounded_view_wrong_layout', lambda v: v[0]['document']['slots'][0]['layout'].update(reference_prefix=0)),
            ('bounded_view_duplicate_authority', lambda v: v.append(copy.deepcopy(v[0]))),
        ]
        for name, mutate in mutations:
            altered=copy.deepcopy(views);mutate(altered)
            def alternate(n,m,epoch,token,root):
                return original_render(n,m,epoch,token,root,field_metadata_views=altered)
            rejected(name, lambda n,m: None, alternate)
    return text, cases


def main(args):
    args.output.mkdir(parents=True, exist_ok=False)
    paths = [__file__, args.api, args.namespace, args.compiler_model, *getattr(args, 'field_metadata', [])]
    inputs = [artifact(p) for p in paths]
    text, cases = run(args)
    check(inputs == [artifact(ref['path']) for ref in inputs], 'Direct source inputs changed')
    asm = args.output / 'definition-data.asm'
    asm.write_text(text, encoding='utf-8', newline='\n')
    receipt = args.output / 'verification.json'
    receipt.write_text(json.dumps(dict(verified=True, case_count=len(cases), cases=cases,
        assembly=artifact(asm), inputs=inputs, inputs_before_after_equal=True,
        original_Java_execution_claim=False, ML64_LINK_Guest=False,
        scope='Source, reservation, caller-frame and reference-map checks only; runtime constructor resolution remains independent.'),
        indent=2) + '\n', encoding='utf-8', newline='\n')
    print(json.dumps(artifact(receipt)), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--api', type=Path, default=ROOT / 'scripts/derived-hidden-support-source.py')
    for name in ('namespace', 'compiler-model', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--field-metadata', type=Path, action='append', default=[])
    parser.add_argument('--epoch', type=int, required=True)
    parser.add_argument('--token', type=int, required=True)
    parser.add_argument('--root-symbol', required=True)
    main(parser.parse_args())
