"""Finite exact-scalar metadata checks; no Lambda ASM or guest execution.

The previous Source module is an explicit SHA-pinned input. Small declaration
fixtures compare complete UFMP Source output for its old ref/Z/I domain. A real
generated-record input separately checks the requested original-Class shape.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import zipfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


H = load('scalar_runtime_current', ROOT / 'scripts/normal-lambda-primitive-runtime-source.py')
P = load('scalar_runtime_Class_writer', ROOT / 'scripts/normal-lambda-exact-primitive-source.py')
U = load('scalar_runtime_original_UFMP', ROOT / 'scripts/verify-batch-unsafe-fields.py')


def prepare_fixture(captures, path, *, private=False):
    layout = P.capture_layout(captures)
    contract = dict(rule='normal-lambda-own-private-special-normalized-reference-z-v1' if private else P.RULE,
                    implementation=dict(reference_kind=7 if private else 6, interface=False,
                                        owner='fixture/Host', name='target', descriptor='(' + ''.join(captures) + ')Ljava/lang/Object;'),
                    normalized_invocation_kind=5, primitive_type_adaptation='exact_descriptor_identity_only',
                    generated_name='fixture/Generated', interface=dict(name='fixture/Supplier'), captures=captures,
                    factory_descriptor='(' + ''.join(captures) + ')Lfixture/Supplier;', sam_name='get',
                    sam_descriptor='()Ljava/lang/Object;', sam_arguments=[], instantiated_arguments=[],
                    implementation_result='Ljava/lang/Object;', instantiated_result='Ljava/lang/Object;', sam_result='Ljava/lang/Object;')
    raw = P.generated_class(contract)
    path.write_bytes(raw)
    record = dict(contract=contract, class_id=1, type_id=1, class_file=H.artifact(path),
                  origin=dict(sha256=hashlib.sha256(raw).hexdigest()),
                  layout=dict(abi=2, payload_bytes=layout['payload_bytes'], reference_prefix=layout['reference_prefix'],
                              fields=[dict(id=i, **field) for i, field in enumerate(layout['fields'])]))
    return record, P.I.Source(raw)


def source_output(api, rows, arena, ranges):
    return ('OPTION CASEMAP:NONE\n' + api.names_body(arena) + api.ranges_body(ranges) + api.pages_body((len(rows) + 1023) // 1024)
            + ''.join(api.field_page(rows, page) for page in range((len(rows) + 1023) // 1024)) + 'END\n').encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--previous-source', type=Path, required=True)
    parser.add_argument('--previous-source-sha256', required=True)
    parser.add_argument('--generated-record', type=Path, required=True)
    parser.add_argument('--receipt', type=Path, required=True)
    args = parser.parse_args()
    out = args.receipt.resolve()
    H.require(out.is_relative_to(ROOT / '.boom') and not out.exists(), 'Fresh ignored Source test receipt')
    previous_ref = H.artifact(args.previous_source)
    H.require(previous_ref['digest']['sha256'] == args.previous_source_sha256, 'Exact previous Source bytes required')
    old = load('scalar_runtime_previous', args.previous_source.resolve())
    inputs = [H.artifact(path) for path in (__file__, H.__file__, P.__file__, P.C.__file__, P.S.__file__,
              P.INSTANCE.__file__, P.I.__file__, U.__file__, args.previous_source, args.generated_record)]
    record = json.loads(args.generated_record.read_bytes())
    inputs.append(record['class_file'])
    raw = P.I.Source(H.checked(record['class_file']).read_bytes())
    actual = H.checked_layout(record, raw.fields)
    independent = U.model([dict(id=0, origin=dict(sha256='0' * 64), fields=[
        dict(name='f' + str(i), descriptor=descriptor, access=0x1012)
        for i, descriptor in enumerate(['Z', 'B', 'C', 'S', 'I', 'J', 'F', 'D', 'Ljava/lang/Object;', '[I'])])], [], [], 1)[0]
    for item in independent:
        H.require(H.field_shape(item['descriptor']) == {key: item[key] for key in ('kind', 'storage_bytes', 'reference')},
                  'Exact scalar kind/width/reference must match the original UFMP reader')
    work = out.parent / (out.stem + '-fixtures')
    H.require(not work.exists(), 'Fresh Source fixture directory')
    work.mkdir(parents=True)
    index = work / 'original-field-index.zip'
    with zipfile.ZipFile(index, 'x') as archive:
        archive.writestr('fields.jsonl', b'')
        archive.writestr('names.json', '[]')
        archive.writestr('ranges.json', '[[0,0]]')
    summary = dict(unsafe_fields=dict(index=H.artifact(index)))
    legacy = []
    for ordinal, (captures, private) in enumerate([
        (['Ljava/lang/Object;'], False), (['Z', 'Ljava/lang/Object;'], True),
        (['I', 'Ljava/lang/Object;'], False), (['I', 'I', 'Ljava/lang/Object;'], False)]):
        g, source = prepare_fixture(captures, work / ('legacy-' + str(ordinal) + '.class'), private=private)
        manifest = dict(original_ranges=dict(types=1, fields=0), appended_ranges=dict(types=[1, 2], fields=[0, len(captures)]), generated=[g])
        before, after = old.field_inputs(summary, manifest, P.I), H.field_inputs(summary, manifest, P.I)
        H.require(before == after and source_output(old, *before) == source_output(H, *after),
                  'Complete old ref/Z/I metadata and small Source TU bytes must be unchanged')
        legacy.append(dict(captures=captures, full_metadata_equal=True, full_small_TU_bytes_equal=True,
                           Source_SHA256=hashlib.sha256(source_output(H, *after)).hexdigest()))
    all_scalars, source = prepare_fixture(['Z', 'B', 'C', 'S', 'I', 'J', 'F', 'D', 'Ljava/lang/Object;'], work / 'all-scalars.class')
    H.checked_layout(all_scalars, source.fields)
    manifest = dict(original_ranges=dict(types=1, fields=0), appended_ranges=dict(types=[1, 2], fields=[0, 9]), generated=[all_scalars])
    projected = H.field_inputs(summary, manifest, P.I)
    H.require([row['kind'] for row in projected[0]] == list(range(1, 10)), 'All exact scalar UFMP rows and reference row')
    (work / 'all-scalars-UFMP.asm').write_bytes(source_output(H, *projected))
    negatives = []
    def reject(label, action):
        try: action()
        except ValueError as error:
            negatives.append(dict(case=label, rejected=True, message=str(error))); return
        raise AssertionError('Scalar Source negative accepted: ' + label)
    for descriptor in ('V', 'Q', ''):
        reject('invalid_descriptor_' + repr(descriptor), lambda descriptor=descriptor: H.field_shape(descriptor))
    for label, change in [
        ('scalar_width', lambda g: g['layout']['fields'][0].update(storage_bytes=4)),
        ('scalar_alignment', lambda g: g['layout']['fields'][0].update(offset=1)),
        ('reference_prefix', lambda g: g['layout'].update(reference_prefix=0)),
        ('payload_bytes', lambda g: g['layout'].update(payload_bytes=g['layout']['payload_bytes'] + 1)),
        ('boxing_or_conversion', lambda g: g['contract'].update(primitive_type_adaptation='boxing')),
        ('nonstatic_handle', lambda g: g['contract']['implementation'].update(reference_kind=5)),
        ('unverified_rule', lambda g: g['contract'].update(rule='unqualified-scalar-shape')),
        ('private_domain_still_Z_only', lambda g: g['contract'].update(rule='normal-lambda-own-private-special-normalized-reference-z-v1')),
    ]:
        mutant = copy.deepcopy(record); change(mutant)
        reject(label, lambda mutant=mutant: H.checked_layout(mutant, raw.fields))
    changed_declaration = copy.deepcopy(raw.fields); changed_declaration[0]['descriptor'] = 'D' if raw.fields[0]['descriptor'] != 'D' else 'J'
    reject('declared_descriptor_identity', lambda: H.checked_layout(record, changed_declaration))
    for item in inputs:
        H.require(H.artifact(item['path']) == item, 'Source test input changed')
    result = dict(schema='normal_lambda_exact_scalar_runtime_Source_tests_v1', verified=True, Source_only=True,
        groups_passed=5, negatives_rejected=len(negatives), negatives=negatives, inputs=inputs, inputs_before_after_equal=True,
        original_UFMP_enum_crosscheck=True, previous_ref_Z_I_Source=legacy,
        current_generated_record=H.artifact(args.generated_record), actual_record_shapes=actual,
        capture_layout=record['layout'], all_scalar_metadata_Source_fixture=True,
        test_scope='Original UFMP enum, exact declaration/layout checks, small metadata/TU legacy equality, and explicit real generated-Class metadata. No runtime or machine-domain admission.',
        runtime19_projector_invocations=0, ML_LINK_Native_JVM_GPU_Git_executed=False, full_game_ready=False)
    out.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(dict(verified=True, groups=5, negatives=len(negatives), receipt=H.artifact(out))), flush=True)


if __name__ == '__main__': main()
