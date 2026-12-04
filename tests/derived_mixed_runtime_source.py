"""Validate interleaved ordinary/hidden metadata against actual Class inputs."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    sys.modules[name] = value
    spec.loader.exec_module(value)
    return value


def check(value, message):
    if not value:
        raise AssertionError(message)


def run(args):
    A = load('mixed_runtime_under_test', ROOT / 'scripts/derived-class-runtime-source.py')
    N = A.R.module('derived-class-namespace-source')
    namespace = N.read(N.artifact(args.namespace))
    old = N.read(namespace['old_namespace'])
    prefix = N.read(namespace['base_prefix'])
    view = N.read(N.artifact(args.context))
    metadata = N.read(view['metadata'])
    parent = N.read(namespace['parent'])
    check(view['actual_parent'] == namespace['parent'] and view['view_only'] and
          all(parent['objects'].count(row['object']) == 1 for row in metadata['units']),
          'Actual image and unique effective source owners required')
    blob = N.checked(namespace['class_file']).read_bytes()
    hidden, ordinary = old['all_slots'], old['all_normal_additions']
    check(hidden and ordinary and max(row['type_id'] for row in hidden) >
          min(row['type_id'] for row in ordinary), 'Actual interleaved tail required')
    fields = [field for row in ordinary for field in row['layout']['fields']]
    check(any(field['reference'] for field in fields) and any(not field['reference'] for field in fields),
          'Retained reference and scalar layouts required')
    before = hashlib.sha256(json.dumps([namespace, old, prefix], sort_keys=True).encode()).hexdigest()

    def prepare(ns, hs, normal):
        return A._prepare({}, prefix, hs, ns, blob, metadata['units'], prior_ordinary=normal)

    current, capacities = prepare(namespace, hidden, ordinary)
    expected = dict(types=namespace['old_type_capacity'], fields=namespace['old_field_capacity'],
                    methods=namespace['old_method_capacity'])
    check(capacities == expected and current['prior_slots'] ==
          sorted(hidden + ordinary, key=lambda row: row['type_id']), 'Exact full mixed capacities and ordering')
    check(hashlib.sha256(json.dumps([namespace, old, prefix], sort_keys=True).encode()).hexdigest() == before,
          'Source inputs mutated')
    cases = []

    def reject(name, change, reason):
        ns, hs, normal = copy.deepcopy(namespace), copy.deepcopy(hidden), copy.deepcopy(ordinary)
        change(ns, hs, normal)
        try:
            prepare(ns, hs, normal)
        except ValueError as error:
            check(reason in str(error), name + ' failed for an unintended reason ' + str(error))
            cases.append(dict(name=name, reason=str(error)))
        else:
            raise AssertionError('Accepted ' + name)

    def ordinary_change(change):
        def mutate(ns, hs, normal):
            change(normal[0])
            ns['all_normal_additions'] = copy.deepcopy(normal)
        return mutate

    reject('missing-retained-hidden', lambda ns, hs, normal: hs.pop(), 'Complete reserved-definition lineage differs')
    reject('missing-retained-ordinary', lambda ns, hs, normal: normal.pop(), 'Complete retained ordinary lineage differs')
    reject('duplicate-retained-ordinary', lambda ns, hs, normal: normal.append(copy.deepcopy(normal[0])),
           'Complete retained ordinary lineage differs')
    reject('ordinary-Class-ID', ordinary_change(lambda row: row.update(class_id=row['class_id'] + 1)),
           'Retained ordinary Class identity/source differs')
    reject('ordinary-source-hash', ordinary_change(lambda row: row['origin'].update(sha256='0' * 64)),
           'Retained ordinary Class identity/source differs')
    reject('ordinary-type-name', ordinary_change(lambda row: row['type'].update(name='changed/Name')),
           'Retained ordinary Class identity/source differs')
    reject('ordinary-method-count', ordinary_change(lambda row: row['methods'].pop()),
           'Retained ordinary method count differs')
    for name, key, value in [('method-ID', 'id', 0), ('method-owner', 'class_id', 0),
                             ('method-Code', 'code_sha256', '0' * 64), ('method-length', 'code_length', 0),
                             ('method-frame', 'frame_flags', 0), ('method-access', 'access', 1),
                             ('method-name', 'name', 'changed'), ('method-descriptor', 'descriptor', '()V')]:
        reject(name, ordinary_change(lambda row, key=key, value=value: row['methods'][0].update({key: value})),
               'Retained ordinary method identity/Code/frame differs')
    reject('field-ID', ordinary_change(lambda row: row['layout']['fields'][0].update(id=0)),
           'Retained ordinary field cursor differs')
    reject('reference-prefix', ordinary_change(lambda row: row['layout'].update(reference_prefix=0)),
           'Exact naturally aligned scalar tail and reference-prefix payload differ')
    reject('field-width', ordinary_change(lambda row: row['layout']['fields'][0].update(storage_bytes=4)),
           'Capture declaration/UID order/width/reference/offset differs')

    # Existing hidden-only callers retain their default API and exact output model.
    legacy = N.read(N.artifact(args.legacy_namespace))
    legacy_old = N.read(legacy['old_namespace'])
    legacy_meta = N.read(N.read(legacy['parent'])['metadata_candidate'])
    legacy_inputs = ({}, N.read(legacy['base_prefix']), legacy_old['all_slots'], legacy,
                     N.checked(legacy['class_file']).read_bytes(), legacy_meta['units'])
    default, default_caps = A._prepare(*legacy_inputs)
    explicit, explicit_caps = A._prepare(*legacy_inputs, prior_ordinary=[])
    check({key: value for key, value in default.items() if key != 'raw'} ==
          {key: value for key, value in explicit.items() if key != 'raw'} and default_caps == explicit_caps and
          vars(default['raw']) == vars(explicit['raw']),
          'Legacy hidden-only default and explicit-empty outputs differ')
    inputs = [N.artifact(__file__), N.artifact(A.__file__), N.artifact(A.C.__file__),
              N.artifact(args.namespace), N.artifact(args.context), N.artifact(args.legacy_namespace),
              namespace['old_namespace'], namespace['base_prefix'], namespace['class_file'], view['metadata']]
    inputs += [row['class_file'] for row in ordinary]
    for ref in inputs:
        N.checked(ref)
    output = args.receipt.resolve()
    check(output.is_relative_to(ROOT / '.boom') and not output.exists(), 'Fresh ignored receipt required')
    with output.open('x', encoding='utf8', newline='\n') as stream:
        json.dump(dict(verified=True, mixed_hidden_records=len(hidden), mixed_ordinary_records=len(ordinary),
            expected_capacities=expected, legacy_default_exact=True, inputs=inputs,
            inputs_before_after_equal=True, rejected=cases, rejected_count=len(cases),
            full_projection_or_assembly_or_execution_assessed=False), stream, indent=2)
        stream.write('\n')
    print(json.dumps(dict(verified=True, rejected=len(cases), receipt=N.artifact(output))), flush=True)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ('namespace', 'context', 'legacy-namespace', 'receipt'):
        cli.add_argument('--' + name, type=Path, required=True)
    run(cli.parse_args())
