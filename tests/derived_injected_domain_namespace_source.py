"""Exercise the mixed-ledger InjectedInvoker reservation API without emitting a namespace."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]


def require(value, message):
    if not value:
        raise AssertionError(message)


def load_api(path):
    spec = importlib.util.spec_from_file_location('injected_domain_namespace_under_test', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def stable_hash(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def run(parent, previous, capture, definition_source, context, receipt, api):
    output = receipt.resolve()
    require(output.is_relative_to(ROOT / '.boom') and not output.exists(), 'Fresh ignored test receipt required')
    cases_dir = output.with_name(output.stem + '-negative-inputs')
    require(not cases_dir.exists(), 'Fresh isolated negative-input directory required')
    A = load_api(api.resolve())
    refs = [A.artifact(path) for path in (parent, previous, capture, definition_source, context)]
    parent_ref, previous_ref, capture_ref, definition_ref, context_ref = refs
    build, old, request, proof, view = map(A.read, refs)
    metadata = A.read(view.get('metadata_candidate', view.get('metadata')))
    pe = A.read(view['actual_PE'])
    hidden, ordinary = A.occupancy(old)
    require(hidden and ordinary and ordinary[0]['layout']['fields'], 'Actual interleaved ledger and ordinary fields required')
    require(all(row['object'] in build['objects'] for row in metadata['units']), 'Actual effective metadata owner inputs')
    inputs = [A.artifact(__file__), A.artifact(api), A.artifact(A.S.__file__), *refs,
              view['actual_PE'], view.get('metadata_candidate', view.get('metadata'))]
    for value in (request['classfile'], proof['host']['class_file'], proof['host']['archive']):
        actual = A.artifact(value['path'])
        require(all(actual['digest'][key] == value['digest'][key] for key in ('size', 'sha256')),
                'Actual original Class/archive inputs')
        inputs.append(actual)
    positive = A.reserve(*refs, capacity=8)
    require(positive['all_slots'][:-8] == hidden and positive['all_normal_additions'] == ordinary
            and positive['normal_additions'] == ordinary, 'All original identity records remain exact')
    require(positive['slots'] == positive['all_slots'][-8:]
            and [row['type_id'] for row in positive['slots']] == list(range(old['type_capacity'], old['type_capacity'] + 8)),
            'Eight independent hidden identities follow the complete mixed type tail')
    require((positive['type_capacity'], positive['method_capacity'], positive['field_capacity']) ==
            (old['type_capacity'] + 8, old['method_capacity'] + 16, old['field_capacity']), 'Exact independent capacities')
    require(positive['templates'][:-1] == old['templates'] and len(positive['templates']) == len(old['templates']) + 1
            and positive['definition_capacity'] == len(hidden) + 8, 'Retained templates and one new domain')
    require(positive['lookup_types'] == [proof['host']['type_id']] and positive['record_sources'] == []
            and positive['new_normal_additions'] == [] and positive['new_ordinary_classes'] == positive['new_ordinary_methods'] == 0,
            'New reservation does not inherit earlier ordinary-generation requests')
    require(all(positive[key] == 0 for key in ('additional_definition_root_cells', 'new_reference_fields',
            'new_capture_fields', 'new_primitive_fields')) and positive['new_failure_root_spans'] == []
            and positive['planned_root_spans'] == positive['parent_root_spans'] == build['root_span_count'],
            'Fieldless/no-clinit reservation grants no new roots or initialized state')
    require(positive['name_units'] == positive['old_name_units'] and positive['runtime_rows'] == positive['old_runtime_rows'] + 8,
            'Only eight new runtime rows; no field-name-book extension')
    require(positive['source_only'] and not any(positive[key] for key in ('compiled', 'linked', 'executed', 'fullGame')),
            'Source reservation is not compilation, publication or execution')
    parsed = A.S._module('injected_domain_namespace_test_original_Class', 'verify-translation-ir.py').Source(
        A.checked(request['classfile']).read_bytes())
    for index, row in enumerate(positive['slots']):
        cid = old['type_capacity'] + index
        require(row['class_id'] == row['class_mirror']['type_id'] == cid and row['lookup_type'] == proof['host']['type_id']
                and row['class_mirror']['loader'] == proof['host']['loader']
                and row['class_mirror']['module'] == proof['host']['module'], 'Actual source host/Class domain')
        require(row['fields'] == [] and row['layout'] == dict(abi=2, payload_bytes=0, reference_prefix=0, fields=[])
                and row['initializer'] is None and 'static_field' not in row, 'No invented static storage or initializer')
        require(row['defined_name'] == proof['requested_binary_name'] and row['raw_class_name'] == parsed.name
                and row['template_index'] == len(old['templates']), 'Raw and defined names remain distinct')
        require(len(row['methods']) == len(parsed.methods) == 2, 'Two original static methods')
        for ordinal, method in enumerate(row['methods']):
            original = parsed.methods[ordinal]
            code = parsed.code(original)['bytes']
            require(method['id'] == old['method_capacity'] + 2 * index + ordinal
                    and method['class_id'] == cid and method['ordinal'] == ordinal
                    and all(method[key] == original[key] for key in ('name', 'descriptor', 'access'))
                    and method['code_length'] == len(code)
                    and method['code_sha256'] == hashlib.sha256(code).hexdigest(), 'Original Code and fresh method identities')

    cases_dir.mkdir(parents=True)
    rejected = []
    temporary_refs = []

    def save(path, value):
        with path.open('x', encoding='utf8', newline='\n') as stream:
            json.dump(value, stream, indent=2)
            stream.write('\n')
        result = A.artifact(path)
        temporary_refs.append(result)
        return result

    def package(name, mutate=None, break_link=None):
        """Rehash/rebind input clones so negatives reach the intended semantic gate."""
        directory = cases_dir / name
        directory.mkdir()
        bundle = copy.deepcopy(dict(build=build, old=old, request=request, proof=proof, view=view, pe=pe, metadata=metadata))
        if mutate:
            mutate(bundle)
        prior = save(directory / 'previous-input.json', bundle['old'])
        bundle['metadata']['derived_namespace'] = prior
        bundle['build']['namespace'] = prior
        if break_link == 'parent-namespace':
            bundle['build']['namespace'] = previous_ref
        meta = save(directory / 'metadata-input.json', bundle['metadata'])
        pe_ref = save(directory / 'PE-input.json', bundle['pe'])
        current = save(directory / 'parent-input.json', bundle['build'])
        bundle['request']['parent_build'] = current
        captured = save(directory / 'capture-input.json', bundle['request'])
        bundle['proof']['parent_build'] = current
        bundle['proof']['capture'] = captured
        definition = save(directory / 'definition-source-input.json', bundle['proof'])
        bundle['view']['actual_parent'] = parent_ref if break_link == 'view-parent' else current
        bundle['view']['actual_PE'] = pe_ref
        # The tested API gives metadata_candidate precedence when present.
        bundle['view']['metadata_candidate'] = meta
        if 'metadata' in bundle['view']:
            bundle['view']['metadata'] = meta
        current_view = save(directory / 'context-input.json', bundle['view'])
        return [current, prior, captured, definition, current_view]

    def reject(name, action, expected):
        try:
            action()
        except ValueError as error:
            require(expected in str(error), 'Wrong rejection for ' + name + ': ' + str(error))
            rejected.append(dict(name=name, exception='ValueError', reason=str(error)))
        else:
            raise AssertionError('Accepted inadmissible Source input: ' + name)

    # A successful fully rebound control proves the fixtures do not fail merely
    # because an input JSON digest/path changed.
    control = A.reserve(*package('rebound-valid-control'), capacity=8)
    require(control['all_slots'][:-8] == hidden and control['all_normal_additions'] == ordinary
            and control['slots'][0]['type_id'] == positive['slots'][0]['type_id'], 'Rebound control reaches reservation')

    def negative(name, mutate, expected, break_link=None):
        case_refs = package(name, mutate, break_link)
        reject(name, lambda: A.reserve(*case_refs, capacity=8), expected)

    def collision(bundle):
        bundle['old']['all_normal_additions'][0]['type_id'] = bundle['old']['all_slots'][0]['type_id']

    def gap(bundle):
        bundle['old']['all_normal_additions'][0]['type_id'] = bundle['old']['type_capacity'] + 1

    negative('mixed-type-collision', collision, 'Complete mixed hidden/ordinary type tail')
    negative('mixed-type-gap', gap, 'Complete mixed hidden/ordinary type tail')
    negative('mixed-method-cursor-gap', lambda b: b['old'].update(method_capacity=b['old']['method_capacity'] + 1),
             'Complete original mixed method cursor')
    negative('mixed-field-cursor-gap', lambda b: b['old'].update(field_capacity=b['old']['field_capacity'] + 1),
             'Complete original mixed field cursor')
    negative('ordinary-field-collision', lambda b: b['old']['all_normal_additions'][0]['layout']['fields'][0].update(
        id=A.S.declared_fields(b['old']['all_slots'][0])[0]['id']), 'Complete original mixed field cursor')
    negative('retained-template-SHA', lambda b: b['old']['all_slots'][0].update(source_sha256='0' * 64),
             'Every retained hidden slot belongs to its exact Classfile template')
    negative('retained-template-index', lambda b: b['old']['all_slots'][0].update(template_index=len(b['old']['templates'])),
             'Every retained hidden slot belongs to its exact Classfile template')
    key = positive['templates'][-1]['definition_key']
    negative('duplicate-definition-domain', lambda b: b['old']['templates'][0].update(definition_key=copy.deepcopy(key)),
             'Definition domain already reserved')
    negative('wrong-view-parent', None, 'Current original image and explicit metadata-only context authority', 'view-parent')
    negative('wrong-parent-namespace', None, 'Current namespace and all effective metadata roles belong to the actual image',
             'parent-namespace')
    negative('non-Source-metadata-view', lambda b: b['view'].update(Source_only=False),
             'Current original image and explicit metadata-only context authority')
    negative('PE-image-mismatch', lambda b: b['pe'].update(EXE=build['runtime']),
             'Metadata view binds the actual current named PE closure')
    negative('metadata-owner-not-in-image', lambda b: b['metadata']['units'][0].update(object=build['EXE']),
             'Current namespace and all effective metadata roles belong to the actual image')

    def repeated_owner(bundle):
        bundle['build']['objects'].append(copy.deepcopy(bundle['metadata']['units'][0]['object']))
        bundle['pe']['linked_object_count'] = len(bundle['build']['objects'])

    negative('metadata-owner-repeated-in-image', repeated_owner,
             'Current namespace and all effective metadata roles belong to the actual image')
    for name, capacity in (('capacity-zero', 0), ('capacity-negative', -1), ('capacity-over-limit', 4097), ('capacity-boolean', True)):
        reject(name, lambda capacity=capacity: A.reserve(*refs, capacity=capacity),
               'Bounded positive independent identity reservation')
    inputs += temporary_refs
    inputs = list({value['path'].casefold(): value for value in inputs}.values())
    require(all(A.artifact(value['path']) == value for value in inputs), 'Test inputs before-after equal')
    result = dict(schema='derived_injected_domain_mixed_namespace_Source_tests_v1', verified=True,
        API=A.artifact(api), parent=parent_ref, previous=previous_ref, capture=capture_ref, definition_source=definition_ref,
        context=context_ref, inputs=inputs, inputs_before_after_equal=True,
        actual_input_positive=True, rebound_input_positive=True, prior_hidden_records=len(hidden),
        prior_ordinary_records=len(ordinary), prior_templates=len(old['templates']),
        reserved_hidden_records=8, new_methods=16, new_fields=0, new_templates=1,
        resulting_type_capacity=positive['type_capacity'], resulting_method_capacity=positive['method_capacity'],
        resulting_field_capacity=positive['field_capacity'], root_spans_preserved=build['root_span_count'],
        in_memory_result_SHA256=stable_hash(positive), rejected=rejected, rejected_count=len(rejected),
        rejection_exception_contract='ValueError with the intended semantic reason; other exceptions fail the test',
        negative_JSON_refs_rehashed_and_relationships_rebound=True, actual_namespace_written=False,
        no_loaded_or_initialized_state_seeded=True, ML_LINK_Native_JVM_Git_executed=False, full_game_ready=False)
    with output.open('x', encoding='utf8', newline='\n') as stream:
        json.dump(result, stream, indent=2)
        stream.write('\n')
    print(json.dumps(dict(verified=True, receipt=A.artifact(output), rejected=len(rejected), actual_namespace_written=False)), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('parent', 'previous', 'capture', 'definition-source', 'context', 'receipt'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--api', type=Path, default=ROOT / 'scripts/derived-injected-domain-source.py')
    args = parser.parse_args()
    run(args.parent, args.previous, args.capture, args.definition_source, args.context, args.receipt, args.api)
