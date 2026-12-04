"""Check captured-reference reservations against an actual mixed identity ledger.

Only Source JSON and bounded original Classfiles are read. Results stay in
memory; the test writes its receipt and rehashed negative inputs under .boom.
It does not emit a namespace, compile Code or execute a Java/native method.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]


def require(value, message):
    if not value:
        raise AssertionError(message)


def stable_hash(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def load_api(path):
    spec = importlib.util.spec_from_file_location('captured_mixed_namespace_under_test', path)
    value = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = value
    spec.loader.exec_module(value)
    return value


def run(parent, previous, capture, definition_source, context, receipt, api):
    output = receipt.resolve()
    require(output.is_relative_to(ROOT / '.boom') and not output.exists(), 'Fresh ignored receipt required')
    cases_dir = output.with_name(output.stem + '-negative-inputs')
    require(not cases_dir.exists(), 'Fresh isolated negative-input directory required')
    A = load_api(api.resolve())
    refs = [A.artifact(path) for path in (parent, previous, capture, definition_source, context)]
    parent_ref, previous_ref, capture_ref, definition_ref, context_ref = refs
    build, old, request, proof, view = map(A.read, refs)
    metadata_ref = view.get('metadata_candidate', view.get('metadata'))
    metadata, pe = A.read(metadata_ref), A.read(view['actual_PE'])
    hidden, ordinary = A.M.occupancy(old)
    require(hidden and ordinary and any(row['layout']['fields'] for row in ordinary),
            'Actual interleaved hidden/ordinary ledger with ordinary fields required')
    inputs = [A.artifact(__file__), A.artifact(api), A.artifact(A.M.__file__),
              A.artifact(A.N.__file__), A.artifact(A.C.__file__), *refs, metadata_ref, view['actual_PE']]
    for name in ('verify-translation-ir.py', 'verify-batch-frames.py', 'normal-methods-source.py'):
        inputs.append(A.artifact(ROOT / 'scripts' / name))
    for value in (request['classfile'], proof['host']['class_file'], proof['host']['archive'],
                  proof['runtime_type_index'], *(row['class_file'] for row in proof['interfaces'])):
        actual = A.artifact(value['path'])
        require(all(actual['digest'][key] == value['digest'][key] for key in ('size', 'sha256')),
                'Actual Class/archive/index input differs')
        inputs.append(actual)

    parsed = A.N._module('captured_mixed_test_original_Class', 'verify-translation-ir.py').Source(
        A.checked(request['classfile']).read_bytes())
    require(len(parsed.fields) == 2 and [f['descriptor'] for f in parsed.fields] ==
            ['Ljava/lang/Class;', 'Ljava/lang/ClassLoader;'], 'Actual two-reference capture domain required')
    old_inputs = stable_hash([build, old, request, proof, view, metadata, pe])
    positive = A.reserve(*refs, capacity=8)
    require(stable_hash([build, old, request, proof, view, metadata, pe]) == old_inputs,
            'Input models were mutated')
    require(positive['all_slots'][:-8] == hidden and positive['all_normal_additions'] == ordinary and
            positive['normal_additions'] == ordinary, 'Every prior identity record must remain exact')
    require(positive['slots'] == positive['all_slots'][-8:] and
            [row['type_id'] for row in positive['slots']] == list(range(old['type_capacity'], old['type_capacity'] + 8)),
            'Eight fresh Classes must follow the entire mixed tail')
    require((positive['type_capacity'], positive['method_capacity'], positive['field_capacity']) ==
            (old['type_capacity'] + 8, old['method_capacity'] + 16, old['field_capacity'] + 16),
            'Exact type, method and captured-field capacities')
    require(positive['templates'][:-1] == old['templates'] and len(positive['templates']) == len(old['templates']) + 1 and
            positive['definition_capacity'] == len(hidden) + 8, 'One new template with eight independent identities')
    require(positive['lookup_types'] == [proof['host']['type_id']] and positive['record_sources'] == [] and
            positive['new_normal_additions'] == [] and positive['new_ordinary_classes'] == positive['new_ordinary_methods'] == 0,
            'Earlier ordinary-generation requests must not leak into this domain')
    require(positive['new_reference_fields'] == positive['new_capture_fields'] == 16 and
            positive['new_primitive_fields'] == positive['additional_definition_root_cells'] == 0 and
            positive['new_failure_root_spans'] == [] and not positive['root_physical_registration_pending'] and
            positive['planned_root_spans'] == positive['parent_root_spans'] == build['root_span_count'],
            'Real instance captures do not add static/failure root banks')
    name_delta = 8 * sum(len(field['name'].encode('utf-16-le', 'surrogatepass')) // 2 for field in parsed.fields)
    require(name_delta == 80 and positive['name_units'] == positive['old_name_units'] + name_delta and
            positive['runtime_rows'] == positive['old_runtime_rows'] + 8 and
            positive['pages'] == (positive['field_capacity'] + 1023) // 1024, 'Actual UTF16 names/runtime/page increments')
    require(positive['flags'] == 7 and positive['initialize'] == 1 and positive['source_only'] and
            not any(positive[key] for key in ('compiled', 'linked', 'executed', 'fullGame')),
            'Source allocation must not claim compilation, publication or initialized state')
    for index, slot in enumerate(positive['slots']):
        cid = old['type_capacity'] + index
        require(slot['class_id'] == slot['class_mirror']['type_id'] == cid and slot['initializer'] is None and
                'static_field' not in slot and slot['lookup_type'] == slot['access_domain_alias'] == proof['host']['type_id'] and
                slot['effective_nest_host'] == proof['host']['nest_host_type_id'], 'Original source/access/NoWork domain')
        require(slot['class_mirror'] == dict(component=None, flags=2, loader=proof['host']['loader'], major=65,
                module=proof['host']['module'], raw_access=parsed.access, superclass=proof['type_ids']['Ljava/lang/Object;'],
                type_id=cid), 'Canonical Class metadata retains source flags and hierarchy')
        require(slot['type'] == dict(kind=1, parent_component=proof['type_ids']['Ljava/lang/Object;'],
                ancestors=sorted([proof['type_ids']['Ljava/lang/Object;'], proof['interfaces'][0]['type_id']])),
                'Actual functional interface assignability must remain present')
        require(slot['raw_class_name'] == slot['defined_name'] == parsed.name and
                slot['runtime_class_name'] == parsed.name.replace('/', '.') + '/0x' + format(cid, '016x') and
                slot['template_index'] == len(old['templates']), 'Fresh names and template identity')
        fields = slot['fields']
        require(slot['layout'] == dict(abi=2, payload_bytes=16, reference_prefix=2, fields=fields),
                'Complete two-reference heap layout')
        require(fields is not slot['layout']['fields'], 'Layout must not alias mutable field rows')
        for ordinal, (field, original) in enumerate(zip(fields, parsed.fields)):
            require(field == dict(id=old['field_capacity'] + 2 * index + ordinal, class_id=cid, index=ordinal,
                    name=original['name'], descriptor=original['descriptor'], access=original['access'], offset=8 * ordinal,
                    width=8, storage_bytes=8, reference=True), 'Exact original private-final reference FieldID/layout')
        require(len(slot['methods']) == len(parsed.methods) == 2 and
                [method['frame_flags'] for method in slot['methods']] == [5, 4], 'Real ctor and SAM frame flags')
        for ordinal, method in enumerate(slot['methods']):
            original = parsed.methods[ordinal]
            code = parsed.code(original)['bytes']
            require(method['id'] == old['method_capacity'] + 2 * index + ordinal and method['class_id'] == cid and
                    method['ordinal'] == ordinal and all(method[key] == original[key] for key in ('name', 'descriptor', 'access')) and
                    method['code_length'] == len(code) and method['code_sha256'] == hashlib.sha256(code).hexdigest(),
                    'Exact original constructor/run Code and fresh UIDs')

    cases_dir.mkdir(parents=True)
    temporary_refs, rejected = [], []

    def save(path, value):
        payload = value if isinstance(value, bytes) else (json.dumps(value, separators=(',', ':')) + '\n').encode()
        with path.open('xb') as stream:
            stream.write(payload)
        result = A.artifact(path)
        temporary_refs.append(result)
        return result

    def package(name, mutate=None, break_link=None, class_blob=None):
        """Rehash and rebind clones so semantic gates, not stale pins, reject."""
        directory = cases_dir / name
        directory.mkdir()
        bundle = copy.deepcopy(dict(build=build, old=old, request=request, proof=proof, view=view, pe=pe, metadata=metadata))
        if mutate:
            mutate(bundle)
        if class_blob is not None:
            class_ref = save(directory / 'capture.class', class_blob)
            bundle['request']['classfile'] = bundle['proof']['class_file'] = class_ref
            bundle['request']['length'] = len(class_blob)
        prior = save(directory / 'previous-input.json', bundle['old'])
        bundle['metadata']['derived_namespace'] = prior
        bundle['build']['namespace'] = previous_ref if break_link == 'parent-namespace' else prior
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
        bundle['view']['metadata_candidate'] = meta
        if 'metadata' in bundle['view']:
            bundle['view']['metadata'] = meta
        return [current, prior, captured, definition, save(directory / 'context-input.json', bundle['view'])]

    def reject(name, action, expected):
        try:
            action()
        except ValueError as error:
            require(expected in str(error), 'Wrong rejection for ' + name + ': ' + str(error))
            rejected.append(dict(name=name, exception='ValueError', reason=str(error)))
        else:
            raise AssertionError('Accepted inadmissible Source input: ' + name)

    control = A.reserve(*package('rebound-valid-control'), capacity=8)
    require(control['all_slots'][:-8] == hidden and control['all_normal_additions'] == ordinary and
            (control['type_capacity'], control['method_capacity'], control['field_capacity'], control['name_units']) ==
            (positive['type_capacity'], positive['method_capacity'], positive['field_capacity'], positive['name_units']),
            'Fully rebound control must reach the same semantic reservation')

    def negative(name, mutate, expected, break_link=None, class_blob=None):
        case_refs = package(name, mutate, break_link, class_blob)
        reject(name, lambda: A.reserve(*case_refs, capacity=8), expected)

    negative('mixed-type-collision', lambda b: b['old']['all_normal_additions'][0].update(type_id=b['old']['all_slots'][0]['type_id']),
             'Complete mixed hidden/ordinary type tail')
    negative('mixed-type-gap', lambda b: b['old']['all_normal_additions'][0].update(type_id=b['old']['type_capacity'] + 1),
             'Complete mixed hidden/ordinary type tail')
    negative('mixed-method-cursor-gap', lambda b: b['old'].update(method_capacity=b['old']['method_capacity'] + 1),
             'Complete original mixed method cursor')
    negative('mixed-field-cursor-gap', lambda b: b['old'].update(field_capacity=b['old']['field_capacity'] + 1),
             'Complete original mixed field cursor')
    negative('ordinary-field-collision', lambda b: next(row for row in b['old']['all_normal_additions'] if row['layout']['fields'])[
        'layout']['fields'][0].update(id=A.N.declared_fields(b['old']['all_slots'][0])[0]['id']),
        'Complete original mixed field cursor')
    negative('retained-template-SHA', lambda b: b['old']['all_slots'][0].update(source_sha256='0' * 64),
             'Every retained hidden slot belongs to its exact Classfile template')
    negative('retained-template-index', lambda b: b['old']['all_slots'][0].update(template_index=len(b['old']['templates'])),
             'Every retained hidden slot belongs to its exact Classfile template')
    negative('duplicate-definition-domain', lambda b: b['old']['templates'][0].update(
        definition_key=copy.deepcopy(positive['templates'][-1]['definition_key'])), 'Definition domain already reserved')
    negative('wrong-view-parent', None, 'Actual original image and explicit metadata-only context authority', 'view-parent')
    negative('wrong-parent-namespace', None, 'Current namespace and every effective metadata owner belong to the actual image',
             'parent-namespace')
    negative('non-Source-view', lambda b: b['view'].update(Source_only=False),
             'Actual original image and explicit metadata-only context authority')
    negative('PE-image-mismatch', lambda b: b['pe'].update(EXE=build['runtime']),
             'Actual current named PE closure and metadata view')
    negative('PE-object-count', lambda b: b['pe'].update(linked_object_count=len(build['objects']) + 1),
             'Actual current named PE closure and metadata view')
    negative('metadata-owner-not-in-image', lambda b: b['metadata']['units'][0].update(object=build['EXE']),
             'Current namespace and every effective metadata owner belong to the actual image')

    def repeated_owner(bundle):
        bundle['build']['objects'].append(copy.deepcopy(bundle['metadata']['units'][0]['object']))
        bundle['pe']['linked_object_count'] = len(bundle['build']['objects'])

    negative('metadata-owner-repeated-in-image', repeated_owner,
             'Current namespace and every effective metadata owner belong to the actual image')
    negative('runtime-row-capacity', lambda b: b['old'].update(runtime_rows=b['old']['runtime_rows'] + 1),
             'Prior namespace/source runtime_rows differs')
    negative('field-name-book-capacity', lambda b: b['old'].update(name_units=b['old']['name_units'] + 1),
             'Prior namespace/source name_units differs')
    for key, value in [('definition_flags', 3), ('initialize', 0), ('class_data', dict(oop=1))]:
        negative('capture-' + key, lambda b, key=key, value=value: b['request'].update({key: value}),
                 'Exact strong hidden nestmate/null-ClassData application definition required')
    blob = A.checked(request['classfile']).read_bytes()
    # Locate the original field_info sequence by its actual CP indexes, retaining
    # a well-formed Classfile and rehashing both request/proof references.
    name_index = next(i for i, value in enumerate(parsed.cp) if value == (1, parsed.fields[0]['name'].encode()))
    desc_index = next(i for i, value in enumerate(parsed.cp) if value == (1, parsed.fields[0]['descriptor'].encode()))
    field_info = struct.pack('>HHHH', 0x12, name_index, desc_index, 0)
    require(blob.count(field_info) == 1, 'Unique actual private-final field_info required')
    nonfinal = blob.replace(field_info, struct.pack('>HHHH', 2, name_index, desc_index, 0), 1)
    negative('nonfinal-capture-field', None, 'Private final reference captures required', class_blob=nonfinal)
    utf8_field = b'\x01' + struct.pack('>H', len(parsed.fields[0]['descriptor'])) + parsed.fields[0]['descriptor'].encode()
    require(blob.count(utf8_field) == 1, 'Unique actual capture descriptor UTF8 required')
    primitive = blob.replace(utf8_field, b'\x01\x00\x01I', 1)
    negative('primitive-capture-field', None, 'Private final reference captures required', class_blob=primitive)
    for name, capacity in [('capacity-zero', 0), ('capacity-negative', -1), ('capacity-over-limit', 4097), ('capacity-boolean', True)]:
        reject(name, lambda capacity=capacity: A.reserve(*refs, capacity=capacity), 'Bounded positive independent identity reservation')

    inputs += temporary_refs
    inputs = list({value['path'].casefold(): value for value in inputs}.values())
    require(all(A.artifact(value['path']) == value for value in inputs), 'Test inputs before-after equal')
    record = dict(schema='derived_captured_mixed_namespace_Source_tests_v1', verified=True,
        API=A.artifact(api), parent=parent_ref, previous=previous_ref, capture=capture_ref, definition_source=definition_ref,
        context=context_ref, inputs=inputs, inputs_before_after_equal=True, actual_input_positive=True, rebound_input_positive=True,
        prior_hidden_records=len(hidden), prior_ordinary_records=len(ordinary), prior_templates=len(old['templates']),
        reserved_hidden_records=8, new_methods=16, new_reference_fields=16, new_templates=1, field_name_UTF16_units=80,
        resulting_type_capacity=positive['type_capacity'], resulting_method_capacity=positive['method_capacity'],
        resulting_field_capacity=positive['field_capacity'], root_spans_preserved=build['root_span_count'],
        two_reference_payload_bytes=16, reference_prefix=2, constructor_and_SAM_Trace_flags=[5, 4],
        in_memory_result_SHA256=stable_hash(positive), rejected=rejected, rejected_count=len(rejected),
        rejection_exception_contract='ValueError with intended semantic reason; other exceptions fail the test',
        negative_JSON_refs_rehashed_and_relationships_rebound=True, actual_namespace_written=False,
        no_loaded_or_initialized_state_seeded=True, Code_compilation_or_execution_assessed=False,
        ML_LINK_Native_JVM_Git_executed=False, full_game_ready=False)
    with output.open('x', encoding='utf8', newline='\n') as stream:
        json.dump(record, stream, indent=2)
        stream.write('\n')
    print(json.dumps(dict(verified=True, receipt=A.artifact(output), rejected=len(rejected), actual_namespace_written=False)), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('parent', 'previous', 'capture', 'definition-source', 'context', 'receipt'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--api', type=Path, default=ROOT / 'scripts/derived-captured-mixed-namespace-source.py')
    args = parser.parse_args()
    run(args.parent, args.previous, args.capture, args.definition_source, args.context, args.receipt, args.api)
