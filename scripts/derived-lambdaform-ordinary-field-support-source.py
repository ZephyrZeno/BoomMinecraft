"""ClassData support for original ordinary-field LF Code, with no Java rewrite."""
from pathlib import Path
import importlib.util

ROOT = Path(__file__).resolve().parents[1]


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


F = load('ordinary_field_support_contract', 'derived-lambdaform-ordinary-field-source.py')
L = load('ordinary_field_support_existing', 'derived-lambdaform-leaf-support-source.py')
B, H = L.B, L.H
require = F.require

_validate, VALIDATOR_SOURCE_INVERSE = H.project(B._validated_slots, [
    ("({'NormalVirtual'} if delegate else set())", "{'NormalVirtual', 'OriginalStaticField'}"),
    ("(len(normals) == 2 if spread else len(normals) >= 1 if dmh else len(normals) == 1)", "len(normals) >= 1"),
    ('isinstance(sites, list) and sites', 'isinstance(sites, list) and not sites'),
    ('"Explicit compiler call sites are required"', '"This qualified domain uses ordinary calls, not signature-polymorphic sites"'),
], {})


def validate(sources, namespace, carrier, definition_source):
    proof = F.N.read(definition_source)
    require(proof == F.qualify(sources, namespace['parent'], namespace['capture']) and namespace['definition_source'] == definition_source,
            'Complete original ordinary-field LF source required')
    require(carrier['profile'] == F.PROFILE and F.N.read(carrier['namespace']) == namespace and
            len(carrier['slots']) == len(namespace['slots']), 'Exact complete reserved compiler carrier required')
    statics = {r['constant']: r for r in proof['static_field_bindings']}
    calls = {r['constant']: r for r in proof['method_bindings']}
    require(len(statics) == len(proof['static_field_bindings']) and len(calls) == len(proof['method_bindings']), 'Unique original CP identities required')
    for slot, reserved in zip(carrier['slots'], namespace['slots']):
        typ = reserved['type_id']
        require(slot['definition']['runtime_type_id'] == typ and not slot['call_sites'] and not slot.get('retained_arrays'),
                'Exact slot; no polymorphic or array substitution permitted')
        by_cp = {b['constant']: b for b in slot['bindings']}
        expected = set(statics) | set(calls) | {proof['self_class_constant'], proof['static_field_constant']}
        require(len(by_cp) == len(slot['bindings']) and set(by_cp) == expected, 'Every original symbolic CP must be bound exactly once')
        literal = by_cp[proof['self_class_constant']]
        require(literal == dict(kind='ClassLiteral', constant=proof['self_class_constant'], represented_type=typ, class_type=4484,
                label=f'boom_derived_class_literal{typ}'), 'Exact self-Class literal binding required')
        own = by_cp[proof['static_field_constant']]
        require(own == dict(kind='OwnStaticField', constant=proof['static_field_constant'], declared_slot=0,
                field_id=reserved['static_field']['id']), 'Exact own ClassData field required')
        for cp, field in statics.items():
            binding = by_cp[cp]
            require(binding['kind'] == 'OriginalStaticField' and all(binding[k] == field[k] for k in ('holder', 'declared_slot', 'field_id')),
                    'Exact original external static field identity required')
            metadata = F.N.read(binding['source_proof'])
            pointer = binding['metadata_pointer']
            require(pointer.startswith('/rows/') and pointer[6:].isdigit() and int(pointer[6:]) < len(metadata['rows']), 'Exact static source row pointer required')
            row = metadata['rows'][int(pointer[6:])]
            require(all(row[k] == v for k, v in field.items()) and metadata['original_Source'] == definition_source and
                    metadata['schema'] == 'source_bound_original_static_field_read_v1' and metadata['read_only'] is True and
                    metadata['normal_static_storage_provided'] is True and metadata['Class_state_provided'] is True,
                    'Whole original read-only static source and actual storage qualification required')
        for cp, call in calls.items():
            binding = by_cp[cp]
            require(binding['holder'] == call['holder'] and binding['declared_slot'] == call['declared_slot'], 'Original method holder/slot required')
            source = F.N.read(binding['source_proof'])
            if call['opcode'] == 184:
                require(binding['kind'] == 'NormalStatic' and binding['method_uid'] == call['method_uid'] and
                        binding['code_sha256'] == call['code_sha256'] and source['original_member'] == call and
                        source['normal_entry_provided'] is True and source['normal_body_provided'] is True,
                        'Concrete original Java static entry and body required')
            else:
                require(binding['kind'] == 'NormalVirtual' and binding['declaration_uid'] == call['method_uid'] and
                        binding['label'] == source['label'] and source['original_Source'] == definition_source and
                        source['template_key'] == F.N.read(carrier['template'])['key'] and
                        source['complete_ordinary_virtual_dispatch'] is True and source['abstract_declaration_called_directly'] is False and
                        source['all_concrete_target_entry_and_body_sources_provided'] is True and
                        source['provided_body_kind'] == 'existing_source_bound_native_assembly_not_Java_Code' and source['Java_body_provided'] is False,
                        'Original complete ordinary dispatcher and explicit native implementation required')
                projection = source['projection']
                require(projection['all_nominal_descendants'] == [call['holder']] and projection['rows'] ==
                        [dict(receiver=call['holder'], target=call['method_uid'], error=0)] and
                        projection['target_declarations'][0]['Code_SHA256'] is None,
                        'Complete public-final receiver domain and genuine native Code0 declaration required')
                provider = F.N.read(source['native_machine_provider'])
                require(provider['declaration'] == call and provider['Java_body_provided'] is False and provider['machine_native_body_provided'] is True and
                        F.N.read(namespace['parent'])['objects'].count(provider['linked_object']) == 1,
                        'The original native implementation must actually be in the parent image')
                native_text = F.A.checked(provider['native_unit']['adjacent_assembly']).read_text('utf8')
                F.A.checked(provider['linked_object'])
                require(native_text.count(provider['source_native_assembly']) == 1, 'Complete retained native body required')
        require(len(slot['methods']) == 2 and slot['methods'][0]['code_sha256'] == proof['entry_Code_SHA256'] and
                slot['methods'][1]['code_sha256'] == proof['initializer_Code_SHA256'], 'Both complete original Code bodies required')
        require(slot['methods'][0]['original_PC_sequence'] == [r['pc'] for r in proof['entry_shape']['program']], 'Every original instruction PC required')
        actual = [{k: r[k] for k in ('pc', 'local_slots', 'operand_values')} for r in slot['methods'][0]['reference_maps']]
        require(actual == proof['entry_shape']['expected_reference_maps'], 'Independent reference/long GC maps must match the actual emitter at every PC')
    return _validate(namespace, carrier, compilation_profile=F.PROFILE)


_assembly, INITIALIZER_SOURCE_INVERSE = H.project(L.assembly, [], dict(F=F, validate=validate, VALIDATOR_INVERSE=VALIDATOR_SOURCE_INVERSE))


def assembly(sources, namespace, carrier, definition_source, epoch, token, root_symbol):
    result = _assembly(sources, namespace, carrier, definition_source, epoch, token, root_symbol)
    result.pop('int_result_is_GC_reference')
    result.update(validator_source=F.A.artifact(__file__), ordinary_field_dataflow_checked=True,
                  reference_result_is_GC_reference=True, category2_locals_are_not_roots=True,
                  original_native_declarations_not_fabricated_Java_bodies=True, initializer_adapter_Source=INITIALIZER_SOURCE_INVERSE)
    return result
