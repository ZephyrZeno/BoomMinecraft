"""Reserve a source-proven InjectedInvoker domain after interleaved identities.

Captured Class bytes and the original host determine eligibility. The current
metadata context is a view of an explicitly admitted image, not a replacement
LINK/PE proof. Existing hidden and ordinary identities remain immutable.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('injected_sparse_original_Source', ROOT / 'scripts/derived-class-namespace-source.py')
S = importlib.util.module_from_spec(spec); spec.loader.exec_module(S)
need, artifact, checked, read = S.require, S.artifact, S.checked, S.read


def occupancy(old):
    hidden = old.get('all_slots', old['slots'])
    ordinary = old.get('all_normal_additions', old.get('normal_additions', []))
    types = [row['type_id'] for row in [*hidden, *ordinary]]
    need(len(set(types)) == len(types) and sorted(types) == list(range(old['definition_type_base'], old['type_capacity'])),
         'Complete mixed hidden/ordinary type tail, with no gaps or duplicate identities')
    methods = [row['id'] for cls in [*hidden, *ordinary] for row in cls['methods']]
    fields = [row['id'] for cls in hidden for row in S.declared_fields(cls)]
    fields += [row['id'] for cls in ordinary for row in cls['layout']['fields']]
    for values, capacity, name in ((methods, old['method_capacity'], 'method'), (fields, old['field_capacity'], 'field')):
        need(values and all(type(value) is int and 0 <= value < capacity for value in values) and
             len(set(values)) == len(values) and sorted(values) == list(range(min(values), capacity)),
             'Complete original mixed ' + name + ' cursor')
    need(len(hidden) == old['definition_capacity'] and
         [row['index'] for row in old['templates']] == list(range(len(old['templates']))), 'Original hidden reservation and template ledger')
    for row in hidden:
        need(row['class_id'] == row['type_id'] and 0 <= row['template_index'] < len(old['templates']) and
             row['source_sha256'] == old['templates'][row['template_index']]['class_file']['digest']['sha256'],
             'Every retained hidden slot belongs to its exact Classfile template')
    return hidden, ordinary


def reserve(parent, previous, capture, definition_source, context, *, capacity=8):
    need(type(capacity) is int and 1 <= capacity <= 4096, 'Bounded positive independent identity reservation')
    proof, request, raw, methods, frames = S.injected_definition(parent, capture, definition_source)
    build, old, view = read(parent), read(previous), read(context)
    need(build['verified'] and build['Original_Game_Main_call_preserved'] and view['verified'] and
         view['view_only'] and view['Source_only'] and view['actual_parent'] == parent,
         'Current original image and explicit metadata-only context authority')
    pe = read(view['actual_PE'])
    need(pe['verified'] and pe['EXE'] == build['EXE'] and pe['linked_object_count'] == len(build['objects']) and
         pe['complete_named_relocation_closure'], 'Metadata view binds the actual current named PE closure')
    metadata_ref = view.get('metadata_candidate', view.get('metadata'))
    need(metadata_ref is not None, 'Explicit current metadata view')
    metadata = read(metadata_ref)
    need(build['namespace'] == metadata['derived_namespace'] == previous and
         all(build['objects'].count(row['object']) == 1 for row in metadata['units']),
         'Current namespace and all effective metadata roles belong to the actual image')
    hidden, ordinary = occupancy(old)
    need(len(hidden) + capacity <= 4096 and len(old['templates']) < 64, 'Native hidden bank/template limits')
    host = proof['host']
    key = dict(class_file_sha256=request['classfile']['digest']['sha256'], lookup_type=host['type_id'],
               defined_name=proof['requested_binary_name'], loader=host['loader'], module=host['module'], flags=3)
    need(not any(row.get('definition_key') == key for row in old['templates']), 'Definition domain already reserved')
    prefix = old.get('base_prefix') or old.get('prefix')
    need(prefix is not None, 'Original source prefix required'); checked(prefix)
    runtime_rows, name_units = S._dimensions(metadata, old)
    ot, om, of = (old[name] for name in ('type_capacity', 'method_capacity', 'field_capacity'))
    need(max(ot + capacity, om + 2 * capacity, of) < 2**32, 'Native uint32 identity limits')
    slots = []
    for index in range(capacity):
        cid = ot + index
        declarations = []
        for ordinal, method in enumerate(methods):
            code = raw.code(raw.methods[ordinal])['bytes']
            declarations.append(dict(id=om + 2 * index + ordinal, class_id=cid, ordinal=ordinal,
                name=method['name'], descriptor=method['descriptor'], access=method['access'], code_length=len(code),
                code_sha256=hashlib.sha256(code).hexdigest(), frame_flags=frames.flags(raw.name, method, True, True, False)))
        slots.append(dict(type_id=cid, class_id=cid, class_mirror=dict(component=None, flags=2, loader=host['loader'],
            major=65, module=host['module'], raw_access=34, superclass=4591, type_id=cid),
            runtime_class_name=proof['requested_binary_name'].replace('/', '.') + '/0x' + format(cid, '016x'),
            methods=declarations, fields=[], initializer=None, source_sha256=request['classfile']['digest']['sha256'],
            layout=dict(abi=2, payload_bytes=0, reference_prefix=0, fields=[]), template_index=len(old['templates']),
            class_file=request['classfile'], raw_class_name=raw.name, defined_name=proof['requested_binary_name'],
            definition_profile='caller-sensitive-injected-invoker', lookup_type=host['type_id'],
            effective_nest_host=host['nest_host_type_id'], access_domain_alias=host['type_id'], definition_source=definition_source))
    result = copy.deepcopy(old)
    result.update(schema=3, profile='fixed image/no Class unloading; exact independently compiled source templates',
        scope='One exact captured named domain after a complete mixed identity ledger',
        parent=parent, metadata_context=context, old_namespace=previous, base_prefix=prefix, capture=capture,
        class_file=request['classfile'], flags=3, initialize=1, lookup_type=host['type_id'],
        old_type_capacity=ot, type_capacity=ot + capacity, old_method_capacity=om, method_capacity=om + 2 * capacity,
        old_field_capacity=of, field_capacity=of, old_name_units=name_units, name_units=name_units,
        old_runtime_rows=runtime_rows, runtime_rows=runtime_rows + capacity, pages=(of + 1023) // 1024,
        slots=slots, all_slots=copy.deepcopy(hidden) + slots, definition_capacity=len(hidden) + capacity,
        templates=copy.deepcopy(old['templates']) + [dict(index=len(old['templates']), class_file=request['classfile'],
            definition_profile='caller-sensitive-injected-invoker', definition_key=key, raw_class_name=raw.name,
            defined_name=proof['requested_binary_name'], definition_source=definition_source)],
        all_normal_additions=copy.deepcopy(ordinary), new_normal_additions=[], definition_source=definition_source,
        normal_additions=copy.deepcopy(ordinary), record_sources=[], lookup_types=[host['type_id']],
        raw_class_name=raw.name, defined_name=proof['requested_binary_name'], definition_profile='caller-sensitive-injected-invoker',
        additional_definition_root_cells=0, parent_root_spans=build['root_span_count'], planned_root_spans=build['root_span_count'],
        new_failure_root_spans=[], new_ordinary_classes=0, new_ordinary_methods=0, new_HCD_slots=capacity, new_HCD_templates=1,
        new_reference_fields=0, new_capture_fields=0, new_primitive_fields=0,
        retained_occupancy=dict(previous_namespace=previous, HCD_slots=len(hidden), HCD_templates=len(old['templates']),
            prior_ordinary_classes=len(ordinary), complete_type_method_field_occupancy=True,
            current_parent_root_spans=build['root_span_count']),
        prior_ordinary_records_exact=True, prior_HCD_records_exact=True, old_Class_Code_and_static_IDs_preserved=True,
        root_physical_registration_pending=False, source_only=True, compiled=False, linked=False, executed=False, fullGame=False)
    occupancy(result)
    need(result['all_slots'][:-capacity] == hidden and result['all_normal_additions'] == ordinary, 'Full prior identity records unchanged')
    return result


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ('parent', 'previous', 'capture', 'definition-source', 'context', 'output'):
        cli.add_argument('--' + name, type=Path, required=True)
    cli.add_argument('--capacity', type=int, default=8)
    args = cli.parse_args()
    output = args.output.resolve()
    need(output.is_relative_to(ROOT / '.boom') and not output.exists(), 'Fresh ignored namespace output')
    refs = [artifact(path) for path in (args.parent, args.previous, args.capture, args.definition_source, args.context)]
    value = reserve(*refs, capacity=args.capacity)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open('x', encoding='utf8', newline='\n') as stream:
        json.dump(value, stream, indent=2); stream.write('\n')
    for ref in refs: checked(ref)
    print(json.dumps(dict(reserved=True, Source_only=True, namespace=artifact(output))), flush=True)
