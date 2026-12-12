"""Bind the object and call inventory of one pending batch to the selected PE.

The existing COFF and PE readers check instructions and relocations. Here we
derive the expected inventory independently from the compiled slot carriers,
including the original call occurrences and the two objects per template.
"""
from pathlib import Path
import importlib.util


spec = importlib.util.spec_from_file_location('link_pending_flow',
                                               Path(__file__).with_name('compile-lookup-flow-batch.py'))
COMPILER = importlib.util.module_from_spec(spec)
spec.loader.exec_module(COMPILER)
require = COMPILER.require


def packets(slots, family, types):
    """Keep repeated calls to one constant together, without merging different callers."""
    require(types and len(types) == len(slots) and len(set(types)) == len(types),
            'One carrier per assigned type required')
    rows = []
    for slot, caller in zip(slots, types):
        require(slot['definition']['runtime_type_id'] == caller and slot['call_sites'],
                'Expected the carrier for this assigned type')
        constants, positions = set(), set()
        for site in slot['call_sites']:
            index = site['constant']
            calls = site['occurrences']
            require(site['caller_type_id'] == caller and site['source_opcode'] == 182 and site['mode'] == 2
                    and index > 0 and index not in constants and calls
                    and len(site['user_parameter_type_ids']) == site['user_argument_count'],
                    'Each invokeBasic request needs its original caller and constant')
            constants.add(index)
            for occurrence in calls:
                pc = occurrence['PC']
                require(occurrence['method_ordinal'] == 0 and occurrence['opcode'] == 182
                        and pc >= 0 and pc not in positions, 'Overlapping or invalid call position')
                positions.add(pc)
            rows.append(dict(caller=caller, CP=index, family=family, label=site['label'], request_ABI='MHSI64/1',
                             return_type=site['return_type_id'], user_count=site['user_argument_count'],
                             original_call_PCs=calls))
    return rows


def plan(io, context, compilation):
    """Derive the additional object roles and exact request set without a fixed batch size."""
    built = io.read(compilation)
    parent = context['actual_parent_ref']
    source = context['current_all_request_groups']
    require(built['verified'] and parent == built['actual_parent'] and built['request_groups'] == source
            and built['actual_PE'] == context['current_PE'] and built['previous_namespace'] == context['namespace_ref'],
            'Compiled request groups must extend the current image')
    batch, code, machine = (io.read(built[key]) for key in ('prepared', 'emitted', 'assembled'))
    require(code['batch'] == built['prepared'] and machine['emission'] == built['emitted']
            and built['namespace'] == batch['namespace'] and batch['actual_namespace'] == context['namespace_ref'],
            'The selected preparation, compiler and assembler must agree')
    items = COMPILER.schedule(io, context)
    COMPILER.reconcile(items, batch, code, machine, parent, source)
    require(len(built['groups']) == len(items) and built['object_count'] == len(machine['units']),
            'Incomplete compiled batch')
    previous = context['namespace']
    ns = io.read(built['namespace'])
    first = len(previous['templates'])
    require(ns['templates'][:first] == previous['templates'] and len(ns['templates']) == first+len(items)
            and ns['all_slots'] == previous['all_slots']+ns['slots'] and len(ns['slots']) == built['slots'],
            'Retained template and slot prefixes must be exact')
    inputs = [compilation, built['namespace'], built['prepared'], built['emitted'], built['assembled'],
              source, parent, built['actual_PE'], built['previous_namespace'],
              io.artifact(__file__), io.artifact(COMPILER.__file__)]
    units, calls, types = [], [], []
    for index, (request, item, group) in enumerate(zip(items, built['groups'], machine['groups']), first):
        template = ns['templates'][index]
        carrier = io.read(group['carrier'])
        pair = io.read(group['machine'])
        require(all(item[k] == value for k, value in request.items())
                and template['index'] == item['template_index'] == index
                and template['class_file'] == item['class_file'] == carrier['raw_Classfile']
                and pair['compiler_slots'] == group['carrier'] and pair['verified'] and pair['complete_COFF_equal'],
                'Object pair must belong to the exact compiled class')
        expected = ['derived-hidden-original-Code-template'+str(index),
                    'derived-Class-TYPE-static-init-literal-template'+str(index)]
        require([u['role'] for u in pair['units']] == expected, 'Missing method or initialization object')
        assigned = item['types']
        start = len(types)
        require([(s['template_index'], s['type_id']) for s in ns['slots'][start:start+len(assigned)]]
                == [(index, t) for t in assigned], 'Wrong template for a slot')
        types.extend(assigned)
        units.extend(pair['units'])
        calls.extend(packets(carrier['slots'], item['family'], assigned))
        inputs.extend([group['carrier'], group['machine'], item['class_file']])
    require(units == machine['units'] and len(types) == len(set(types)) == len(ns['slots'])
            and len({s['label'] for s in calls}) == len(calls), 'Overlapping or incomplete slot inventory')
    objects = [dict(role=u['role'], object=u['object']) for u in units]
    require(len({u['object']['path'] for u in units}) == len(units),
            'A new object cannot be shared between templates')
    inputs.extend(u['object'] for u in units)
    for ref in inputs:
        io.checked(ref)
    return dict(verified=True, compilation=compilation, parent=parent, namespace=built['namespace'],
                groups=len(items), slots=len(types), templates=len(ns['templates']), total_slots=len(ns['all_slots']),
                type_capacity=ns['type_capacity'], parent_objects=len(context['objects']), additions=objects,
                calls=calls, occurrences=sum(len(r['original_call_PCs']) for r in calls),
                inputs=inputs, linked=False, full_game_ready=False)


def check_objects(expected, units, objects):
    """Compare added roles by identity. Other units may replace their parents."""
    additions = expected['additions']
    added = [dict(role=u['role'], object=u['object']) for u in units if not u.get('previous')]
    require(len(added) == len(additions) and len(objects) == expected['parent_objects']+len(additions)
            and all(added.count(a) == objects.count(a['object']) == 1 for a in additions)
            and len({u['role'] for u in units}) == len(units)
            and all(u['complete_COFF_equal'] for u in units),
            'The link must include each new object exactly once')


def check_image(expected, build, linked):
    """Run after physical relocation verification, before executing this generation."""
    require(expected['verified'] and build['verified'] and not build.get('diagnostic_only')
            and build['parent'] == expected['parent'] and build['namespace'] == expected['namespace']
            and build['added_object_count'] == len(expected['additions']),
            'A normal native program linked from this batch is required')
    check_objects(expected, build['changed_units'], build['objects'])
    pending = {row['label']: row for row in expected['calls']}
    require(pending and len(pending) == len(expected['calls']) == len(linked),
            'Expected the complete set of linked call records')
    seen = set()
    for row in linked:
        item = pending.pop(row['label'], None)
        require(item is not None and all(row[k] == v for k, v in item.items())
                and row['RVA'] > 0 and row['RVA'] not in seen,
                'Linked request, caller, address or bytecode occurrences differ')
        seen.add(row['RVA'])
    require(not pending, 'Missing linked call records')
    return dict(verified=True, groups=expected['groups'], slots=expected['slots'],
                added_objects=len(expected['additions']), packets=len(linked),
                occurrences=expected['occurrences'], full_game_ready=False)
