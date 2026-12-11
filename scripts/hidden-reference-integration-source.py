"""Derive hidden-LF image dimensions and check exact raw invocation packets.

Build-side source checks only: no Code emission, Class initialization, linking
or execution. Actual parent/provenance and machine admission remain obligations
of the caller. Counts come from declarations, retained ledgers and actual roots.
"""
import re


def require(value, message):
    if not value:
        raise ValueError(message)


def plan(previous, namespace, root_scope, *, name_capacity, STE_rows, actual_objects):
    slots = namespace['slots']
    require(slots and namespace['old_type_capacity'] == previous['type_capacity'] and
            namespace['old_method_capacity'] == previous['method_capacity'] and
            namespace['old_field_capacity'] == previous['field_capacity'], 'Exact parent identity tails required')
    require(namespace['all_slots'] == previous['all_slots'] + slots and
            namespace['templates'][:-1] == previous['templates'] and
            len(namespace['templates']) == len(previous['templates']) + 1,
            'One hidden template with an exact retained slot prefix required')
    require(namespace['all_normal_additions'] == previous['all_normal_additions'] and
            namespace['all_named_additions'] == previous['all_named_additions'] and
            not namespace['named_additions'], 'No ordinary/named identity may change in a hidden append')
    methods = [method for slot in slots for method in slot['methods']]
    fields = [slot['static_field'] for slot in slots]
    for key, rows, count in [('type_capacity', slots, len(slots)),
                             ('method_capacity', methods, len(methods)),
                             ('field_capacity', fields, len(fields))]:
        start = previous[key]
        require(namespace[key] == start + count < 2**32, 'Declaration-derived identity capacity differs: ' + key)
        require([row['type_id'] if key == 'type_capacity' else row['id'] for row in rows] == list(range(start, start + count)),
                'Complete contiguous identity tail required: ' + key)
    require(namespace['runtime_rows'] == previous['runtime_rows'] + len(slots), 'One runtime row per hidden Class required')
    for slot in slots:
        require(slot['template_index'] == len(previous['templates']) and len(slot['methods']) == 2 and
                [row['name'] for row in slot['methods']] == ['invoke', '<clinit>'] and
                all(row['access'] == 8 and row['class_id'] == slot['type_id'] for row in slot['methods']) and
                slot['static_field']['name'] == '_D_0' and slot['static_field']['access'] == 24,
                'Complete original static entry, initializer and ClassData declarations required')
    spans = namespace['new_failure_root_spans']
    cells = len(fields) + len(slots)
    require(len(spans) == 1 and spans[0]['count'] == cells, 'Exact physical ClassData/failure span required')
    keys = ('total_spans', 'selected_spans', 'selected_cells', 'ordinary_static_cells', 'Class_module_loader_cells')
    require(all(type(root_scope[key]) is int and 0 < root_scope[key] < 2**32 for key in keys), 'Actual positive root scope required')
    require(type(name_capacity) is int and 0 < name_capacity < 2**32 and
            type(STE_rows) is int and 0 < STE_rows < 2**32 and type(actual_objects) is int and actual_objects > 0,
            'Actual loading/frame/object dimensions required')
    expected = dict(root_scope)
    expected.update(total_spans=root_scope['total_spans'] + len(spans),
                    selected_spans=root_scope['selected_spans'] + len(spans),
                    selected_cells=root_scope['selected_cells'] + cells,
                    Class_module_loader_cells=root_scope['Class_module_loader_cells'] + len(slots),
                    new_ClassData_failure_cells=cells)
    return dict(verified=True, hidden_classes=len(slots), hidden_methods=len(methods),
                hidden_fields=len(fields), hidden_clinits=sum(row['name'] == '<clinit>' for row in methods),
                static_entry_rows=sum(row['name'] != '<clinit>' for row in methods),
                template_index=len(previous['templates']), hidden_templates=len(namespace['templates']),
                hidden_slots=len(namespace['all_slots']), retained_named_classes=len(previous['all_named_additions']),
                type_capacity=namespace['type_capacity'], method_capacity=namespace['method_capacity'],
                field_capacity=namespace['field_capacity'], runtime_rows=namespace['runtime_rows'],
                old_STE_rows=STE_rows, STE_rows=STE_rows + len(methods), name_capacity=name_capacity,
                previous_root_scope=root_scope, root_scope=expected, new_root_cells=cells,
                actual_objects=actual_objects, all_counts_from_declarations_and_current_parent=True)


def review_sites(shape, carrier, namespace, bspc, sorts, assembly):
    """Join each source CP/domain to the actual MHSI64/1 assembly declaration."""
    require(len(sorts) == bspc['type_capacity'] == namespace['type_capacity'], 'Exact current dense sort domain required')
    ids = bspc['canonical_type_ids']
    require(sorts[ids['Object']] == 1 and sorts[ids['I']] == 6 and sorts[ids['V']] == 10 and sorts[4941] == 1,
            'Exact Object/int/void and MethodHandle sort roles required')
    expected = {row['constant']: row for row in shape['invoke_sites']}
    require(expected and len(expected) == len(shape['invoke_sites']), 'Distinct original invoke CP domains required')
    require(len(carrier['slots']) == len(namespace['slots']), 'Complete compiler slot cohort required')
    records = []
    for slot, reserved in zip(carrier['slots'], namespace['slots']):
        caller = slot['definition']['runtime_type_id']
        require(caller == reserved['type_id'] and sorts[caller] == 1, 'Exact reserved hidden caller identity required')
        sites = slot['call_sites']
        require(len(sites) == len(expected) and {site['constant'] for site in sites} == set(expected),
                'Every original signature domain required exactly once')
        for site in sites:
            cp = site['constant']
            original = expected[cp]
            descriptor = original['invocation_descriptor']
            parsed = re.fullmatch(r'\(((?:Ljava/lang/Object;){0,31})\)(Ljava/lang/Object;|I|V)', descriptor)
            require(parsed is not None, 'Explicit Object arguments and exact result descriptor required')
            arguments = [ids['Object']] * (len(parsed[1]) // len('Ljava/lang/Object;'))
            result = ids[{'Ljava/lang/Object;': 'Object', 'I': 'I', 'V': 'V'}[parsed[2]]]
            require(site['mode'] == 2 and site['source_opcode'] == 182 and site['caller_type_id'] == caller and
                    site['entry_point'] == 'boom_mhn_invoke_exact_external' and
                    site['invocation_descriptor'] == descriptor and site['user_parameter_type_ids'] == arguments and
                    site['raw_parameter_type_ids'] == [4941, *arguments] and site['return_type_id'] == result and
                    site['user_argument_count'] == len(arguments) and site['raw_argument_count'] == len(arguments) + 1 and
                    site['occurrences'] == [dict(method_ordinal=0, PC=pc, opcode=182) for pc in original['invoke_PCs']],
                    'Original descriptor, receiver, result and complete call occurrences must remain exact')
            vector = f'boom_derived_sigpoly_types_{caller}_{cp}'
            pointer = 'OFFSET ' + vector if arguments else '0'
            block = (f'boom_derived_sigpoly_site_{caller}_{cp} DWORD 04953484Dh,1,64,2\n'
                     f' DWORD {len(arguments)},{result},{caller},{cp}\n QWORD {pointer}\n'
                     f' QWORD {bspc["source_epoch"]},{bspc["namespace_token"]},0\n')
            require(assembly.count(block) == 1, 'Complete exact per-CP raw request required in actual support assembly')
            if arguments:
                require(assembly.count(vector + ' DWORD ' + ','.join(map(str, arguments)) + '\n') == 1,
                        'Complete original argument type vector required')
            records.append(dict(caller=caller, CP=cp, full_user_argument_ids=arguments, result=result,
                                mode=2, request_ABI='MHSI64/1', complete_BSGN=False,
                                original_call_PCs=site['occurrences']))
    require(not re.search(r'^\s*BYTE 66,83,71,78(?:,|$)', assembly, re.M),
            'Raw MHSI requests must not be relabeled complete BSGN packets')
    return records
