"""Recover method handle calls from original PCs, emitted assembly and x64 COFF."""
import importlib.util
from pathlib import Path
import re


spec = importlib.util.spec_from_file_location('typed_call_coff', Path(__file__).with_name('native-coff-prefix.py'))
COFF = importlib.util.module_from_spec(spec)
spec.loader.exec_module(COFF)

# Runtime helper calls have separate contracts. Match Java entries and the local signature wrappers.
TARGET = re.compile(r'boom_(?:m[0-9]+(?:_body)?|derived_(?:basic|interface|virtual)_\d+_\d+|'
                    r'derived_check_receiver_\d+|batch_call_\d+_\d+_\d+)\Z')
CALL = re.compile(r'^[ \t]*call[ \t]+(boom_\w+)[ \t]*$', re.MULTILINE)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def source_calls(proof, slot):
    """Expand constant-pool references in execution order, including repeated occurrences."""
    shape = proof['entry_shape']
    sites = {item['constant']: item for item in slot['call_sites']}
    caller = slot['definition']['runtime_type_id']
    require(sites and len(sites) == len(slot['call_sites']), 'Expected unique invocation constants')
    result = []
    for op in shape['program']:
        if op['opcode'] != 182:
            continue
        cp = op['operand']['Constant']
        site = sites.get(cp)
        label = f'boom_derived_basic_{caller}_{cp}'
        require(site and site['label'] == label and site['source_opcode'] == 182 and site['mode'] == 2
                and site['caller_type_id'] == caller, 'Wrong invokeBasic wrapper or caller')
        result.append((op['pc'], label))
    require([pc for pc, _ in result] == shape['invoke_PCs']
            and {name for _, name in result} == {site['label'] for site in sites.values()},
            'Every typed site must occur in the original program')
    return result, initializer_calls(proof)


def initializer_calls(proof):
    init = [op for op in proof['original_initializer_program'] if op['opcode'] == 184]
    require(len(init) == 1 and init[0]['operand'] == dict(Constant=proof['classdata_constant'])
            and proof['classdata_member']['method'] == 47111, 'Expected the original ClassData initializer')
    return [(init[0]['pc'], 'boom_m47111')]


def field_source_calls(proof, slot):
    """Recover static helpers, the final Unsafe receiver and ClassData from the original instructions."""
    methods = {m['constant']: m for m in proof['method_bindings']}
    bindings = {b['constant']: b for b in slot['bindings'] if b['kind'] in ('NormalStatic', 'NormalVirtual')}
    entry = slot['methods'][0]
    shape = proof['entry_shape']
    maps = [{k: r[k] for k in ('pc', 'local_slots', 'operand_values')} for r in entry['reference_maps']]
    require(proof['raw_class_name'] == 'java/lang/invoke/LambdaForm$MH'
            and shape['category2_locals_are_not_roots'] and maps == shape['expected_reference_maps']
            and not slot['call_sites'] and methods.keys() == bindings.keys()
            and len(methods) == len(proof['method_bindings']) == len(shape['calls']) + 1,
            'Expected a complete field getter with original reference maps')
    groups = []
    used = set()
    for program in (shape['program'], proof['original_initializer_program']):
        sites = []
        for op in program:
            if op['opcode'] not in (182, 184):
                continue
            cp = op['operand']['Constant']
            require(cp in methods and cp not in used, 'Missing or repeated field call')
            used.add(cp)
            m, binding = methods[cp], bindings[cp]
            require(m['opcode'] == op['opcode'] and m['PCs'] == [op['pc']]
                    and m['holder'] == binding['holder'] and m['declared_slot'] == binding['declared_slot'],
                    'Field call location or declaration changed')
            if op['opcode'] == 182:
                label = f"boom_derived_virtual_{m['holder']}_{m['method_uid']}"
                require(m['native_provider_required'] and m['complete_receiver_domain_is_final_holder']
                        and m['member']['name'] == 'getReference' and binding['kind'] == 'NormalVirtual'
                        and binding['declaration_uid'] == m['method_uid'] and binding['label'] == label,
                        'Field load must call its verified native dispatcher')
            else:
                label = f"boom_m{m['method_uid']}"
                require(m['Java_body_required'] and binding['kind'] == 'NormalStatic'
                        and binding['method_uid'] == m['method_uid'] and binding['code_sha256'] == m['code_sha256'],
                        'Field helper must call its original static entry')
            sites.append((op['pc'], label))
        groups.append(sites)
    require(used == methods.keys() and len(groups[0]) in (4, 5) and len(groups[1]) == 1
            and groups[1][0][1] == 'boom_m47111' and methods[proof['classdata_constant']]['method_uid'] == 47111,
            'Incomplete getter or ClassData invocation')
    return tuple(groups)


def special_source_calls(proof, slot):
    """Match the two original static invocations and the class-local special wrapper."""
    shape = proof['entry_shape']
    caller = slot['definition']['runtime_type_id']
    require(proof['signature_kind'] == 3 and proof['special_declaration']['declaration_uid'] == 46749
            and proof['internal_member']['method'] == 45855 and len(slot['call_sites']) == 1,
            'Expected the original internalMemberName helper and linkToSpecial declaration')
    site, = slot['call_sites']
    constant = proof['special_constant']
    label = f'boom_batch_call_{caller}_{constant}_184'
    require(site['caller_type_id'] == caller and site['label'] == label
            and site['signature_kind'] == 3 and site['source_opcode'] == 184
            and site['constant'] == constant == shape['special_constant']
            and site['invocation_descriptor'] == shape['target_descriptor']
            and site['occurrences'] == [dict(method_ordinal=0, PC=shape['special_PC'], opcode=184)],
            'Wrong special wrapper, descriptor or original occurrence')
    instructions = [(op['pc'], op['opcode'], op['operand']) for op in shape['program']
                    if 182 <= op['opcode'] <= 186]
    require(shape['internal_constant'] == proof['internal_constant'] != constant
            and shape['internal_PC'] < shape['special_PC']
            and instructions == [(shape['internal_PC'], 184, dict(Constant=proof['internal_constant'])),
                                 (shape['special_PC'], 184, dict(Constant=constant))],
            'Original helper and special invocation order must match the instruction stream')
    return [(shape['internal_PC'], 'boom_m45855'), (shape['special_PC'], label)], initializer_calls(proof)


def interface_source_calls(proof, slot, receiver_owner):
    """Keep the shared receiver check distinct from the per-definition interface key."""
    caller = slot['definition']['runtime_type_id']
    shape = proof['shape']
    program = proof['original_entry_program']
    calls = [(op['pc'], op['opcode'], op['operand']) for op in program if 182 <= op['opcode'] <= 186]
    constant = proof['interface_constant']
    require(proof['signature_kind'] == 4 and proof['internal_member']['method'] == 45855
            and len(slot['call_sites']) == 1 and len(calls) == 3
            and calls == [(program[1]['pc'], 184, dict(Constant=proof['internal_constant'])),
                          (shape['check_PC'], 182, dict(Constant=proof['receiver_constant'])),
                          (shape['interface_PC'], 184, dict(Constant=constant))],
            'Original member lookup, receiver check and interface entry required in order')
    site, = slot['call_sites']
    label = f'boom_derived_interface_{caller}_{constant}'
    require(site['caller_type_id'] == caller and site['constant'] == constant and site['label'] == label
            and site['signature_kind'] == 4 and site['source_opcode'] == 184
            and site['original_declaration_uid'] == 46750
            and site['invocation_descriptor'] == shape['target_descriptor']
            and site['occurrences'] == [dict(method_ordinal=0, PC=shape['interface_PC'], opcode=184)],
            'Wrong interface wrapper or invocation descriptor')
    return [(calls[0][0], 'boom_m45855'),
            (shape['check_PC'], f'boom_derived_check_receiver_{receiver_owner}'),
            (shape['interface_PC'], label)], initializer_calls(proof)


def assembly_calls(assembly, name, pcs):
    """Match calls within exact bytecode labels, independent of procedure prologues."""
    begin, end = name + ' PROC FRAME\n', name + ' ENDP'
    require(assembly.count(begin) == assembly.count(end) == 1, 'Missing or duplicate assembly body')
    body = assembly.split(begin, 1)[1].split(end, 1)[0]
    labels = list(re.finditer(r'^' + re.escape(name) + r'_L(\d+):[ \t]*$', body, re.MULTILINE))
    require(pcs and pcs == sorted(set(pcs)) == [int(m[1]) for m in labels],
            'Missing or reordered assembly labels')
    calls = []
    for i, label in enumerate(labels):
        stop = labels[i + 1].start() if i + 1 < len(labels) else len(body)
        for match in CALL.finditer(body, label.end(), stop):
            if TARGET.fullmatch(match[1]):
                calls.append((pcs[i], match[1]))
    return calls


def relocations(section, start, end, uid, expected):
    """Check that each source call owns one unpatched AMD64 REL32 operand."""
    raw = section['raw']
    require(0 <= start < end <= len(raw), 'Invalid method bounds')
    sites = [(offset, kind, addend, target) for offset, kind, addend, target in section['relocations']
             if start <= offset < end and TARGET.fullmatch(target[0])]
    require(len(expected) == len(sites), 'Unexpected Java call relocation count')
    calls = []
    after = start
    for (pc, symbol), (offset, kind, addend, target) in zip(expected, sites, strict=True):
        at = offset - 1
        require(after <= at and at + 5 <= end and raw[at:at + 5] == b'\xe8\0\0\0\0'
                and kind == 4 and addend == '00000000' and target[0] == symbol and target[2] == 0,
                'Original Java call must target the expected external symbol at an intact rel32 instruction')
        calls.append(dict(method=uid, pc=pc, symbol=symbol, offset=at, relative_to_function=at - start))
        after = at + 5
    return calls


def check_long_maps(shape, entry):
    """Compare the JVM reference state before every instruction with the emitted maps."""
    if 'J' in shape['parameter_descriptors']:
        require(entry['name'] == 'reinvoke', 'Expected original bound reinvoke entry')
        check_mh_long_maps(shape, entry)
        return
    program = shape['program']
    maps = [{k: row[k] for k in ('pc', 'local_slots', 'operand_values')}
            for row in entry['reference_maps']]
    require(entry['name'] == 'reinvoke' and entry['descriptor'] ==
            '(' + ''.join(shape['parameter_descriptors']) + ')J'
            and shape['entry_result_descriptor'] == 'J' and len(program) >= 2
            and [op['opcode'] for op in program[-2:]] == [182, 173]
            and [row['pc'] for row in maps] == [op['pc'] for op in program]
            and maps == shape['expected_reference_maps']
            and maps[-2]['operand_values'] and not maps[-1]['operand_values'],
            'Bound long reference maps do not match the original invokeBasic and lreturn')


def check_mh_long_maps(shape, entry):
    """Verify all intermediate roots and the width of the return for a long MH composition."""
    program = shape['program']
    result = shape['entry_result_descriptor']
    terminal = {'J': 173, 'I': 172, 'V': 177, 'Ljava/lang/Object;': 176}
    maps = [{k: row[k] for k in ('pc', 'local_slots', 'operand_values')}
            for row in entry['reference_maps']]
    require(entry['descriptor'] == '(' + ''.join(shape['parameter_descriptors']) + ')' + result
            and result in terminal and len(program) >= 2 and program[-1]['opcode'] == terminal[result]
            and program[-1]['pc'] == shape['return_PC']
            and [op['pc'] for op in program if op['opcode'] == 182] == shape['invoke_PCs']
            and shape['invoke_PCs'] and shape['long_values_are_GC_references'] is False
            and shape['category2_TOP_loads_forbidden'] is True
            and [row['pc'] for row in maps] == [op['pc'] for op in program]
            and maps == shape['expected_reference_maps']
            and maps[-1]['operand_values'] == ([0] if result == 'Ljava/lang/Object;' else []),
            'Long MH composition lost its original result or intermediate reference maps')


def review(io, namespace, carrier, unit, proof):
    """Verify logical or stack-guarded entries and report offsets for the selected object."""
    require(proof['verified'] and namespace['slots'] and len(namespace['slots']) == len(carrier['slots']),
            'Expected a complete typed method handle definition')
    interface = namespace['source_families'] == ['interface']
    if interface:
        require(proof['raw_class_name'] == 'java/lang/invoke/LambdaForm$DMH'
                and namespace['slots'][0]['type_id'] == namespace['old_type_capacity'],
                'Interface definitions must share the receiver check of their first slot')

        def recover(original, slot):
            return interface_source_calls(original, slot, namespace['old_type_capacity'])
    elif namespace['source_families'] == ['special']:
        recover = special_source_calls
    elif namespace['source_families'] == ['field']:
        recover = field_source_calls
    else:
        families = namespace['source_families']
        shape = proof['entry_shape']
        wide = shape['entry_result_descriptor'] == 'D' or 'D' in shape['parameter_descriptors']
        uses_long = shape['entry_result_descriptor'] == 'J' or 'J' in shape['parameter_descriptors']
        require(families in (['reference_double'], ['bound_double'], ['typed'], ['bound_long'], ['long'])
                and wide == (families in (['reference_double'], ['bound_double']))
                and (families == ['long'] or uses_long == (families == ['bound_long']))
                and proof['invoke_declaration']['declaration_uid'] == 46746,
                'Expected a matching typed invokeBasic definition')
        recover = source_calls
    obj = COFF.read_coff(io.checked(unit['object']))
    require(unit['complete_COFF_equal'] and COFF.O.normalized_coff(io.checked(unit['canonical_object']))
            == obj['normalized'], 'Independent object differs from this assembly')
    assembly = io.checked(unit['assembly']).read_text(encoding='utf8')
    section = obj['sections']['.text$mn']
    exports = {f"boom_m{m['id']}{suffix}" for slot in namespace['slots']
               for m in slot['methods'] for suffix in ('', '_body')}
    symbols = [row for row, _ in obj['symbols'] if row[0] in exports and row[2:] == ('.text$mn', 32, 2)]
    starts = {row[0]: row[1] for row in symbols}
    require(set(unit['exports']) == exports == starts.keys() and len(symbols) == len(set(starts.values()))
            == 4 * len(namespace['slots']), 'Expected distinct entries and bodies for every class slot')
    positions = sorted(starts.values())
    ends = dict(zip(positions, positions[1:] + [len(section['raw'])], strict=True))
    calls = []
    entry = proof['original_entry_program'] if interface else proof['entry_shape']['program']
    programs = entry, proof['original_initializer_program']
    for original, compiled in zip(namespace['slots'], carrier['slots'], strict=True):
        require(original['type_id'] == compiled['definition']['runtime_type_id'], 'Mismatched generated caller')
        expected = recover(proof, compiled)
        if namespace['source_families'] == ['bound_long']:
            require(proof['raw_class_name'] == 'java/lang/invoke/LambdaForm$BMH', 'Expected original BMH class')
            check_long_maps(proof['entry_shape'], compiled['methods'][0])
        elif namespace['source_families'] == ['long']:
            require(proof['raw_class_name'] == 'java/lang/invoke/LambdaForm$MH'
                    and proof['category2_slots_source_checked'] and not proof['long_values_are_GC_references'],
                    'Expected a verified long MH definition')
            check_mh_long_maps(proof['entry_shape'], compiled['methods'][0])
        for assigned, method, ops, wanted in zip(original['methods'], compiled['methods'], programs, expected,
                                                 strict=True):
            uid = assigned['id']
            name = f'boom_m{uid}_body'
            pcs = [op['pc'] for op in ops]
            require(uid == method['method_uid'] and assigned['name'] == method['name']
                    and method['original_PC_sequence'] == pcs and assembly_calls(assembly, name, pcs) == wanted,
                    'Original program and emitted calls disagree')
            start = starts[name]
            calls.extend(relocations(section, start, ends[start], uid, wanted))
    return calls
