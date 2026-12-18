"""Verify original hidden method calls in a linked Windows image using source PCs and COFF offsets."""
from pathlib import Path
import importlib.util
import struct


spec = importlib.util.spec_from_file_location('field_selection', Path(__file__).with_name('lookup-flow-link-plan.py'))
LINK = importlib.util.module_from_spec(spec)
spec.loader.exec_module(LINK)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def trace_locations(body, original_pcs):
    """Find the one frame slot that records every original instruction in order.

    Other locals can receive the same immediate. In particular the generated
    epilogue stores 0 and 1 in a separate exception status slot.
    """
    require(original_pcs and original_pcs == sorted(set(original_pcs)), 'Ordered original PCs required')
    by_slot = {}
    for prefix, size in ((b'\xc7\x84\x24', 4), (b'\xc7\x44\x24', 1)):
        at = body.find(prefix)
        while at >= 0:
            pos = at + len(prefix)
            end = pos + size + 4
            if end <= len(body):
                slot = int.from_bytes(body[pos:pos+size], 'little', signed=True)
                value, = struct.unpack_from('<I', body, pos+size)
                if slot >= 0:
                    by_slot.setdefault(slot, []).append((at, end, value))
            at = body.find(prefix, at + 1)
    matches = []
    for slot, rows in by_slot.items():
        rows.sort()
        if [v for _, _, v in rows] == original_pcs and all(a[1] <= b[0] for a, b in zip(rows, rows[1:])):
            matches.append((slot, {v: (start, end) for start, end, v in rows}))
    require(len(matches) == 1, 'Expected one complete frame trace for the original instruction sequence')
    return matches[0]


def symbols(plan):
    names = {symbol for r in plan['ordinary_calls'] for symbol in (r['body'], r['symbol'])}
    for key in plan.get('special_keys', []) + plan.get('interface_keys', []):
        names.update((key['symbol'], key['label'], key['handler']))
    if 'interface_keys' in plan:
        receiver = plan['receiver']
        names.update((receiver['label'], receiver['table_symbol'],
                      'boom_t' + str(receiver['symbolic_owner']), 'boom_batch_virtual_invoke'))
    if 'bound_sites' in plan:
        names.update(('boom_mhn_invoke_exact_pool', 'boom_mhn_invoke_exact_external'))
    return names


def _field_count(plan):
    calls = plan['field_calls']
    require(plan['slots'] > 0 and len(calls) in (5 * plan['slots'], 6 * plan['slots'])
            and calls == [[r['method'], r['pc'], r['symbol']] for r in plan['ordinary_calls']],
            'Field calls must preserve the original getter and ClassData initializer')
    return len(calls)


def protected_plan(plan, previous, protected, projected_calls, policy):
    """Reconcile offsets after the stack check is added to each translated method."""
    bound = plan.get('bound_sites')
    interface = plan.get('interface_keys')
    require(sum(k in plan for k in ('bound_sites', 'special_keys', 'interface_keys', 'field_calls')) == 1,
            'Expected one kind of dynamic call metadata')
    require(plan['verified'] and not plan['linked'] and len(plan['additions']) == 2
            and previous['role'] == protected['role'] == plan['additions'][0]['role']
            and previous['object'] == plan['additions'][0]['object'] == protected['raw_object']
            and previous['complete_COFF_equal'] and protected['complete_COFF_equal']
            and previous['object'] != protected['object'] and protected['policy'] == policy
            and protected['assembly']['digest']['sha256'] == policy['projected_sha256']
            and policy['sites'] == 2 * plan['slots'], 'Expected guarded entry and initializer bodies')
    old = plan['ordinary_calls']
    expected = (4 if interface else 3) * plan['slots']
    if bound:
        expected = plan['slots'] + sum(len(site['pcs']) for site in bound)
    elif 'field_calls' in plan:
        expected = _field_count(plan)
    require(len(old) == len(projected_calls) == expected, 'Incomplete guarded call inventory')
    calls = []
    end = 0
    for prior, after in zip(old, projected_calls, strict=True):
        require(all(prior[k] == after[k] for k in ('method', 'pc', 'symbol'))
                and 0 <= after['relative_to_function'] <= after['offset'] and end <= after['offset'],
                'A stack check must preserve the original caller, bytecode position and target')
        calls.append(dict(after, body=prior['body']))
        end = after['offset'] + 5
    additions = [dict(plan['additions'][0], object=protected['object']), plan['additions'][1]]
    return dict(plan, ordinary_calls=calls, additions=additions, unguarded_entry=previous['object'],
                stack_guard_policy=policy)


def verify_special_keys(image, addresses, plan):
    """Validate each read-only kind-3 key and its actual Win64 tail jump."""
    _verify_keys(image, addresses, plan, plan['special_keys'])


def _verify_keys(image, addresses, plan, keys):
    require(len(keys) == plan['slots'] and len({r['symbol'] for r in keys}) == len(keys)
            and len({addresses[r['label']] for r in keys}) == len(keys)
            and len({addresses[r['symbol']] for r in keys}) == len(keys),
            'One distinct signature wrapper and packet for each class')
    calls = {(row['method'], row['pc']): row['symbol'] for row in plan['ordinary_calls']}
    for key in keys:
        packet = bytes.fromhex(key['packet'])
        target = addresses[key['symbol']]
        wrapper = addresses[key['label']]
        handler = addresses[key['handler']]
        require(key['handler'] == 'boom_mhn_intrinsic_signature_invoke'
                and calls.get((key['caller'], key['pc'])) == key['label']
                and image.virtual_section(target, len(packet))['flags'] & 0xa0000000 == 0
                and image.at(target, len(packet)) == packet, 'Missing or mismatched read-only signature packet')
        require(image.virtual_section(wrapper, 12)['flags'] & 0xa0000000 == 0x20000000
                and image.virtual_section(handler, 1)['flags'] & 0xa0000000 == 0x20000000,
                'Expected read-only executable signature targets')
        code = image.at(wrapper, 12)
        require(code[:3] == b'\x4c\x8d\x05' and wrapper + 7 + struct.unpack_from('<i', code, 3)[0] == target
                and code[7] == 0xe9 and wrapper + 12 + struct.unpack_from('<i', code, 8)[0] == handler,
                'Wrong signature address, control register or tail target')


def verify_interface_keys(image, addresses, plan):
    """Check the full packet and both receiver constraints in the linked program."""
    keys = plan['interface_keys']
    for key in keys:
        packet = bytes.fromhex(key['packet'])
        require(len(packet) >= 72 and struct.unpack_from('<5I', packet) ==
                (0x4e475342, 1, 64, len(packet), 4), 'Expected a complete kind-4 key')
    _verify_keys(image, addresses, plan, keys)
    receiver = plan['receiver']
    start = addresses[receiver['label']]
    table = addresses[receiver['table_symbol']]
    target = addresses['boom_batch_virtual_invoke']
    holder = addresses['boom_t' + str(receiver['symbolic_owner'])]
    code = image.at(start, 19)
    require(image.virtual_section(start, 19)['flags'] & 0xa0000000 == 0x20000000
            and image.virtual_section(target, 1)['flags'] & 0xa0000000 == 0x20000000
            and code[:3] == b'\x4c\x8d\x05' and code[7:10] == b'\x4c\x8d\x0d' and code[14] == 0xe9
            and start + 7 + struct.unpack_from('<i', code, 3)[0] == table
            and start + 19 + struct.unpack_from('<i', code, 15)[0] == target,
            'Receiver check must use the original virtual table and dispatch service')
    constraints = start + 14 + struct.unpack_from('<i', code, 10)[0]
    require(image.virtual_section(constraints, 16)['flags'] & 0xa0000000 == 0
            and image.at(constraints, 16) == struct.pack('<QQ', image.base + holder, image.base + holder),
            'Wrong receiver constraint pair')


def verify_bound_sites(image, addresses, plan):
    """Follow each linked mode-2 wrapper to its MHSI header and typed argument vector."""
    sites = plan['bound_sites']
    pool = addresses['boom_mhn_invoke_exact_pool']
    handler = addresses['boom_mhn_invoke_exact_external']
    require(sites and len({s['caller'] for s in sites}) == plan['slots']
            and len({addresses[s['label']] for s in sites}) == len(sites)
            and image.virtual_section(handler, 1)['flags'] & 0xa0000000 == 0x20000000,
            'Distinct bound wrappers and a read-only executable invokeBasic target required')
    claimed, headers = set(), set()
    for site in sites:
        wrapper = addresses[site['label']]
        require(image.virtual_section(wrapper, 19)['flags'] & 0xa0000000 == 0x20000000,
                'Bound call wrapper must be executable and read-only')
        code = image.at(wrapper, 19)
        header = wrapper + 7 + struct.unpack_from('<i', code, 3)[0]
        require(code[:3] == b'\x4c\x8d\x05' and code[7:10] == b'\x4c\x8d\x0d' and code[14] == 0xe9
                and wrapper + 14 + struct.unpack_from('<i', code, 10)[0] == pool
                and wrapper + 19 + struct.unpack_from('<i', code, 15)[0] == handler,
                'Expected the original signature in R8, the invoke pool in R9 and the exact tail target')
        require(header not in headers and header % 8 == 0
                and not image.virtual_section(header, 64)['flags'] & 0xa0000000,
                'Missing, mutable or shared bound signature')
        headers.add(header)
        words = struct.unpack('<8I4Q', image.at(header, 64))
        types = site['arguments']
        require(words[:8] == (0x4953484D, 1, 64, 2, len(types), site['result'], site['class_id'], site['constant'])
                and words[9:] == (site['epoch'], site['token'], 0), 'Bound signature identity or epoch changed')
        if types:
            vector = words[8] - image.base
            size = 4 * len(types)
            require(vector > 0 and vector % 4 == 0 and not image.virtual_section(vector, size)['flags'] & 0xa0000000
                    and image.at(vector, size) == struct.pack('<' + 'I' * len(types), *types),
                    'Incorrect or mutable invokeBasic arguments')
        else:
            require(words[8] == 0, 'A zero-argument site has no type vector')
        for pc in site['pcs']:
            key = (site['caller'], pc, site['label'])
            require(key not in claimed, 'Duplicate bound call position')
            claimed.add(key)
    actual = {(r['method'], r['pc'], r['symbol']) for r in plan['ordinary_calls'] if r['symbol'] != 'boom_m47111'}
    require(claimed == actual, 'Every invokeBasic occurrence requires one original signature')


def verify(image, addresses, materialized, plan, build, programs):
    """Check that the original call sequence reaches the selected methods in every slot."""
    index = plan['template_index']
    role = 'derived-hidden-original-Code-template' + str(index)
    require(plan['verified'] and build['verified'] and not build.get('diagnostic_only')
            and build['parent'] == plan['parent'] and build['namespace'] == plan['namespace']
            and build['added_object_count'] == len(plan['additions']) == 2
            and materialized['verified'] and materialized['role'] == role
            and materialized['all_source_bound_COFF_sections_bytes_relocations_initial_BSS_and_unwind_materialized'],
            'Expected the clean linked program and its complete hidden code section')
    LINK.check_objects(plan, build['changed_units'], build['objects'])
    section = materialized['section_bases']['.text$mn']
    original = plan['ordinary_calls']
    require(sum(k in plan for k in ('bound_sites', 'special_keys', 'interface_keys', 'field_calls')) <= 1,
            'Conflicting method handle invocation kinds')
    expected = _field_count(plan) if 'field_calls' in plan else 6 * plan['slots']
    if 'bound_sites' in plan:
        require(plan['profile'] == 'lambdaform-mh-static-entry' and 'special_keys' not in plan,
                'Only bound entries carry mode-2 sites in this plan')
        verify_bound_sites(image, addresses, plan)
        expected = plan['slots'] + sum(len(site['pcs']) for site in plan['bound_sites'])
    elif 'interface_keys' in plan:
        require(plan['profile'] == 'lambdaform-dmh-interface', 'Wrong interface entry profile')
        verify_interface_keys(image, addresses, plan)
        expected = 4 * plan['slots']
    elif 'special_keys' in plan:
        require(plan['profile'] == 'lambdaform-dmh-special', 'Only special entries carry kind-3 packets')
        verify_special_keys(image, addresses, plan)
        expected = 3 * plan['slots']
    require(plan['slots'] > 0 and len(original) == expected
            and len({row['method'] for row in original}) == plan['slots'] * 2 and section > 0,
            'Incomplete set of hidden entry and initializer calls')
    ends = {start: end for start, end, _ in materialized['runtime_functions']}
    require(len(ends) == len(materialized['runtime_functions']) and all(a > 0 and b > a for a, b in ends.items()),
            'Complete unique unwind intervals required')
    require(set(programs) == {r['method'] for r in original}, 'Expected the exact original method inventory')
    bodies, linked = {}, []
    for row in original:
        uid, pc = row['method'], row['pc']
        require(row['body'] == f'boom_m{uid}_body', 'Wrong caller')
        start = addresses[row['body']]
        require(start in ends and row['relative_to_function'] >= 0
                and section + row['offset'] == start + row['relative_to_function'],
                'Linked method and original object offsets do not agree')
        if uid not in bodies:
            length = ends[start] - start
            require(image.virtual_section(start, length)['flags'] & 0xa0000000 == 0x20000000,
                    'Expected a read-only executable method')
            body = image.at(start, length)
            slot, locations = trace_locations(body, programs[uid])
            bodies[uid] = body, slot, locations
        body, slot, locations = bodies[uid]
        require(pc in locations and pc + 3 in locations and programs[uid][programs[uid].index(pc) + 1] == pc + 3,
                'Expected a three-byte invocation in the original program')
        lo, hi = locations[pc][1], locations[pc + 3][0]
        target = addresses[row['symbol']]
        require(target > 0 and image.virtual_section(target, 1)['flags'] & 0xa0000000 == 0x20000000,
                'Expected a read-only executable target')
        hits = [i for i in range(lo, hi - 4) if body[i] == 232
                and start + i + 5 + struct.unpack_from('<i', body, i + 1)[0] == target]
        require(hits == [row['relative_to_function']], 'Missing or misplaced original call relocation')
        linked.append(dict(caller=uid, PC=pc, end_PC=pc + 3, label=row['symbol'], frame_pc_slot=slot,
                           call_RVA=start + hits[0], adapter_RVA=target))
    require(len({x['call_RVA'] for x in linked}) == len(linked), 'Overlapping calls')
    return linked
