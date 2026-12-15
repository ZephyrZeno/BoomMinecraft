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
    for key in plan.get('special_keys', []):
        names.update((key['symbol'], key['label'], key['handler']))
    return names


def protected_plan(plan, previous, protected, projected_calls, policy):
    """Reconcile offsets after the stack check is added to each translated method."""
    require(plan['verified'] and not plan['linked'] and plan['special_keys'] and len(plan['additions']) == 2
            and previous['role'] == protected['role'] == plan['additions'][0]['role']
            and previous['object'] == plan['additions'][0]['object'] == protected['raw_object']
            and previous['complete_COFF_equal'] and protected['complete_COFF_equal']
            and previous['object'] != protected['object'] and protected['policy'] == policy
            and protected['assembly']['digest']['sha256'] == policy['projected_sha256']
            and policy['sites'] == 2 * plan['slots'], 'Expected guarded entry and initializer bodies')
    old = plan['ordinary_calls']
    require(len(old) == len(projected_calls) == 3 * plan['slots'], 'Incomplete guarded call inventory')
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
    keys = plan['special_keys']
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
                'Expected read-only executable special targets')
        code = image.at(wrapper, 12)
        require(code[:3] == b'\x4c\x8d\x05' and wrapper + 7 + struct.unpack_from('<i', code, 3)[0] == target
                and code[7] == 0xe9 and wrapper + 12 + struct.unpack_from('<i', code, 8)[0] == handler,
                'Wrong signature address, control register or tail target')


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
    per_slot = 6
    if 'special_keys' in plan:
        require(plan['profile'] == 'lambdaform-dmh-special', 'Only special entries carry kind-3 packets')
        verify_special_keys(image, addresses, plan)
        per_slot = 3
    require(plan['slots'] > 0 and len(original) == plan['slots'] * per_slot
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
