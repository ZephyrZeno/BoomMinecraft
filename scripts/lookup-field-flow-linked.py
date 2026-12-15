"""Verify ordinary getter calls in a linked Windows image using source PCs and COFF offsets."""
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
    return {symbol for r in plan['ordinary_calls'] for symbol in (r['body'], r['symbol'])}


def verify(image, addresses, materialized, plan, build, programs):
    """Check that the original call sequence reaches the selected methods in every slot."""
    index = plan['template_index']
    role = 'derived-hidden-original-Code-template' + str(index)
    require(plan['verified'] and build['verified'] and not build.get('diagnostic_only')
            and build['parent'] == plan['parent'] and build['namespace'] == plan['namespace']
            and build['added_object_count'] == len(plan['additions']) == 2
            and materialized['verified'] and materialized['role'] == role
            and materialized['all_source_bound_COFF_sections_bytes_relocations_initial_BSS_and_unwind_materialized'],
            'Expected the clean linked program and its complete getter code section')
    LINK.check_objects(plan, build['changed_units'], build['objects'])
    section = materialized['section_bases']['.text$mn']
    original = plan['ordinary_calls']
    require(plan['slots'] > 0 and len(original) == plan['slots'] * 6
            and len({row['method'] for row in original}) == plan['slots'] * 2 and section > 0,
            'Incomplete set of getter and initializer calls')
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
