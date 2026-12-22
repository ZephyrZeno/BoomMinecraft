"""Bind straight-line reference transfers and forwarded predicates to linked Win64 stack slots."""
import hashlib
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re
import struct


_spec = spec_from_file_location('chain_slots', Path(__file__).with_name('original-reference-chain-linked.py'))
CHAIN = module_from_spec(_spec)
_spec.loader.exec_module(CHAIN)
STEPS, require = CHAIN.STEPS, CHAIN.require
REF = r'L[^;()\[]+;'


def signature(desc):
    match = re.fullmatch(r'\(((?:' + REF + r')*)\)(' + REF + '|V)', desc)
    require(match, 'Expected object arguments and an object or void result')
    return match[1].count(';'), int(match[2] != 'V')


def plan(method, calls, fields, objects):
    """Use declared argument counts and stack effects, never frame offsets from the assembly."""
    code = bytes.fromhex(method['Code_hex'])
    uid, locals_ = method['UID'], method['max_locals']
    predicate = method['descriptor'] == '()Z'
    args, result = (0, 1) if predicate else signature(method['descriptor'])
    require(code and not method['access'] & 0x520 and not method['original_handlers']
            and not method['deferred_types'] and hashlib.sha256(code).hexdigest() == method['Code_SHA256']
            and locals_ == args + int(not method['access'] & 8), 'Wrong original method or argument frame')
    refs = [*calls, *fields, *objects]
    by_pc = {row['PC']: row for row in refs}
    require(len(by_pc) == len(refs) and all(r['caller'] == uid for r in refs), 'Ambiguous bytecode site')
    pc = depth = peak = 0
    rows = []
    while pc < len(code):
        op = code[pc]
        edge = by_pc.pop(pc, None)
        size, pop, push, source = 1, 0, 1, None
        if 42 <= op <= 45:
            source = op - 42
            require(source < locals_ and edge is None, 'Invalid reference load')
        elif op == 89:
            require(depth and edge is None, 'Invalid reference duplication')
            source = locals_ + depth - 1
        elif op in (172, 176, 177):
            require(pc + 1 == len(code) and depth == result == int(op != 177) and edge is None
                    and (op == 172) == predicate
                    and (not predicate or rows and rows[-1]['opcode'] in (182, 185)
                         and rows[-1]['edge']['member']['descriptor'] == '()Z'),
                    'Invalid return or remaining operands')
            pop, push = result, 0
        else:
            require(op in (180, 181, 182, 183, 184, 185, 187) and edge is not None, 'Unsupported reference operation')
            size = 5 if op == 185 else 3
            require(pc + size <= len(code) and edge['end_PC'] == pc + size
                    and int.from_bytes(code[pc+1:pc+3], 'big') == edge['constant'] > 0,
                    'Wrong instruction extent or constant')
            if op == 187:
                require(edge in objects and edge['label'] == 'boom_object_new', 'Unbound allocation')
            elif op in (180, 181):
                require(edge in fields and edge['opcode'] == op and edge['reference'] and edge['storage_bytes'] == 8
                        and re.fullmatch(REF, edge['field']['descriptor'])
                        and edge['label'] == 'boom_field_map' + str(edge['map_id']), 'Wrong reference field')
                pop, push = (1, 1) if op == 180 else (2, 0)
            else:
                require(edge in calls and edge['opcode'] == op, 'Different call site')
                desc = edge['member']['descriptor']
                if desc == '()Z':
                    require(predicate and op in (182, 185) and code[pc+size:] == b'\xac',
                            'Expected immediate return of the boolean result')
                    pop, push = 0, 1
                else:
                    pop, push = signature(desc)
                pop += int(op != 184)
                require(0 < pop <= 8, 'Unsupported Win64 argument block')
                if op in (182, 185):
                    dispatch = 'interface-dispatch' if op == 185 else 'virtual-dispatch'
                    require(edge['kind'] == dispatch and edge['member']['interface'] is (op == 185)
                            and (op != 185 or code[pc+3:pc+5] == bytes((pop, 0)))
                            and edge['label'] == f"boom_batch_call_{method['Class']}_{edge['constant']}_{op}",
                            'Wrong dispatch argument count or binding')
                else:
                    require(edge['kind'] in ('original-code', 'selected')
                            and edge['label'] == 'boom_m' + str(edge['target'])
                            and not edge['member']['interface']
                            and (op == 184 and edge['member']['name'] not in ('<init>', '<clinit>')
                                 or op == 183 and edge['member']['name'] == '<init>' and not push),
                            'Wrong constructor or static target')
        require(depth >= pop, 'Reference stack underflow')
        depth -= pop
        rows.append(dict(PC=pc, opcode=op, source=source, slot=locals_+depth, pop=pop, push=push, edge=edge))
        depth += push
        peak = max(peak, depth)
        pc += size
    require(not by_pc and not depth and peak == method['max_stack'] and rows[-1]['opcode'] in (172, 176, 177)
            and [r['PC'] for r in rows] == method['emitted_PCs'], 'Incomplete operand stack plan')
    return rows


hx = bytes.fromhex
word = struct.Struct('<I').pack


def mem(prefix, slot):
    return hx(prefix) + word(192 + 8 * slot)


def load(slot):
    return mem('488b8424', slot)


def store(slot):
    return mem('48898424', slot)


def _invoke(body, lo, at, hi, row, uid, throw):
    pc, slot = row['PC'], row['slot']
    context = hx('4c8b542430')
    if row['opcode'] in (182, 185):
        stamp = hx('41c74204') + word(pc) + hx('41c74208') + word(uid)
        check = context + stamp + mem('4883bc24', slot) + b'\x00'
        require(body[lo:lo+len(check)] == check, 'Wrong dispatch receiver slot')
        lo, nonnull = CHAIN._branch(body, lo+len(check), True)
        error = context + hx('41c702 04000000') + stamp
        require(body[lo:lo+len(error)] == error, 'Wrong receiver error')
        lo, target = CHAIN._branch(body, lo+len(error), False)
        require(nonnull == lo and target == throw, 'Unexpected null path')
    args = b''.join(load(slot + i) + hx('48894424') + bytes([64 + i * 8]) for i in range(row['pop']))
    require(body[lo:at] == args + hx('488b4c2430 488d542440'), 'Wrong forwarded arguments')
    pending = context + hx('41833a00')
    require(body[at+5:at+5+len(pending)] == pending, 'Missing pending exception check')
    end, target = CHAIN._branch(body, at+5+len(pending), True)
    require(target == throw and body[end:hi] == (store(slot) if row['push'] else b''), 'Wrong invoke result')


def _field(body, lo, at, hi, row, uid, throw):
    slot = row['slot']
    require(body[lo:at] == mem('488b8c24', slot) + hx('488b542430'), 'Wrong field receiver')
    check = hx('4c8b542430 41833a00')
    require(body[at+5:at+5+len(check)] == check, 'Missing field error check')
    pos = at + 5 + len(check)
    require(body[pos:pos+1] == b'\x74' and pos + 2 <= hi, 'Expected field success branch')
    ok = pos + 2 + struct.unpack_from('<b', body, pos+1)[0]
    stamp = hx('41c74204') + word(row['PC']) + hx('41c74208') + word(uid)
    require(body[pos+2:pos+2+len(stamp)] == stamp, 'Wrong field exception location')
    end, target = CHAIN._branch(body, pos+2+len(stamp), False)
    value = hx('488b00') + store(slot) if row['push'] else hx('4c8bd8') + load(slot+1) + hx('498903')
    require(ok == end and target == throw and body[end:hi] == value, 'Wrong reference transfer')


def verify(image, symbols, material, method, assembly, calls, fields, objects, steps):
    """Check data movement after the linked call and allocation targets have been verified."""
    rows = plan(method, calls, fields, objects)
    identity = (method['access'] & 8 and method['descriptor'] == '(Ljava/lang/Object;)Ljava/lang/Object;'
                and method['Code_hex'] == '2ab0')
    require(len(rows) >= 2 and (steps or identity), 'Expected a call or a static reference identity')
    uid = method['UID']
    start = symbols[f'boom_m{uid}_body']
    end, = [hi for lo, hi, _ in material['runtime_functions'] if lo == start]
    body = image.at(start, end-start)
    spans = STEPS._trace(body, uid, method['emitted_PCs'], assembly)
    trace = 216 + 8 * (method['max_locals'] + method['max_stack'])
    last = rows[-1]
    pos = spans[rows[-2]['PC']][2]
    if last['opcode'] == 172:
        result = mem('8b8424', last['slot']) + hx('83e001')
    else:
        result = load(last['slot']) if last['pop'] else hx('33c0')
    tail = hx('c78424') + word(trace) + word(last['PC']) + result + hx('eb0c')
    throw = pos + len(tail)
    require(body[pos:throw] == tail and len(body) >= throw+20
            and body[throw:throw+6] == hx('488b4c2430 e8')
            and start + throw + 10 + struct.unpack_from('<i', body, throw+6)[0] == symbols['boom_exception_materialize']
            and body[throw+10:throw+20] == hx('33c0 48898424') + word(trace+24), 'Wrong result or throw target')
    edges = [(r['PC'], label) for r in rows if r['edge'] for label in
             (('boom_class_ensure32', 'boom_object_new') if r['opcode'] == 187 else (r['edge']['label'],))]
    require(edges == [(s['PC'], s['label']) for s in steps] and all(s['caller'] == uid for s in steps),
            'Different machine call sequence')
    sites = {(s['PC'], s['label']): s['call_RVA']-start for s in steps}
    for row in rows[:-1]:
        pc, op, slot = row['PC'], row['opcode'], row['slot']
        _, lo, hi = spans[pc]
        if row['source'] is not None:
            require(body[lo:hi] == load(row['source']) + store(slot), 'Different local or duplicate')
            continue
        at = sites[pc, row['edge']['label']]
        require(lo <= at and at + 5 <= hi and body[at] == 232, 'Call outside instruction')
        if op == 187:
            require(hi - 8 >= at + 5 and body[hi-8:hi] == store(slot), 'Wrong new reference slot')
        elif op in (180, 181):
            _field(body, lo, at, hi, row, uid, throw)
        else:
            _invoke(body, lo, at, hi, row, uid, throw)
    return dict(verified=True, UID=uid, instructions=len(rows), calls=len(steps), throw_RVA=start+throw,
                execution_inferred=False)
