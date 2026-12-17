"""Check linked long getters that unbox a Supplier result, optionally scaled by another getter."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


spec = spec_from_file_location('metric_field', Path(__file__).with_name('original-int-getter-linked.py'))
FIELD = module_from_spec(spec)
spec.loader.exec_module(FIELD)
require = FIELD.require


def _plan(method, raw, classes, fields, calls, selected):
    """Match the original calls and checkcast types before following machine addresses."""
    code = bytes.fromhex(method['Code_hex'])
    ops = list(FIELD.FIELDS.IR.stream(code))
    shape = [op['opcode'] for op in ops]
    product = shape[-2:] == [105, 173]  # lmul, lreturn
    expected = ([42, 180, 182] if product else []) + [42, 180, 185, 192, 182]
    require(shape in [expected + unwrap + ([105] if product else []) + [173]
                      for unwrap in ([], [192, 182])]
            and method['emitted_PCs'] == [op['pc'] for op in ops]
            and method['descriptor'] == '()J' and method['max_locals'] == 1
            and method['max_stack'] == (4 if product else 2) and not method['original_handlers'],
            'Expected an original one-local long getter')
    require([f['PC'] for f in fields] == [op['pc'] for op in ops if op['opcode'] == 180]
            and all(f['reference'] and f['storage_bytes'] == 8 for f in fields),
            'Expected each original reference field')
    uid = method['UID']
    edges = [c for c in calls if c['caller'] == uid]
    require([e['PC'] for e in edges] == [op['pc'] for op in ops if op['opcode'] in (182, 185)],
            'Invocation positions differ from the original getter')
    plan, casts = [], {}
    for op in ops:
        pc, end, opcode = op['pc'], op['next'], op['opcode']
        if opcode in (42, 105, 173):
            continue
        cp = int.from_bytes(code[pc+1:pc+3], 'big')
        if opcode == 180:
            field, = [f for f in fields if f['PC'] == pc]
            require(field['caller'] == uid and field['field'] == raw.member(cp)
                    and field['constant'] == cp and field['label'] == 'boom_field_map' + str(field['map_id']),
                    'Field constant or adapter differs')
            label = field['label']
        elif opcode == 192:
            name = raw.class_name(cp)
            target, = [cid for cid, cls in classes.items() if cls['name'] == name]
            casts[pc] = 'boom_t' + str(target)
            label = 'boom_runtime_cast'
        else:
            edge, = [e for e in edges if e['PC'] == pc]
            member = raw.member(cp)
            require(edge['constant'] == cp and edge['opcode'] == opcode and member == edge['member'],
                    'Different invocation or constant pool member')
            if opcode == 185:
                require(edge['kind'] == 'interface-dispatch' and code[pc+3:end] == b'\x01\0'
                        and member == dict(owner='java/util/function/Supplier', name='get',
                                          descriptor='()Ljava/lang/Object;', interface=True),
                        'Expected a zero-argument Supplier call')
                label = f"boom_batch_call_{method['Class']}_{cp}_185"
            else:
                callee = selected[str(edge['target'])]
                owner = classes[edge['defining_class']]
                require(edge['kind'] in ('selected', 'original-code') and not member['interface']
                        and callee['class_id'] == owner['id'] and member['owner'] == owner['name']
                        and callee['source_sha256'] == owner['origin']['sha256']
                        and all(callee[k] == member[k] for k in ('name', 'descriptor')),
                        'Direct invocation targets another declaration')
                label = 'boom_m' + str(edge['target'])
        plan.append(dict(caller=uid, PC=pc, end_PC=end, label=label))
    require(edges[-1]['member'] == dict(owner='java/lang/Long', name='longValue', descriptor='()J', interface=False)
            and (not product or edges[0]['member']['descriptor'] == '()J'), 'Expected long operands')
    return plan, casts, product


def _body(code, start, symbols, method, assembly, edges, casts, product):
    spans = FIELD.STEPS._trace(code, method['UID'], method['emitted_PCs'], assembly)
    load = bytes.fromhex('488b8424')
    store = bytes.fromhex('48898424')
    first, second = struct.pack('<I', 200), struct.pack('<I', 208)
    for pc, slot in ([(0, first), (7, second)] if product else [(0, first)]):
        _, lo, hi = spans[pc]
        require(code[lo:hi] == load + struct.pack('<I', 192) + store + slot, 'Wrong getter receiver local')
    for edge in edges:
        pc, call = edge['PC'], edge['call_RVA'] - start
        _, lo, hi = spans[pc]
        slot = second if product and pc > 4 else first
        require(lo <= call and call+5 <= hi-8 and code[hi-8:hi] == store + slot, 'Wrong result slot')
        if pc in casts:
            require(code[lo:lo+8] == bytes.fromhex('488b8c24') + slot and call == lo + 27
                    and code[call-5:call] == bytes.fromhex('4c8b4c2430'), 'Wrong cast operand or context')
            for at, op, target in ((lo+8, '488d15', 'boom_runtime_type_map'), (lo+15, '4c8d05', casts[pc])):
                require(code[at:at+3] == bytes.fromhex(op)
                        and start + at + 7 + struct.unpack_from('<i', code, at+3)[0] == symbols[target],
                        'Wrong linked type map or checkcast target')
        elif edge['label'].startswith('boom_field_map'):
            require(code[lo:call] == bytes.fromhex('488b8c24') + slot + bytes.fromhex('488b542430')
                    and code[hi-11:hi-8] == b'\x48\x8b\x00', 'Wrong reference field load')
        else:
            require(call-lo >= 23 and code[call-23:call] ==
                    load + slot + bytes.fromhex('4889442440 488b4c2430 488d542440'),
                    'Wrong direct or interface receiver')

    if product:
        _, lo, hi = spans[method['emitted_PCs'][-2]]
        require(code[lo:hi] == load + first + bytes.fromhex('488b8c24') + second
                + bytes.fromhex('480fafc1') + store + first, 'Expected 64-bit multiplication of both operands')
    # Each trace store has the same width, so the last one ends at lreturn.
    result = spans[method['emitted_PCs'][-2]][2] + spans[1][1] - spans[0][2]
    throw = result + 10
    require(code[result:throw] == load + first + b'\xeb\x0c'
            and code[throw:throw+6] == bytes.fromhex('488b4c2430 e8')
            and start + throw + 10 + struct.unpack_from('<i', code, throw+6)[0] == symbols['boom_exception_materialize']
            and code[throw+10:throw+20] == b'\x33\xc0' + store + struct.pack('<I', 248 + method['max_stack']*8),
            'Wrong long return, exception target or result spill')
    return start + result


def verify(image, symbols, materialized, methods, assembly, request, sources, classes,
           fields, maps, linked, selected):
    """Bind the outgoing Supplier calls to the exact linked bodies and their packed fields."""
    ids = {m['UID'] for m in methods}
    require(ids and len(ids) == len(methods) == len(request['direct_method_ids'])
            and ids == set(request['direct_method_ids']) == fields.keys()
            and not request['dispatch_rows_pruned'] and not linked['execution_inferred'],
            'Incomplete original metric batch')
    checks = []
    outgoing = [e for e in linked['calls'] if e['outgoing']]
    require(len(outgoing) == len(methods), 'Expected one Supplier call per getter')
    requested = sorted((e['caller'], e['PC'], e['site'], e['table'])
                       for e in request['verified_interface_calls'])
    actual = sorted((e['caller'], e['PC'], e['label'], e['table']) for e in outgoing)
    require(requested == actual, 'Linked dispatch differs from the requested Supplier sites')
    for method in methods:
        uid = method['UID']
        raw = sources[method['Class']]
        plan, casts, product = _plan(method, raw, classes, fields[uid], request['calls'], selected)
        edges = FIELD.STEPS.verify(image, symbols, materialized, method, assembly, plan)
        site, = [e for e in outgoing if e['caller'] == uid]
        invoke, = [e for e in edges if e['label'].startswith('boom_batch_call_')]
        require(all(site[k] == value for k, value in invoke.items()), 'Different linked Supplier call')
        records = [FIELD._field_map(image, symbols, f, maps[f['map_id']]['rows']) for f in fields[uid]]
        start = symbols[f'boom_m{uid}_body']
        end, = [b for a, b, _ in materialized['runtime_functions'] if a == start]
        result = _body(image.at(start, end-start), start, symbols, method, assembly, edges, casts, product)
        checks.append(dict(UID=uid, edges=edges, records=records, product=product, return_RVA=result))
    return dict(verified=True, methods=checks, products=sum(r['product'] for r in checks), execution_inferred=False)
