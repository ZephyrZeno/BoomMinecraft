"""Independently check reference operands emitted for straight-line MH adapters.

The x64 frame layout follows numeric.rs. Read local numbers from the original
Code attribute, never from assembly comments or a different template's PCs.
Field resolution and physical relocations are checked by the enclosing build.
"""
from pathlib import Path
import hashlib
import importlib.util
import re


spec = importlib.util.spec_from_file_location('operand_ir', Path(__file__).with_name('verify-translation-ir.py'))
IR = importlib.util.module_from_spec(spec)
spec.loader.exec_module(IR)
require = IR.check
ARGS = 64


def reference_count(descriptor):
    sig = IR.descriptor(descriptor)
    require(all(isinstance(t, dict) and 'Object' in t for t in [*sig['parameters'], sig['result']]),
            'This review needs Object parameters and an Object result')
    return len(sig['parameters'])


def plan(raw):
    """Derive local transfers and the ordered argument sources for each invocation."""
    method = raw.methods[0]
    body = raw.code(method)
    require(raw.name == 'java/lang/invoke/LambdaForm$MH' and method['name'] == 'invoke'
            and method['access'] & 8 and body and not body['handlers'], 'Expected a static, straight-line MH entry')
    count = reference_count(method['descriptor'])
    code = body['bytes']
    base = ARGS + 8*max(16, body['max_stack'])
    stack = base + 8*body['max_locals']
    require(count <= body['max_locals'], 'Missing parameter locals')
    defined = set(range(count))
    values, calls, moves, depths = [], [], {}, {}
    for op in IR.stream(code):
        pc, kind = op['pc'], op['opcode']
        depths[pc] = len(values)
        if kind == 25 or 42 <= kind <= 45:
            index = op['operand']['Local']
            require(index in defined, 'Load of undefined local')
            moves[pc] = (base+8*index, stack+8*len(values))
            values.append(index)
        elif kind == 58 or 75 <= kind <= 78:
            index = op['operand']['Local']
            require(values and index < body['max_locals'], 'Invalid local store')
            values.pop()
            defined.add(index)
            moves[pc] = (stack+8*len(values), base+8*index)
        elif kind == 89:
            require(values, 'Missing dup input')
            moves[pc] = (stack+8*(len(values)-1), stack+8*len(values))
            values.append(values[-1])
        elif kind in (180, 192):
            require(values, 'Missing field or cast receiver')
            if kind == 180:
                field = raw.member(op['operand']['Constant'])
                require(field['descriptor'].startswith('L'), 'Non-reference field')
                values[-1] = None
        elif kind == 182:
            cp = op['operand']['Constant']
            member = raw.member(cp)
            require((member['owner'], member['name']) == ('java/lang/invoke/MethodHandle', 'invokeBasic'),
                    'Expected an original invokeBasic')
            n = reference_count(member['descriptor'])
            require(len(values) == n+1 and None not in values, 'Expected exactly receiver and argument locals')
            calls.append(dict(pc=pc, constant=cp, receiver=values[0], arguments=values[1:]))
            values = [None]
        elif kind == 176:
            require(pc == len(code)-1 and len(values) == 1, 'Invalid reference return')
            values.pop()
        else:
            raise ValueError(f'Unsupported opcode {kind} at PC {pc}')
        require(len(values) <= body['max_stack'], 'Operand stack too deep')
    require(calls and code[-1] == 176 and not values, 'Incomplete MH entry')
    return dict(descriptor=method['descriptor'], sha256=hashlib.sha256(code).hexdigest(), parameters=count,
                locals_base=base, stack_base=stack, depths=depths, moves=moves, calls=calls)


def instructions(text):
    return [line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith(';')]


def verify_slot(expected, slot, assembly):
    """Check the compiler's reference maps and MASM instructions for this exact slot."""
    method = slot['methods'][0]
    uid = method['method_uid']
    name = f'boom_m{uid}_body'
    pcs = list(expected['depths'])
    require(method['ordinal'] == 0 and method['descriptor'] == expected['descriptor']
            and method['code_sha256'] == expected['sha256'] and method['original_PC_sequence'] == pcs
            and [(m['pc'], m['operand_values']) for m in method['reference_maps']]
            == [(pc, list(range(depth))) for pc, depth in expected['depths'].items()],
            'Mismatched Code, bytecode positions or stack depths')
    start, end = name+' PROC FRAME\n', name+' ENDP'
    require(assembly.count(start) == assembly.count(end) == 1, 'Expected one body per slot')
    body, found, _ = assembly.split(start, 1)[1].partition(end)
    parts = re.split(rf'(?m)^{name}_L([0-9]+):$', body)
    require(found and list(map(int, parts[1::2])) == pcs, 'Missing or reordered instruction blocks')
    blocks = dict(zip(pcs, map(instructions, parts[2::2]), strict=True))
    for i in range(expected['parameters']):
        offset = expected['locals_base'] + 8*i
        copy = f'    mov rax, QWORD PTR [rdx+{8*i}]\n    mov QWORD PTR [rsp+{offset}], rax\n'
        require(parts[0].count(copy) == 1, 'Wrong input parameter local')
    for pc, (src, dst) in expected['moves'].items():
        rows = blocks[pc]
        require(len(rows) == 3 and rows[0].startswith('mov DWORD PTR [rsp+') and rows[0].endswith(f'], {pc}')
                and rows[1:] == [f'mov rax, QWORD PTR [rsp+{src}]', f'mov QWORD PTR [rsp+{dst}], rax'],
                f'Wrong local or operand transfer at PC {pc}')
    caller = slot['definition']['runtime_type_id']
    targets = {}
    for site in slot['call_sites']:
        require(site['caller_type_id'] == caller and site['occurrences'], 'Wrong invocation owner')
        for row in site['occurrences']:
            pc = row['PC']
            require(pc not in targets and row['opcode'] == 182 and row['method_ordinal'] == 0,
                    'Duplicate or foreign invocation')
            targets[pc] = site
    calls = expected['calls']
    require(set(targets) == {call['pc'] for call in calls}
            and sum(s.startswith('call boom_derived_basic_') for s in instructions(body)) == len(calls),
            'Incomplete call coverage')
    for call in calls:
        pc = call['pc']
        site = targets[pc]
        label = f"boom_derived_basic_{caller}_{call['constant']}"
        count = len(call['arguments'])
        require(site['label'] == label and site['constant'] == call['constant']
                and site['user_argument_count'] == count, 'Wrong call target or argument count')
        rows = blocks[pc]
        anchor = f'{name}_P{pc}_external_receiver:'
        require(rows.count(anchor) == 1, 'Missing receiver block')
        first = rows.index(anchor)+1
        copies = []
        for i in range(count+1):
            copies += [f"mov rax,QWORD PTR [rsp+{expected['stack_base']+8*i}]",
                       f'mov QWORD PTR [rsp+{ARGS+8*i}],rax']
        copies += ['mov rcx,QWORD PTR [rsp+48]', f'lea rdx,[rsp+{ARGS}]', 'call '+label]
        require(rows[first:first+len(copies)] == copies, f'Wrong outgoing argument order at PC {pc}')
    return dict(type_id=caller, method_uid=uid, transfers=len(expected['moves']), calls=len(calls))
