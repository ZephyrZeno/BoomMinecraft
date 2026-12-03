"""Locked real-Class and emitted-CFG tests for the static reference/Z lowerer.

Helpers are explicit contract stubs. This checks only the new wrapper boundary,
not original Java/Unsafe internals or execution on an actual heap. The CLI takes
SHA-pinned source/lowering handoffs and an old-I fixture manifest; it discovers
no historical run directory and invokes no assembler, Java or native process.
"""
from pathlib import Path
import argparse
import copy
import hashlib
import importlib.util
import json
import os
import re
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]

MASK = (1 << 64) - 1
CTX, ARGV, OBJECT, SP = 0x10000, 0x20000, 0x30000, 0x40000


def check(value, message):
    if not value:
        raise ValueError(message)


def block(text, name):
    start = name + ' PROC '
    lines = text.splitlines()
    at = next(i for i, line in enumerate(lines) if line.startswith(start))
    end = next(i for i in range(at + 1, len(lines)) if lines[i] == name + ' ENDP')
    ops, labels = [], {}
    for line in lines[at + 1:end]:
        line = line.strip()
        if not line or line.startswith(('.', ';')):
            continue
        if line.endswith(':'):
            labels[line[:-1]] = len(ops)
        else:
            ops.append(line)
    return ops, labels


class CFG:
    def __init__(self, ops, labels, context=(0, 0x123, 0x456, 4, 0, 0x1122334455667788)):
        self.ops, self.labels = ops, labels
        self.reg = {name: 0 for name in ('rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15', 'rsp')}
        self.reg.update(rcx=CTX, rdx=ARGV, rbx=CTX, r12=ARGV, r14=OBJECT, rsp=SP)
        self.memory = {}
        self.zero = False
        self.compare = (0, 0)
        self.calls = []
        self.call_handler = None
        for at, size, value in zip((0, 4, 8, 12, 16, 24), (4, 4, 4, 4, 8, 8), context):
            self.store(CTX + at, size, value)

    def store(self, address, size, value):
        for i in range(size):
            self.memory[address + i] = (int(value) >> (i * 8)) & 255

    def read(self, address, size):
        return sum(self.memory.get(address + i, 0) << (i * 8) for i in range(size))

    def context(self):
        return bytes(self.memory.get(CTX + i, 0) for i in range(32))

    def alias(self, name):
        if name == 'al':
            return 'rax', 1
        if name in ('eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'esp'):
            return 'r' + name[1:], 4
        if re.fullmatch(r'r[0-9]+d', name):
            return name[:-1], 4
        return name, 8

    def address(self, expression):
        expression = expression.replace(' ', '').strip('[]')
        return sum(self.reg.get(term, int(term) if term.lstrip('-').isdigit() else 0x80000)
                   for term in expression.split('+'))

    def mem(self, operand):
        match = re.fullmatch(r'(BYTE|WORD|DWORD|QWORD) PTR (\[.*\])', operand)
        if match:
            return self.address(match[2]), {'BYTE': 1, 'WORD': 2, 'DWORD': 4, 'QWORD': 8}[match[1]]
        return None

    def value(self, operand):
        operand = operand.strip()
        memory = self.mem(operand)
        if memory:
            return self.read(*memory)
        if operand.lstrip('-').isdigit():
            return int(operand) & MASK
        name, width = self.alias(operand)
        check(name in self.reg, 'Recognized finite CFG value ' + operand)
        return self.reg[name] & ((1 << (width * 8)) - 1)

    def write(self, operand, value):
        memory = self.mem(operand)
        if memory:
            self.store(*memory, value)
            return
        name, width = self.alias(operand)
        check(name in self.reg, 'Recognized finite CFG destination ' + operand)
        mask = (1 << (width * 8)) - 1
        if width == 1:
            self.reg[name] = (self.reg[name] & ~mask) | (value & mask)
        else:
            self.reg[name] = value & mask

    def run(self, start=0, stop_labels=(), stop_on_call=False, max_steps=2000):
        stops = {self.labels[name] for name in stop_labels}
        pc = start
        for _ in range(max_steps):
            if pc in stops:
                return 'label', pc
            instruction = self.ops[pc]
            op, _, tail = instruction.partition(' ')
            args = [s.strip() for s in tail.split(',')]
            nxt = pc + 1
            if op in ('mov', 'movzx', 'movsx'):
                value = self.value(args[1])
                if op == 'movsx':
                    width = self.mem(args[1])[1]
                    if value & (1 << (8 * width - 1)):
                        value -= 1 << (8 * width)
                self.write(args[0], value)
            elif op == 'lea':
                self.write(args[0], self.address(args[1]))
            elif op in ('test', 'cmp'):
                left, right = self.value(args[0]), self.value(args[1])
                self.zero = ((left & right) == 0) if op == 'test' else left == right
                self.compare = left, right
            elif op in ('and', 'xor', 'add', 'sub'):
                left, right = self.value(args[0]), self.value(args[1])
                result = {'and': lambda: left & right, 'xor': lambda: left ^ right,
                          'add': lambda: left + right, 'sub': lambda: left - right}[op]()
                self.write(args[0], result)
                self.zero = result == 0
            elif op in ('inc', 'dec'):
                self.write(args[0], self.value(args[0]) + (1 if op == 'inc' else -1))
            elif op == 'push':
                value = self.value(args[0])
                self.reg['rsp'] -= 8
                self.store(self.reg['rsp'], 8, value)
            elif op == 'pop':
                self.write(args[0], self.read(self.reg['rsp'], 8))
                self.reg['rsp'] += 8
            elif op == 'setne':
                self.write(args[0], int(not self.zero))
            elif op.startswith('j'):
                take = {'jmp': True, 'je': self.zero, 'jz': self.zero,
                        'jne': not self.zero, 'jnz': not self.zero,
                        'jae': self.compare[0] >= self.compare[1]}[op]
                if take:
                    nxt = self.labels[args[0]]
            elif op == 'call':
                if stop_on_call:
                    return 'call', pc
                self.calls.append(args[0])
                check(self.call_handler is not None, 'No hidden helper emulation')
                self.call_handler(self, args[0])
            elif op == 'ret':
                return 'ret', pc
            else:
                raise ValueError('Outside finite Source CFG instruction set: ' + instruction)
            pc = nxt
        raise ValueError('Finite CFG did not terminate')


def run(API, g, sources, text, proof):
    passed = []
    def good(name, value):
        check(value, name)
        passed.append(name)
    methods = {m['name']: m for m in g['methods']}
    guarded = 0
    for method in g['methods']:
        mid = method['id']
        ops, labels = block(text, f'boom_m{mid}_body')
        for kind, pending in ((0, 1), (0, 1 << 32), (16, 0x123456789)):
            model = CFG(ops, labels, context=(kind, 0x123, 0x456, 4, pending, 0x1122334455667788))
            before = model.context()
            outcome = model.run(stop_on_call=True)
            good(f'{mid} incoming kind={kind} pending={pending}', outcome[0] == 'ret' and model.context() == before and model.reg['rax'] == 0 and not model.calls)
        for index, instruction in enumerate(ops):
            if not instruction.startswith('call '):
                continue
            callee = instruction[5:]
            if callee in ('boom_heap_contains', 'boom_trace_leave'):
                continue
            guarded += 1
            for kind, pending in ((0, 1 << 32), (16, 0x123456789)):
                model = CFG(ops, labels, context=(kind, 0xabc, 0xdef, 5, pending, 0xfedcba9876543210))
                model.reg['rax'] = 0x123456789abcdef3
                before = model.context()
                outcome = model.run(index + 1, stop_labels=(f'lambda_m{mid}_throw',), stop_on_call=True)
                good(f'{mid} call#{index} {callee} full Context rejection {pending}', outcome == ('label', labels[f'lambda_m{mid}_throw']) and model.context() == before and model.reg['rax'] == 0x123456789abcdef3)
        # Interpret the actual dirty unwind with an intentionally destructive
        # trace-leave stub. First error wins, followed by our single depth return.
        for kind, pending in ((0, 1 << 32), (16, 0x123456789)):
            model = CFG(ops, labels, context=(kind, 0xabc, 0xdef, 5, pending, 0xfedcba9876543210))
            expected = bytearray(model.context())
            expected[12:16] = (4).to_bytes(4, 'little')
            def poison_leave(vm, callee):
                check(callee == 'boom_trace_leave', 'Only cleanup helper is emulated')
                for at, size, value in zip((0, 4, 8, 12, 16, 24), (4, 4, 4, 4, 8, 8), (7, 8, 9, 10, 11, 12)):
                    vm.store(CTX + at, size, value)
            model.call_handler = poison_leave
            outcome = model.run(labels[f'lambda_m{mid}_throw'])
            good(f'{mid} first Context32 retained across leave {pending}', outcome[0] == 'ret' and model.context() == expected and model.calls == ['boom_trace_leave'] and model.reg['rax'] == 0)
        # A new pending error from a previously-clean leave must suppress result.
        model = CFG(ops, labels, context=(0, 0xabc, 0xdef, 5, 0, 0xfedcba9876543210))
        model.store(SP + 320, 8, 0x123456789abcdef3)
        def failed_leave(vm, callee):
            check(callee == 'boom_trace_leave', 'Only cleanup helper is emulated')
            vm.store(CTX + 16, 8, 1 << 32)
        model.call_handler = failed_leave
        model.run(labels[f'lambda_m{mid}_done'])
        good(f'{mid} cleanup pending suppresses result', model.reg['rax'] == 0 and model.read(CTX + 16, 8) == 1 << 32 and model.read(CTX + 12, 4) == 4)
    init = f'boom_lambda_initialize{g["type_id"]}'
    ops, labels = block(text, init)
    for kind, pending in ((0, 1 << 32), (16, 9)):
        model = CFG(ops, labels, context=(kind, 0xabc, 0xdef, 4, pending, 0xfedcba9876543210))
        before = model.context()
        outcome = model.run(stop_on_call=True)
        good('initializer incoming full pending status ' + str(kind), outcome[0] == 'ret' and model.context() == before and model.reg['rax'] != 0)
    for index, instruction in enumerate(ops):
        if instruction != 'call boom_class_ensure32':
            continue
        guarded += 1
        model = CFG(ops, labels, context=(0, 0xabc, 0xdef, 4, 1 << 32, 0xfedcba9876543210))
        before = model.context()
        model.run(index + 1)
        good('initializer pending prevents later initialization #' + str(index), model.context() == before and model.reg['rax'] != 0 and not model.calls)
    good('every Context-taking call classified and tested', guarded == len(proof['new_template_inverse']['guarded_calls']))
    # Execute the actual generated ctor's stores, retaining padding sentinels.
    ctor = methods['<init>']
    ops, labels = block(text, f'boom_m{ctor["id"]}_body')
    object_ctor = 'call boom_m' + str(g['object_constructor']['method'])
    at = ops.index(object_ctor)
    model = CFG(ops, labels, context=(0, 1, 2, 5, 0, 0x1122334455667788))
    captures = [0x1000000011, 0x1000000022, 0x100000003, 0x100000002, 0x1000000033]
    check(len(captures) == len(g['layout']['fields']), 'Real five-capture test inventory')
    for index, value in enumerate([OBJECT] + captures):
        model.store(ARGV + index * 8, 8, value)
    for n in range(g['layout']['payload_bytes'] + 8):
        model.store(OBJECT + n, 1, 0xa5)
    model.run(at + 1, stop_labels=(f'lambda_m{ctor["id"]}_done',), stop_on_call=True)
    for field, value in zip(g['layout']['fields'], captures):
        expected = value if field['reference'] else value & 1
        good('actual ctor field ' + field['name'], model.read(OBJECT + field['offset'], field['storage_bytes']) == expected)
    good('actual ctor writes no trailing padding', model.read(OBJECT + g['layout']['payload_bytes'], 8) == 0xa5a5a5a5a5a5a5a5)
    # Execute capture loads from the real emitted SAM into its declared argv.
    sam = methods[g['contract']['sam_name']]
    ops, labels = block(text, f'boom_m{sam["id"]}_body')
    raw = API.SOURCE.I.Source(Path(g['class_file']['path']).read_bytes())
    declaration = next(m for m in raw.methods if m['name'] == g['contract']['sam_name'])
    first_field = list(API.SOURCE.I.stream(raw.code(declaration)['bytes']))
    get_pc = next(o['pc'] for o in first_field if o['opcode'] == 180)
    start = ops.index(f'mov DWORD PTR [rsp+280],{get_pc}')
    loaded = CFG(ops, labels, context=(0, 1, 2, 5, 0, 0x1122334455667788))
    loaded.memory.update(model.memory)
    loaded.reg.update(rbx=CTX, r12=ARGV, r14=OBJECT, rsp=SP)
    loaded.run(start, stop_on_call=True)
    good('actual SAM capture argv remains declaration order', [loaded.read(SP + 64 + i * 8, 8) for i in range(5)] == [captures[0], captures[1], 1, 0, captures[4]])
    # A full 64-bit reference and null both survive the actual post-impl path.
    after = ops.index('call boom_m' + str(g['contract']['implementation_member']['method'])) + 1
    for value in (0x123456789abcdef3, 0):
        model = CFG(ops, labels, context=(0, 1, 2, 5, 0, 0x1122334455667788))
        model.reg['rax'] = value
        model.run(after, stop_labels=(f'lambda_m{sam["id"]}_done',), stop_on_call=True)
        good('reference RAX64 or null preserved ' + str(value), model.read(SP + 320, 8) == value and model.read(CTX + 4, 4) == proof['actual_three_method_PC_mapping']['methods'][g['contract']['sam_name']]['return_PC'])
    # Concrete counterexample: deleting the SAM incoming QWORD guard changes
    # depth before the first helper. This catches a DWORD-only regression too.
    mid = sam['id']
    guard = ['cmp QWORD PTR [rbx+16],0', f'jne lambda_m{mid}_exit']
    at = next(i for i in range(len(ops) - 1) if ops[i:i + 2] == guard)
    broken = list(ops)
    broken[at:at + 2] = ['cmp DWORD PTR [rbx+16],0', f'jne lambda_m{mid}_exit']
    model = CFG(broken, labels, context=(0, 1, 2, 4, 1 << 32, 0x1122334455667788))
    before = model.context()
    outcome = model.run(stop_on_call=True)
    good('DWORD-only incoming guard counterexample reaches trace and changes depth', outcome[0] == 'call' and model.context() != before)
    return dict(verified=True, cases=passed, case_count=len(passed), tested_Context_calls=guarded,
        actual_generated_instruction_CFG_interpreted=True, independent_helpers_are_contract_stubs=True,
        original_Java_or_runtime_or_heap_or_machine_not_executed=True,
        first_full_Context_preserved_except_one_entered_frame_depth_return=True,
        old_nested_Java_Unsafe_pending_contracts_expanded=False)


class Inputs:
    """Journal all direct project reads and forbid process/native side effects."""
    def __init__(self, output):
        self.output = output
        self.rows = {}
        self.busy = False
        self.active = False

    def artifact(self, path):
        path = Path(path).resolve(strict=True)
        with path.open('rb') as stream:
            digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=digest))

    def seal(self, path):
        path = Path(path).resolve(strict=True)
        key = str(path).casefold()
        if key not in self.rows:
            self.rows[key] = self.artifact(path)
        return self.rows[key]

    def checked(self, row):
        actual = self.seal(row['path'])
        check(actual['digest'] == {key: row['digest'][key] for key in ('size', 'sha256')},
              'Exact locked Source input ' + row['path'])
        return Path(actual['path'])

    def pinned(self, path, sha256):
        row = self.seal(path)
        check(row['digest']['sha256'] == sha256.lower(), 'Explicit fixture/handoff SHA256')
        return row

    def read(self, row):
        return json.loads(self.checked(row).read_bytes())

    def load(self, name, path):
        path = self.checked(self.seal(path))
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
        return module

    def hook(self, event, args):
        if not self.active or self.busy:
            return
        self.busy = True
        try:
            if event == 'open':
                path, mode, flags = args
                if isinstance(path, int):
                    return
                path = Path(os.fsdecode(path)).resolve()
                writing = bool(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND))
                if writing:
                    check(path == self.output and not path.exists(), 'Only the fresh requested Source receipt may be written')
                elif path.is_file() and path.is_relative_to(ROOT) and path != self.output:
                    self.seal(path)
            elif event in ('subprocess.Popen', 'os.system', 'os.startfile', 'ctypes.dlopen'):
                raise ValueError('Source regression forbids process/native launch: ' + event)
        finally:
            self.busy = False

    def __enter__(self):
        sys.addaudithook(self.hook)
        self.active = True
        return self

    def __exit__(self, *args):
        self.active = False

    def stable(self):
        for row in list(self.rows.values()):
            check(self.artifact(row['path']) == row, 'Direct Source inputs before/after equal')


def complete_translation_unit(body):
    """Derive the small MASM wrapper from actual definitions and symbol uses."""
    publics = sorted({line.strip()[7:] for line in body.splitlines() if line.strip().startswith('PUBLIC ')})
    defined = set(publics) | set(re.findall(
        r'(?m)^(boom_[A-Za-z0-9_]+)(?:\s+(?:PROC|LABEL|DWORD|QWORD)\b|\s*:)', body))
    symbols = set(re.findall(r'\bboom_[A-Za-z0-9_]+\b', body))
    procedures = {line.strip()[5:] for line in body.splitlines() if line.strip().startswith('call ')}
    procedures |= set(re.findall(r'(?m)^\s*jmp\s+(boom_[A-Za-z0-9_]+)\s*$', body))
    imports = {name: ('PROC' if name in procedures else 'BYTE') for name in sorted(symbols - defined)}
    header = 'option casemap:none\n' + ''.join(f'EXTERN {name}:{kind}\n' for name, kind in imports.items())
    return header + body + 'END\n', header, imports, publics


def domain_and_marshal_tests(API, plan):
    domains = []
    for name, mutate in (
        ('REF7 is not static REF6', lambda p: p['implementation'].update(reference_kind=7)),
        ('I captures are not the new ref/Z domain', lambda p: p['captures'].__setitem__(2, 'I')),
        ('primitive erased SAM not admitted', lambda p: p.update(sam_arguments=['I'])),
        ('primitive instantiated SAM not admitted', lambda p: p.update(instantiated_arguments=['I'])),
        ('primitive result not admitted', lambda p: p.update(implementation_result='I')),
        ('void result not admitted', lambda p: p.update(sam_result='V')),
    ):
        changed = copy.deepcopy(plan)
        mutate(changed)
        check(not API.domain(changed), name)
        domains.append(dict(case=name, rejected=True))
    marshals = []
    for name, captures, sam, accepted in (
        ('15 captures + receiver and one SAM fit16', 15, 1, True),
        ('16 captures + receiver exceed16', 16, 0, False),
        ('15 captures + two SAM exceed16', 15, 2, False),
        ('one capture +15 SAM fit16', 1, 15, True),
        ('one capture +16 SAM exceed16', 1, 16, False),
    ):
        changed = copy.deepcopy(plan)
        changed['captures'] = ['Z'] * captures
        changed['sam_arguments'] = ['Ljava/lang/Object;'] * sam
        changed['instantiated_arguments'] = ['Ljava/lang/String;'] * sam
        spans = None
        try:
            spans = API.marshal_bounds(changed)
            actual = True
        except ValueError:
            actual = False
        check(actual == accepted and (not actual or spans['argv_end_exclusive'] <= 192), name)
        marshals.append(dict(case=name, accepted=accepted, spans=spans))
    return domains, marshals


def pc_and_normal_entry_tests(API, g, sources, text, proof):
    """Compare actual Class Code to trace PCs and original normal call entries."""
    cases = []
    def good(name, value):
        check(value, name)
        cases.append(dict(case=name, passed=True))
    def reject(name, thunk):
        try:
            thunk()
        except ValueError:
            cases.append(dict(case=name, rejected=True))
            return
        raise ValueError('Accepted invalid original normal-entry input: ' + name)
    plan = g['contract']
    raw = API.SOURCE.I.Source(Path(g['class_file']['path']).read_bytes())
    mapping = proof['actual_three_method_PC_mapping']
    good('whole actual Class PC inverse retained', mapping['whole_PC_inverse'])
    for allocated, declaration in zip(g['methods'], raw.methods):
        name, mid = allocated['name'], allocated['id']
        operations = list(API.SOURCE.I.stream(raw.code(declaration)['bytes']))
        calls = [dict(PC=o['pc'], opcode=o['opcode'], member=raw.member(o['operand']['Constant']))
                 for o in operations if o['opcode'] in (182, 183, 184, 185)]
        expected = dict(UID=mid, Code_SHA256=allocated['code_sha256'], calls=calls,
                        return_PC=operations[-1]['pc'])
        if name == '$capture':
            expected['allocation_PC'] = operations[0]['pc']
        good(name + ' complete actual Code PC facts', mapping['methods'][name] == expected)
        good(name + ' actual return PC stamped', API.BASE.pc_source(mid, operations[-1]['pc'])
             + f' jmp lambda_m{mid}_done\n' in text)
        fields = [o for o in operations if o['opcode'] in (180, 181)]
        for field, operation in zip(g['layout']['fields'], fields):
            source = API.BASE.field_store(field) if operation['opcode'] == 181 else API.BASE.field_load(field)
            good(name + ' actual field PC ' + field['name'], text.count(API.BASE.pc_source(mid, operation['pc']) + source) == 1)
        target = (g['object_constructor']['method'] if name == '<init>' else
                  g['methods'][0]['id'] if name == '$capture' else plan['implementation_member']['method'])
        ops, _ = block(text, f'boom_m{mid}_body')
        call_index = ops.index('call boom_m' + str(target))
        previous_PCs = [int(m[1]) for op in ops[:call_index]
                        if (m := re.fullmatch(r'mov DWORD PTR \[rsp\+280\],([0-9]+)', op))]
        good(name + ' actual invoke PC before normal call', previous_PCs[-1] == calls[-1]['PC'])
        good(name + ' invokes normal entry, never raw body', 'call boom_m'+str(target)+'_body' not in ops)
    implementation = plan['implementation_member']
    good('original private static target remains REF6', plan['implementation']['reference_kind'] == 6
         and implementation['access'] & 0x100a == 0x100a
         and proof['target_original_normal_entry'] == 'boom_m'+str(implementation['method'])
         and proof['exact_original_static_normal_entry'] and proof['no_REF7_normalization'])
    good('complete first-error Context scratch is disjoint from call argv and trace',
         proof['new_template_inverse']['call_argv_span'] == [64, 192]
         and proof['new_template_inverse']['scratch_Context32_offset'] == 192
         and proof['new_template_inverse']['scratch_error_flag_offset'] == 224
         and proof['new_template_inverse']['Trace_offset'] == 256
         and proof['new_template_inverse']['FRAME_bytes_unchanged'] == 352)
    reject('static target rejects virtual replacement binding', lambda: API.body(g, sources, dict(label='unverified_virtual_entry')))
    for name, mutate in (
        ('wrong original private target UID', lambda p: p['implementation_member'].update(method=implementation['method']+1)),
        ('wrong original target Code SHA', lambda p: p['implementation_member'].update(code_sha256='0'*64)),
        ('wrong original private access', lambda p: p['implementation_member'].update(access=0x1009)),
        ('foreign original lookup loader', lambda p: p['host']['origin'].update(loader='foreign')),
    ):
        changed = copy.deepcopy(g)
        mutate(changed['contract'])
        reject(name, lambda changed=changed: API.body(changed, sources, None))
    return cases


def main(args):
    output = args.output.resolve()
    check(output.is_relative_to(ROOT / '.boom') and not output.exists(), 'Fresh ignored Source receipt path')
    journal = Inputs(output)
    with journal:
        journal.seal(__file__)
        source_ref = journal.pinned(args.source_handoff, args.source_handoff_sha256)
        lowering_ref = journal.pinned(args.lowering_handoff, args.lowering_handoff_sha256)
        fixtures_ref = journal.pinned(args.old_i_fixtures, args.old_i_fixtures_sha256)
        hand, lower, fixtures = map(journal.read, (source_ref, lowering_ref, fixtures_ref))
        check(hand['verified'] and hand['Source_only'] and lower['verified'] and lower['Source_only'], 'Verified explicit Source handoffs')
        prior = journal.read(lower['Source_body_and_tests'])
        check(prior['original_Source'] == source_ref and lower['actual_parent'] == hand['actual_parent']
              and lower['namespace'] == hand['namespace'], 'Source/body/TU handoffs share their original parent')
        API = journal.load('formal_reference_Z_static_tests', ROOT / 'scripts/normal-lambda-ref-z-static-assembly.py')
        formal_ref = journal.seal(API.__file__)
        frozen_API = journal.checked(lower['API']).read_bytes()
        check(journal.checked(formal_ref).read_bytes() == frozen_API, 'Whole formal lowerer is byte-identical to frozen API')
        facts = journal.read(hand['facts'])
        plan = journal.read(hand['contract'])
        g = journal.read(lower['allocated_record'])
        parent = journal.read(hand['actual_parent'])
        metadata = journal.read(parent['metadata_candidate'])
        namespace = journal.read(hand['namespace'])
        check(metadata['derived_namespace'] == hand['namespace'] and g['contract'] == plan
              and g['type_id'] == g['class_id'] == namespace['type_capacity']
              and [m['id'] for m in g['methods']] == list(range(namespace['method_capacity'], namespace['method_capacity']+3))
              and [f['id'] for f in g['layout']['fields']] == list(range(namespace['field_capacity'], namespace['field_capacity']+5)),
              'Consume explicit current-frontier record IDs without allocating a namespace')
        blob = journal.checked(g['class_file']).read_bytes()
        check(blob == journal.checked(hand['generated_Class']).read_bytes() == API.SOURCE.generated_class(plan),
              'Whole actual Source Class bytes')
        check(API.VERIFY.semantics(blob, plan, g)['verified'], 'Independent actual generated-Class semantics')
        check(API.domain(plan), 'Actual mixed reference/Z fixture belongs to the new descriptor family')
        root_inverse = journal.read(prior['root_Source_inverse'])
        TU_inverse = journal.read(lower['complete_TU_inverse'])
        historical_tests = journal.read(lower['Source_tests'])
        base = facts['original_Source_base']
        with API.SOURCE.S.base_scope(Path(base['batch']), Path(base['plan'])):
            sources = API.SOURCE.C.Sources(Path(base['batch']), Path(base['plan']))
            check(sources.base == base, 'Exact original Source base replay')
            body, proof = API.body(g, sources, None)
            unwrapped = body
            before = f'boom_lambda_failure_root{g["type_id"]} QWORD ?'
            after = f'boom_lambda_failure_root{g["type_id"]} QWORD 1 DUP (?)'
            check(body.count(before) == 1 and (root_inverse['before'], root_inverse['after']) == (before, after),
                  'Single equivalent explicit failure-root declaration')
            body = body.replace(before, after, 1)
            check(body.replace(after, before, 1) == unwrapped and body.encode() == journal.checked(prior['assembly']).read_bytes(),
                  'Whole body and root-declaration inverse equal frozen emitted Source')
            complete, header, imports, exports = complete_translation_unit(body)
            complete_bytes = complete.encode()
            check(imports == lower['imports'] and exports == lower['exports'] and header == TU_inverse['header']
                  and TU_inverse['suffix'] == 'END\n' and complete[len(header):-4] == body,
                  'Exact derived externs/exports and complete TU inverse')
            check(complete_bytes == journal.checked(lower['assembly']).read_bytes()
                  == journal.checked(lower['canonical_assembly']).read_bytes(), 'Whole actual/canonical TU equals frozen emitted fixture')
            cfg = run(API, g, sources, complete, proof)
            check(cfg['case_count'] == historical_tests['case_count'] == 65 and cfg['tested_Context_calls'] == historical_tests['tested_Context_calls'],
                  'Preserved finite emitted-instruction CFG case inventory')
            domains, marshals = domain_and_marshal_tests(API, plan)
            boundary_cases = pc_and_normal_entry_tests(API, g, sources, complete, proof)
            delegated = []
            for old in fixtures['generated']:
                p = old['contract']
                if p['rule'] != API.BASE.RULE or p['sam_arguments'] != ['I'] or p['sam_result'] != 'Z':
                    continue
                check(not API.domain(p), 'Old-I fixture remains in its published domain')
                old_body, old_proof = API.BASE.body(old, sources, None)
                same_body, same_proof = API.body(old, sources, None)
                check((same_body, same_proof) == (old_body, old_proof), 'Whole old-I body/proof byte-exact delegation')
                delegated.append(dict(type_id=old['type_id'], body_SHA256=hashlib.sha256(old_body.encode()).hexdigest()))
            check(delegated == historical_tests['old_I_domain_byte_equal'] and len(delegated) == 20,
                  'All twenty real old-I golden body hashes remain unchanged')
        journal.stable()
        value = dict(verified=True, Source_only=True, formal_API=formal_ref, original_Source_handoff=source_ref,
            frozen_lowering_handoff=lowering_ref, old_I_fixtures=fixtures_ref, allocated_record=lower['allocated_record'],
            complete_TU=dict(size=len(complete_bytes), sha256=hashlib.sha256(complete_bytes).hexdigest()),
            complete_actual_canonical_TU_byte_equal=True, formal_API_byte_identical_to_frozen=True,
            original_Source_and_actual_Class_replayed=True, emitted_instruction_CFG=cfg,
            descriptor_domain_rejections=domains, explicit_marshal_boundary_cases=marshals,
            actual_PC_and_original_normal_entry_cases=boundary_cases, old_I_domain_byte_equal=delegated,
            original_business_Java_and_nested_pending_contracts_unchanged=True,
            inputs=list(journal.rows.values()), inputs_before_after_equal=True,
            IDs_or_namespace_allocated=False, ASM_written=False, runtime19_projector_invocations=0,
            ML_LINK_Native_Guest_JVM=False, full_game_started=False)
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open('x', encoding='utf8', newline='\n') as stream:
            json.dump(value, stream, indent=2)
            stream.write('\n')
    print(json.dumps(journal.artifact(output)), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-handoff', type=Path, required=True)
    parser.add_argument('--source-handoff-sha256', required=True)
    parser.add_argument('--lowering-handoff', type=Path, required=True)
    parser.add_argument('--lowering-handoff-sha256', required=True)
    parser.add_argument('--old-i-fixtures', type=Path, required=True)
    parser.add_argument('--old-i-fixtures-sha256', required=True)
    parser.add_argument('--output', type=Path, required=True)
    main(parser.parse_args())
