"""Check x64 argument flow from a generated reference constructor SAM to its Java entry."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


_spec = spec_from_file_location('constructor_semantics',
                                Path(__file__).with_name('normal-lambda-reference-constructor-runtime-source.py'))
SOURCE = module_from_spec(_spec)
_spec.loader.exec_module(SOURCE)
require = SOURCE.require


def _marker(method, pc):
    return (b'\xc7\x84\x24\x18\x01\0\0' + struct.pack('<I', pc)
            + b'\xc7\x43\x04' + struct.pack('<I', pc) + b'\xc7\x43\x08' + struct.pack('<I', method))


def _slot(prefix, offset):
    return bytes.fromhex(prefix) + struct.pack('<I', offset)


class _Reader:
    """Read a single unwind interval. All addresses are relative to the image base."""
    def __init__(self, body, start, symbols, relocations=None):
        self.body, self.start, self.symbols = body, start, symbols
        self.at = 0
        self.relocations = relocations
        self.used = set()

    def expect(self, data):
        require(self.body.startswith(data, self.at), f'Wrong constructor instruction at offset {self.at}')
        self.at += len(data)

    def relative(self, prefix, symbol):
        address = self.start + self.at
        self.expect(bytes.fromhex(prefix))
        if self.relocations is not None:
            require(self.relocations.get(self.at) == (4, 4, symbol), 'Wrong constructor REL32 for ' + symbol)
            self.used.add(self.at)
            self.expect(bytes(4))
            return address
        target = self.symbols.get(symbol)
        require(type(target) is int and target > 0, 'Missing constructor symbol ' + symbol)
        displacement = target - (self.start + self.at + 4)
        require(-(1 << 31) <= displacement < (1 << 31), 'Constructor target out of range')
        self.expect(struct.pack('<i', displacement))
        return address

    def branch(self, kind):
        short, near = {'zero': ('74', '0f84'), 'nonzero': ('75', '0f85'), 'jump': ('eb', 'e9')}[kind]
        if self.body.startswith(bytes.fromhex(short), self.at):
            self.at += 1
            width = 1
        else:
            self.expect(bytes.fromhex(near))
            width = 4
        require(self.at + width <= len(self.body), 'Truncated constructor branch')
        delta = int.from_bytes(self.body[self.at:self.at + width], 'little', signed=True)
        self.at += width
        dest = self.at + delta
        require(self.at <= dest < len(self.body), 'Branch outside constructor body')
        return dest

    def guards(self, failures):
        self.expect(bytes.fromhex('833b00'))
        failures.add(self.branch('nonzero'))
        self.expect(bytes.fromhex('48837b1000'))
        failures.add(self.branch('nonzero'))


def _check_body(body, start, symbols, method, target, steps, *, relocations=None):
    """Follow the emitter's operand cells, outgoing argument area and exceptional exits."""
    r = _Reader(body, start, symbols, relocations)
    first = _marker(method, 0)
    require(steps and steps[0][:2] == (0, 187) and body.count(first) == 1, 'Missing or ambiguous allocation')
    begin = r.at = body.index(first)
    nulls, unboxed = set(), []
    failures, invalid, casts = set(), set(), []
    argc = 0
    invoke = None
    result = None
    owner = str(target['class_id'])
    descriptor = target.get('descriptor', '')
    boolean = descriptor.startswith('(Z')
    declared = SOURCE.F.C.P.signature(descriptor)[0] if descriptor else []
    float_pair = SOURCE.F.float_pair_reference(declared)
    mixed = float_pair or SOURCE.F._boolean_integer_reference(declared)
    positions = [i for i, arg in enumerate(declared, 1) if arg in SOURCE.F.WRAPPERS]
    int_first = (len(declared) == 3 and declared[0] == 'I'
                 and all(SOURCE.C.reference(arg) for arg in declared[1:]))
    ref_int = (len(declared) in (2, 3) and SOURCE.C.reference(declared[0]) and declared[1] == 'I'
               and all(SOURCE.C.reference(arg) for arg in declared[2:]))
    for pc, opcode, operand in steps:
        r.expect(_marker(method, pc))
        if opcode == 187:
            r.relative('488d0d', 'boom_class' + owner)
            r.expect(bytes.fromhex('488bd3'))
            r.relative('e8', 'boom_class_ensure32')
            r.guards(failures)
            r.guards(failures)
            r.relative('488b0d', 'boom_heap_ptr')
            r.relative('488d15', 'boom_layout' + owner)
            r.expect(bytes.fromhex('4c8bc3'))
            r.relative('e8', 'boom_object_new')
            r.guards(failures)
            r.expect(bytes.fromhex('4885c0'))
            failures.add(r.branch('zero'))
            r.guards(failures)
            r.expect(_slot('48898424', 352) + bytes.fromhex('4c8bf0'))
        elif opcode == 89:
            r.expect(_slot('488b8424', 352) + _slot('48898424', 360))
        elif opcode == 21:
            require(descriptor == '(I)V' and argc == 0 and operand == 1, 'Wrong IntFunction argument')
            argc = 1
            r.expect(bytes.fromhex('4963442408') + _slot('48898424', 368))
        elif opcode == 25:
            argc += 1
            require(operand == argc <= 15, 'Wrong SAM argument order')
            r.expect(bytes.fromhex('498b4424') + bytes([8 * argc]) + _slot('48898424', 360 + 8 * argc))
        elif opcode == 192:
            cell = 360 + 8 * argc
            r.expect(_slot('488b8424', cell) + bytes.fromhex('4885c0'))
            null = r.branch('zero')
            r.relative('488b0d', 'boom_heap_ptr')
            r.expect(bytes.fromhex('488bd0'))
            r.relative('e8', 'boom_heap_contains')
            r.expect(bytes.fromhex('85c0'))
            invalid.add(r.branch('zero'))
            require(r.at == null, 'Null must skip only the ownership check')
            r.expect(_slot('488b8c24', cell))
            r.relative('488d15', 'boom_runtime_type_map')
            r.relative('4c8d05', 'boom_t' + str(operand))
            r.expect(bytes.fromhex('4c8bcb'))
            call = r.relative('e8', 'boom_runtime_cast')
            r.guards(failures)
            r.guards(failures)
            r.expect(_slot('48898424', cell))
            casts.append(dict(PC=pc, argument=argc, type_id=operand, call_RVA=call))
        elif opcode == 182:
            if mixed:
                require(len(unboxed) < len(positions) and argc == positions[len(unboxed)],
                        'Unexpected mixed constructor conversion position')
                expected = SOURCE.F.WRAPPERS[declared[argc - 1]]
                require((operand['owner'], operand['name'], operand['descriptor']) == expected,
                        'Wrong mixed constructor conversion')
                if float_pair and unboxed:
                    require(operand['method'] == unboxed[0]['method'] and casts[0]['type_id'] == operand['class_id'],
                            'Both float operands must use the same original wrapper')
            elif int_first or ref_int:
                require(argc == (1 if int_first else 2) and not unboxed
                        and operand.get('owner') == 'java/lang/Integer'
                        and operand.get('name') == 'intValue' and operand.get('descriptor') == '()I',
                        'Expected Integer.intValue at the declared primitive position')
            else:
                require(len(unboxed) == argc - 1 and len(casts) == argc, 'Wrong unboxing order')
            require(casts and casts[-1]['argument'] == argc and casts[-1]['type_id'] == operand['class_id'],
                    'Wrong wrapper receiver')
            if boolean and not mixed:
                require(argc == 1 and operand['descriptor'] == '()Z' and operand['owner'] == 'java/lang/Boolean'
                        and operand['name'] == 'booleanValue', 'Expected booleanValue on the first argument')
            cell = 360 + 8 * argc
            r.expect(_slot('4883bc24', cell) + bytes(1))
            nulls.add(r.branch('zero'))
            r.expect(_slot('488b8424', cell) + bytes.fromhex('4889442440 488bcb 488d542440'))
            call = r.relative('e8', 'boom_m' + str(operand['method']))
            r.guards(failures)
            r.guards(failures)
            primitive = declared[argc - 1] if mixed else ('Z' if boolean else 'I')
            conversion = {'Z': '83e001', 'I': '4863c0', 'F': '8bc0'}[primitive]
            r.expect(bytes.fromhex(conversion) + _slot('48898424', cell))
            unboxed.append(dict(PC=pc, argument=argc, method=operand['method'], call_RVA=call))
        elif opcode == 183:
            if descriptor:
                require(argc == len(declared), 'Constructor argument count differs from descriptor')
            if mixed:
                require([item['argument'] for item in unboxed] == positions,
                        'Missing mixed constructor conversion')
            elif boolean or int_first or ref_int:
                require(len(unboxed) == 1 and unboxed[0]['argument'] == (2 if ref_int else 1),
                        'Expected exactly one wrapper conversion at the declared primitive position')
            else:
                require(not unboxed or len(unboxed) == argc, 'Missing unboxing before constructor')
            for i in range(argc + 1):
                out = 64 + 8 * i
                r.expect(_slot('488b8424', 360 + 8 * i))
                if out < 128:
                    r.expect(bytes.fromhex('48894424') + bytes([out]))
                else:
                    r.expect(_slot('48898424', out))
            r.expect(bytes.fromhex('488bcb488d542440'))
            invoke = r.relative('e8', 'boom_m' + str(target['method']))
            r.guards(failures)
            r.guards(failures)
        else:
            require(opcode == 176 and invoke is not None, 'Expected allocated object return')
            r.expect(_slot('488b8424', 352) + _slot('48898424', 320))
            result = r.branch('jump')

    require(result is not None and (not invalid or invalid == {r.at}), 'Invalid heap failure destination')
    r.expect(bytes.fromhex('c70307000000'))
    failures.add(r.branch('jump'))
    require(not nulls or nulls == {r.at}, 'Null unboxing must use the null receiver exit')
    r.expect(bytes.fromhex('c70304000000'))
    require(failures == {r.at}, 'Constructor failure exits must clear the result')
    r.expect(_slot('48c78424', 320) + bytes(4))
    require(result == r.at, 'Normal return must skip the failure handlers')
    if relocations is not None:
        require({at for at in relocations if begin <= at < r.at} == r.used,
                'Unexpected relocation in constructor path')
    return dict(verified=True, method=method, arguments=argc, casts=casts, unboxing=unboxed,
                constructor=target['method'],
                constructor_call_RVA=invoke, failure_RVA=start + r.at - 12, execution_inferred=False)


def _program(record, blob, bindings):
    """Resolve every checkcast and wrapper call from the actual generated class."""
    plan = record['contract']
    SOURCE.semantics(blob, plan, record)
    raw = SOURCE.C.I.Source(blob)
    method = record['methods'][2]['id']
    target = plan['implementation_member']
    require(bindings.get(target['owner']) == target['class_id'], 'Different constructor class')
    steps = []
    conversions = SOURCE.F.unbox_calls(plan)
    argument = 0
    for op in SOURCE.C.I.stream(raw.code(raw.methods[2])['bytes']):
        opcode = op['opcode']
        operand = None
        if opcode == 192:
            name = raw.class_name(op['operand']['Constant'])
            operand = bindings.get(name)
            require(type(operand) is int and operand >= 0, 'Unresolved constructor cast type')
        elif opcode in (21, 25):
            operand = op['operand']['Local']
            argument = operand
        elif opcode == 182:
            require(argument in conversions, 'Unexpected constructor conversion')
            operand = conversions[argument]
            callee = raw.member(op['operand']['Constant'])
            require(all(callee[key] == operand[key] for key in ('owner', 'name', 'descriptor')),
                    'Different wrapper method in generated class')
            require(bindings.get(operand['owner']) == operand['class_id'], 'Different wrapper receiver class')
        steps.append((op['pc'], opcode, operand))
    return method, target, steps


def verify_coff(obj, record, blob, bindings):
    """Check the actual object, including the symbol and addend of each external call."""
    return _check_coff(obj, *_program(record, blob, bindings))


def _check_coff(obj, method, target, steps):
    _, start, index, _, _ = obj.public[f'boom_m{method}_body']
    section = obj.sections[index]
    end = min([s[1] for s in obj.public.values() if s[2] == index and s[1] > start] + [section['size']])
    body = obj.bytes(section, start, end - start)
    refs = {}
    for at, kind, width, dest in obj.relocations(section):
        if start <= at < end:
            require(at - start not in refs, 'Duplicate constructor relocation')
            refs[at - start] = kind, width, dest[0]
    path = _check_body(body, 0, {}, method, target, steps, relocations=refs)
    return _call_offsets(path, 0)


def _call_offsets(path, start):
    """Compare call sites relative to the method body, independent of section placement."""
    return dict(verified=True, method=path['method'], constructor=path['constructor'],
                arguments=path['arguments'], constructor_offset=path['constructor_call_RVA'] - start,
                cast_offsets=[item['call_RVA'] - start for item in path['casts']],
                unbox_offsets=[item['call_RVA'] - start for item in path['unboxing']],
                linked=False, execution_inferred=False)


def verify(image, symbols, record, blob, bindings, *, coff_pair=None):
    """Check linked calls and optionally match both input objects to the same generated class."""
    method, target, steps = _program(record, blob, bindings)
    start = symbols[f'boom_m{method}_body']
    frames = [end for begin, end, _ in image.frames if begin == start and end > begin]
    require(len(frames) == 1 and image.virtual_section(start, frames[0] - start)['flags'] & 0xa0000000 == 0x20000000,
            'Expected one read-only executable constructor callback frame')
    path = _check_body(image.at(start, frames[0] - start), start, symbols, method, target, steps)
    if coff_pair is not None:
        require(len(coff_pair) == 2 and coff_pair[0] is not coff_pair[1],
                'Expected two constructor objects')
        expected = _call_offsets(path, start)
        for obj in coff_pair:
            require(_check_coff(obj, method, target, steps) == expected,
                    'Constructor calls differ between object and linked method')
        path['coff_offsets'] = expected
    return path
