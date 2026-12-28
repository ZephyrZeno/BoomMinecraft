"""Registration checks for System clocks and direct System.arraycopy callers."""
from copy import deepcopy
from struct import pack
from types import SimpleNamespace
import unittest

import original_static_lambda as fixture


F = fixture.load('normal-lambda-static-cohort-source')
CLOCK = F.CLOCK
LINK = fixture.load('linked-system-clock')


def batch(name='nanoTime'):
    data = fixture.batch()
    record = data[0][0]
    plan = record['contract']
    owner = dict(loader='bootstrap', source_id='jdk:java.base', descriptor='()J', code_sha256=None)
    target = dict(owner, method=13, class_id=6, class_sha256='a' * 64, owner='java/lang/System',
                  name=name, access=0x109)
    sam = dict(owner, method=16, class_id=5, class_sha256='b' * 64, owner=CLOCK.INTERFACE,
               name='getAsLong', access=0x401)
    plan.update(rule=CLOCK.RULE, sam_declaration=sam, sam_name='getAsLong', sam_descriptor='()J',
                instantiated_descriptor='()J', sam_arguments=[], instantiated_arguments=[],
                implementation_arguments=[], sam_result='J', instantiated_result='J',
                implementation_result='J', factory_descriptor='()Lexample/Clock;',
                implementation_member=target,
                implementation=dict(owner=target['owner'], reference_kind=6, interface=False,
                                    name=name, descriptor='()J'),
                ordinary_target=dict(CallerSensitive=False, signature_polymorphic=False,
                                     class_sha256=target['class_sha256']))
    plan['interface'].update(name='example/Clock', source_sha256='c' * 64)
    record['type'] = dict(ancestors=[2, 3, 5])
    record['methods'][1]['descriptor'] = plan['factory_descriptor']
    record['methods'][2].update(name='getAsLong', descriptor='()J', code_length=4)
    data[1]['per_record']['20'].update(type_ids={fixture.OBJ: 2, 'J': 10}, SAM_original_declarations=[
        dict(UID=16, holder=5, name='getAsLong', descriptor='()J', access=0x401,
             original_Class_SHA256=sam['class_sha256'])])
    data[4].update(selected_classes=[dict(class_id=6, diagnostic=None)], selected_native_methods={
        '13': dict(method=13, class_id=6, class_sha256=target['class_sha256'], name=name,
                   descriptor='()J', access=0x109, operation=1 if name == 'nanoTime' else 0, assembly_unit=0)})
    return data


class ClockTests(unittest.TestCase):
    def setUp(self):
        self.data = batch()
        self.record = self.data[0][0]
        self.plan = self.record['contract']
        self.selection = self.data[4]

    def test_direct_static_call_and_long_return(self):
        for name in ('currentTimeMillis', 'nanoTime'):
            plan = batch(name)[0][0]['contract']
            raw = F.C.I.Source(F.generated_class(plan))
            code = raw.code(raw.methods[2])
            ops = list(F.C.I.stream(code['bytes']))
            self.assertEqual([(o['pc'], o['opcode']) for o in ops], [(0, 184), (3, 173)])
            self.assertEqual(raw.member(ops[0]['operand']['Constant']),
                             dict(owner='java/lang/System', name=name, descriptor='()J', interface=False))
            self.assertEqual((raw.fields, code['max_locals']), ([], 1))

    def test_only_static_bootstrap_clock_is_eligible(self):
        for key, value in [('access', 9), ('owner', 'example/System'), ('descriptor', '(J)J'),
                           ('loader', 'vanilla-application'), ('source_id', 'jdk:other'),
                           ('code_sha256', '0' * 64), ('name', 'unregistered')]:
            with self.subTest(key=key):
                plan = deepcopy(self.plan)
                plan['implementation_member'][key] = value
                self.assertFalse(F.domain(plan))

    def test_no_slot_adaptation_or_caller_sensitive_target(self):
        for key, value in [('captures', ['J']), ('instantiated_arguments', ['I']),
                           ('sam_descriptor', '(J)J'), ('sam_result', 'I'), ('sam_name', 'now')]:
            self.assertFalse(F.domain(dict(self.plan, **{key: value})))
        for key in ('CallerSensitive', 'signature_polymorphic'):
            ordinary = dict(self.plan['ordinary_target'], **{key: True})
            self.assertFalse(F.domain(dict(self.plan, ordinary_target=ordinary)))

    def test_selected_entry_has_no_synthetic_java_body(self):
        target = self.plan['implementation_member']
        proof = CLOCK.selected(target, self.selection, F.require)
        self.assertEqual(proof['entry'], 'boom_m13')
        self.assertNotIn('body_sha256', proof)
        self.selection['selected_methods']['13'] = {}
        with self.assertRaises(ValueError):
            CLOCK.selected(target, self.selection, F.require)

    def test_unregistered_or_mismatched_system(self):
        for key, value in [('operation', 0), ('class_sha256', 'b' * 64), ('assembly_unit', 1)]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                data = deepcopy(self.data)
                data[4]['selected_native_methods']['13'][key] = value
                fixture.L.project(*data)
        self.selection['selected_classes'][0]['diagnostic'] = 7
        with self.assertRaises(ValueError):
            fixture.L.project(*self.data)

    def test_inherited_declaration_and_unchanged_dispatch(self):
        result = fixture.L.project(*self.data)
        self.assertEqual(result['interface'], 16)
        self.assertEqual(result['edges'][-1], (42, 13))
        self.assertEqual(result['tables'][0]['appended'], [dict(receiver=20, target=42)])
        for change in ('holder', 'receiver'):
            data = deepcopy(self.data)
            if change == 'holder':
                data[1]['per_record']['20']['SAM_original_declarations'][0]['holder'] = 3
            else:
                data[0][0]['type']['ancestors'].remove(5)
            with self.assertRaises(ValueError):
                fixture.L.project(*data)

    def test_original_system_constant_pool_binding(self):
        bindings = {'example/Host$Fn': 20, 'example/Clock': 3, 'java/lang/Object': 2, 'java/lang/System': 6}
        self.assertEqual(fixture.S.check_bindings(self.record, bindings, self.data[1]), bindings)
        bindings['java/lang/System'] = 4
        with self.assertRaises(ValueError):
            fixture.S.check_bindings(self.record, bindings, self.data[1])

    def test_child_default_resolves_abstract_parent(self):
        classes = {i: dict(id=i, access=0x601, origin=dict(source_id='jdk:java.base')) for i in (3, 5, 7)}
        inherited = dict(name='get', descriptor='(I)J', access=0x401)
        methods = {3: [dict(inherited, access=1)], 5: [dict(name='getAsLong', descriptor='()J', access=0x401)],
                   7: [inherited]}
        source = SimpleNamespace(classes=classes, lookup=lambda loader, name: classes[5],
                                 types={3: dict(ancestors=[5, 7]), 5: dict(ancestors=[]), 7: dict(ancestors=[])},
                                 raw=lambda cls: SimpleNamespace(methods=methods[cls['id']]))
        def resolve():
            return CLOCK.functional_interface(source, classes[3], lambda _, cls, *_args: cls['id'], F.require)
        self.assertEqual(resolve(), 5)
        methods[3].clear()
        with self.assertRaises(ValueError):
            resolve()
        methods[5].append(dict(inherited, access=1))
        with self.assertRaises(ValueError):
            resolve()


class RegistrationTests(unittest.TestCase):
    """A tiny PE view with distinct slot, method, dispatcher and import addresses."""

    def image(self, operation):
        code = bytearray(4096)
        def put(rva, blob):
            code[rva:rva+len(blob)] = blob

        def relative(rva, target):
            return pack('<i', target - (rva + 4))

        native = 0x100 + 72
        symbols = dict(boom_m13=0x100, boom_m13_native=native, boom_class6=0x600, boom_class_ensure32=0x200,
                       boom_batch_system_native_pool=0x700, boom_batch_system_native_table=0x800,
                       boom_runtime_type_map=0x900, boom_system_dispatch=0x300, boom_vm_current_time_millis=0x400,
                       boom_vm_nano_time=0x500, boom_system_arraycopy=0x580, boom_m42_body=0x40)
        image = SimpleNamespace(base=0x140000000, at=lambda start, n: bytes(code[start:start+n]), iats={})
        put(0x100, bytes.fromhex('4883ec4848894c243048895424384885c9742e8339007529488d0d')
            + relative(0x11b, 0x600) + bytes.fromhex('488b542430e8') + relative(0x125, 0x200)
            + bytes.fromhex('85c07514488b4c2430488b542438e80c0000004883c448c333c04883c448c3'))
        prefix = bytes.fromhex('4885c974178339007512')
        if operation == 2:
            prefix = bytes.fromhex('4885c97424833900751f4885d27508c70107000000eb12')
        base = native + len(prefix)
        put(native, prefix + bytes.fromhex('4c8d05') + relative(base+3, 0x700)
            + b'\x41\xb9' + pack('<I', operation) + b'\xe9' + relative(base+14, 0x300) + b'\x33\xc0\xc3')
        put(0x700, pack('<IIQQQ', 0x53595350, 1, 0, image.base+0x800, image.base+0x900))
        put(0x800, pack('<4I3Q', 0x5359534d, 1, 3, 0, image.base+0x400, image.base+0x500, image.base+0x580))
        for name in ('boom_system_dispatch', 'boom_vm_current_time_millis', 'boom_vm_nano_time', 'boom_system_arraycopy'):
            pos = symbols[name]
            image.iats[name] = pos + 0x700
            put(pos, b'\xff\x25' + relative(pos+2, image.iats[name]))
        return image, symbols, code

    def arraycopy(self):
        image, symbols, code = self.image(2)
        code[0x60:0x65] = b'\xe8' + pack('<i', symbols['boom_m13'] - 0x65)
        desc = '(Ljava/lang/Object;ILjava/lang/Object;II)V'
        native = dict(method=13, class_id=6, class_sha256='a' * 64, operation=2, assembly_unit=0,
                      name='arraycopy', descriptor=desc, access=0x109)
        owner = dict(class_id=6, name='java/lang/System', diagnostic=None, source_sha256='a' * 64)
        selection = dict(selected_native_methods={'13': native}, selected_methods={'42': {}},
                         unprovided_diagnostic_symbols=[], selected_classes=[owner])
        call = dict(kind='native', opcode=184, caller=42, PC=7, end_PC=10, label='boom_m13', target=13,
                    defining_class=6, call_RVA=0x60, adapter_RVA=0x100, body_offset=32,
                    member=dict(owner=owner['name'], name=native['name'], descriptor=desc, interface=False))
        return (image, symbols, selection, call), code

    def test_arraycopy_requires_argument_vector_and_third_slot(self):
        args, code = self.arraycopy()
        proof = LINK.NATIVE.verify_call(*args)
        self.assertEqual(proof['registration']['runtime_symbol'], 'boom_system_arraycopy')
        self.assertEqual(proof['registration']['operation'], 2)
        self.assertFalse(proof['execution_inferred'])
        for pos in (0x148+4, 0x148+13, 0x148+17, 0x148+22, 0x148+26, 0x148+32, 0x148+37, 0x820, 0x582):
            with self.subTest(rva=pos):
                code[pos] ^= 1
                with self.assertRaises(ValueError):
                    LINK.NATIVE.verify_call(*args)
                code[pos] ^= 1

    def test_direct_call_cannot_skip_initialization(self):
        args, code = self.arraycopy()
        code[0x61:0x65] = pack('<i', args[1]['boom_m13_native'] - 0x65)
        self.assertRaises(ValueError, LINK.NATIVE.verify_call, *args)

    def test_arraycopy_rejects_unrelated_or_moved_call(self):
        args, _ = self.arraycopy()
        for key, value in [('opcode', 182), ('end_PC', 12), ('body_offset', 31), ('adapter_RVA', 0x148),
                           ('defining_class', 7), ('label', 'boom_m42'), ('caller', 13)]:
            with self.subTest(key=key):
                self.assertRaises(ValueError, LINK.NATIVE.verify_call, *args[:-1], dict(args[-1], **{key: value}))

    def test_arraycopy_rejects_ambiguous_registration(self):
        for field, value in [('operation', 0), ('access', 9), ('assembly_unit', 1), ('class_sha256', 'c' * 64)]:
            args, _ = self.arraycopy()
            args[2]['selected_native_methods']['13'][field] = value
            with self.subTest(field=field):
                self.assertRaises(ValueError, LINK.NATIVE.verify_call, *args)
        args, _ = self.arraycopy()
        args[2]['unprovided_diagnostic_symbols'].append('boom_m13')
        self.assertRaises(ValueError, LINK.NATIVE.verify_call, *args)

    def test_clocks_use_distinct_slots(self):
        for slot, name in enumerate(('currentTimeMillis', 'nanoTime')):
            image, symbols, _ = self.image(slot)
            member = batch(name)[0][0]['contract']['implementation_member']
            result = LINK._registration(image, symbols, member)
            self.assertEqual(result['operation'], slot)
            self.assertEqual(result['runtime_symbol'], ('boom_vm_current_time_millis', 'boom_vm_nano_time')[slot])

    def test_machine_registration_changes_are_detected(self):
        image, symbols, code = self.image(1)
        member = batch()[0][0]['contract']['implementation_member']
        LINK._registration(image, symbols, member)
        for pos in (0x11b, 0x125, 0x148+13, 0x148+19, 0x148+24, 0x708, 0x710, 0x818, 0x302, 0x502):
            with self.subTest(rva=pos):
                code[pos] ^= 1
                with self.assertRaises(ValueError):
                    LINK._registration(image, symbols, member)
                code[pos] ^= 1
