"""Exercise argument and exceptional control flow in linked reference constructor callbacks."""
import struct
import unittest

from management_library import load


LINK = load('original-reference-constructor-linked')
Rejected = LINK.SOURCE.C.Deferred


class ConstructorCallback(unittest.TestCase):
    def setUp(self):
        self.base = 0x10000
        self.body = bytearray()
        self.labels = {}
        self.fixups = []
        self.steps = []
        self.symbols = {name: 0x4000 + i * 32 for i, name in enumerate((
            'boom_class3', 'boom_class_ensure32', 'boom_heap_ptr', 'boom_layout3',
            'boom_object_new', 'boom_heap_contains', 'boom_runtime_type_map',
            'boom_t4', 'boom_t5', 'boom_t6', 'boom_runtime_cast', 'boom_m8'))}

    def emit(self, code):
        self.body.extend(bytes.fromhex(code))

    def ref(self, code, symbol):
        self.emit(code)
        self.fixups.append((len(self.body), symbol))
        self.body.extend(bytes(4))

    def mark(self, name):
        self.labels[name] = self.base + len(self.body)

    def pc(self, offset, opcode, operand=None):
        self.steps.append((offset, opcode, operand))
        self.body.extend(struct.pack('<3sII3sI3sI', b'\xc7\x84\x24', 280, offset,
                                     b'\xc7\x43\x04', offset, b'\xc7\x43\x08', 17))

    def guards(self):
        self.ref('833b00 0f85', 'fail')
        self.ref('48837b1000 0f85', 'fail')

    def build(self, count=2, cast=True, unbox=False, *, second_only=False):
        if unbox or second_only:
            self.symbols['boom_m9'] = 0x8200
        self.pc(0, 187)
        self.ref('488d0d', 'boom_class3')
        self.ref('488bd3 e8', 'boom_class_ensure32')
        self.guards()
        self.guards()
        self.ref('488b0d', 'boom_heap_ptr')
        self.ref('488d15', 'boom_layout3')
        self.ref('4c8bc3 e8', 'boom_object_new')
        self.guards()
        self.ref('4885c0 0f84', 'fail')
        self.guards()
        self.emit('48898424 60010000 4c8bf0')
        self.pc(3, 89)
        self.emit('488b8424 60010000 48898424 68010000')
        pc = 4
        for i in range(count):
            cell = struct.pack('<I', 368 + 8 * i).hex()
            self.pc(pc, 25, i + 1)
            self.emit(f'498b4424 {8 * (i + 1):02x} 48898424 {cell}')
            pc += 2
            if not cast:
                continue
            owner = 4 if unbox else i + 4
            self.pc(pc, 192, owner)
            self.ref(f'488b8424 {cell} 4885c0 0f84', f'cast{i}')
            self.ref('488b0d', 'boom_heap_ptr')
            self.ref('488bd0 e8', 'boom_heap_contains')
            self.ref('85c0 0f84', 'invalid')
            self.mark(f'cast{i}')
            self.ref(f'488b8c24 {cell} 488d15', 'boom_runtime_type_map')
            self.ref('4c8d05', f'boom_t{owner}')
            self.ref('4c8bcb e8', 'boom_runtime_cast')
            self.guards()
            self.guards()
            self.emit(f'48898424 {cell}')
            pc += 3
            if unbox or (second_only and i == 1):
                self.pc(pc, 182, dict(class_id=owner, method=9, owner='java/lang/Integer',
                                      name='intValue', descriptor='()I'))
                self.ref(f'4883bc24 {cell} 00 0f84', 'null')
                self.emit(f'488b8424 {cell} 4889442440 488bcb 488d542440')
                self.mark(f'unbox{i}')
                self.ref('e8', 'boom_m9')
                self.guards()
                self.guards()
                self.emit(f'4863c0 48898424 {cell}')
                pc += 3
        self.pc(pc, 183)
        for i in range(count + 1):
            self.emit('488b8424')
            self.body.extend(struct.pack('<I', 360 + i * 8))
            if i < 8:
                self.emit(f'48894424 {64 + 8 * i:02x}')
            else:
                self.emit('48898424')
                self.body.extend(struct.pack('<I', 64 + 8 * i))
        self.emit('488bcb 488d542440')
        self.mark('call')
        self.ref('e8', 'boom_m8')
        self.guards()
        self.guards()
        self.pc(pc + 3, 176)
        self.ref('488b8424 60010000 48898424 40010000 e9', 'done')
        self.mark('invalid')
        self.ref('c70307000000 e9', 'fail')
        self.mark('null')
        self.emit('c70304000000')
        self.mark('fail')
        self.emit('48c78424 40010000 00000000')
        self.mark('done')
        self.emit('c3')
        offsets = {**self.symbols, **self.labels}
        for at, name in self.fixups:
            struct.pack_into('<i', self.body, at, offsets[name] - self.base - at - 4)

    def check(self, descriptor=''):
        return LINK._check_body(self.body, self.base, self.symbols, 17,
                                dict(class_id=3, method=8, descriptor=descriptor), self.steps)

    def test_three_arguments_unbox_only_the_middle_value(self):
        self.build(count=3, second_only=True)
        result = self.check('(Lsample/Type;ILsample/Properties;)V')
        self.assertEqual(result['arguments'], 3)
        self.assertEqual([(r['argument'], r['call_RVA']) for r in result['unboxing']],
                         [(2, self.labels['unbox1'])])
        self.assertEqual([r['argument'] for r in result['casts']], [1, 2, 3])
        self.assertLess(self.labels['unbox1'], result['casts'][2]['call_RVA'])
        self.assertLess(result['casts'][2]['call_RVA'], result['constructor_call_RVA'])

    def test_three_arguments_require_the_trailing_reference(self):
        self.build(second_only=True)
        self.assertRaises(Rejected, self.check, '(Lsample/Type;ILsample/Properties;)V')

    def test_three_arguments_reject_wrong_position_or_primitive(self):
        self.build(count=3, second_only=True)
        for desc in ('(Lx;Ly;I)V', '(Lx;IZ)V', '(ILx;Ly;)V', '(Lx;I)V'):
            with self.subTest(desc=desc):
                self.assertRaises(Rejected, self.check, desc)

    def test_three_arguments_reject_missing_middle_unbox(self):
        self.build(count=3)
        self.assertRaises(Rejected, self.check, '(Lsample/Type;ILsample/Properties;)V')

    def test_three_arguments_preserve_trailing_reference_slot(self):
        self.build(count=3, second_only=True)
        at = self.body.index(bytes.fromhex('488b8424 80010000 4889442458'))
        struct.pack_into('<I', self.body, at + 4, 376)
        self.assertRaises(Rejected, self.check, '(Lsample/Type;ILsample/Properties;)V')

    def test_reference_integer_second_argument(self):
        self.build(second_only=True)
        result = self.check('(Lsample/Value;I)V')
        self.assertEqual([(r['argument'], r['call_RVA']) for r in result['unboxing']],
                         [(2, self.labels['unbox1'])])

    def test_reference_integer_rejects_missing_unbox(self):
        self.build()
        self.assertRaises(Rejected, self.check, '(Lsample/Value;I)V')

    def test_reference_integer_rejects_first_unbox(self):
        self.build(unbox=True)
        self.assertRaises(Rejected, self.check, '(Lsample/Value;I)V')

    def test_reference_integer_rejects_substitute_wrapper(self):
        self.build(second_only=True)
        next(arg for _, op, arg in self.steps if op == 182)['name'] = 'longValue'
        self.assertRaises(Rejected, self.check, '(Lsample/Value;I)V')

    def test_constructor_receives_both_cast_values(self):
        self.build()
        result = self.check()
        self.assertEqual(result['constructor_call_RVA'], self.labels['call'])
        self.assertEqual(result['failure_RVA'], self.labels['fail'])
        self.assertEqual([(v['argument'], v['type_id']) for v in result['casts']], [(1, 4), (2, 5)])
        self.assertFalse(result['execution_inferred'])

    def test_each_integer_has_a_separate_unboxing_call(self):
        self.build(unbox=True)
        result = self.check()
        self.assertEqual([(v['PC'], v['argument'], v['method'], v['call_RVA']) for v in result['unboxing']],
                         [(9, 1, 9, self.labels['unbox0']), (17, 2, 9, self.labels['unbox1'])])
        self.assertEqual(result['constructor_call_RVA'], self.labels['call'])

    def test_second_unbox_cannot_overwrite_first_argument(self):
        self.build(unbox=True)
        at = self.body.rindex(bytes.fromhex('4863c0 48898424'))
        struct.pack_into('<I', self.body, at + 7, 368)
        self.assertRaises(Rejected, self.check)

    def test_integer_return_requires_sign_extension(self):
        self.build(unbox=True)
        self.body[self.body.index(bytes.fromhex('4863c0'))] = 0x90
        self.assertRaises(Rejected, self.check)

    def test_null_cannot_enter_constructor_or_generic_failure_exit(self):
        self.build(unbox=True)
        at = next(i for i, name in self.fixups if name == 'null')
        struct.pack_into('<i', self.body, at, self.labels['fail'] - self.base - at - 4)
        self.assertRaises(Rejected, self.check)

    def test_second_unbox_must_call_the_original_wrapper(self):
        self.build(unbox=True)
        at = self.labels['unbox1'] - self.base + 1
        struct.pack_into('<i', self.body, at, self.symbols['boom_m8'] - self.base - at - 4)
        self.assertRaises(Rejected, self.check)

    def test_non_cast_arguments_with_large_stack_offsets(self):
        self.build(15, cast=False)
        self.assertEqual(self.check()['arguments'], 15)

    def test_no_argument_constructor(self):
        self.build(0)
        self.assertEqual(self.check()['casts'], [])

    def test_cast_target_changed(self):
        self.build()
        self.symbols['boom_t5'] = self.symbols['boom_t4']
        self.assertRaises(Rejected, self.check)

    def test_constructor_relocation_changed(self):
        self.build()
        self.symbols['boom_m8'] += 1
        self.assertRaises(Rejected, self.check)

    def test_wrong_argument_slot(self):
        self.build()
        self.body[self.body.index(bytes.fromhex('4889442450')) + 4] = 72
        self.assertRaises(Rejected, self.check)

    def test_changed_argument_index(self):
        self.build()
        self.body[self.body.index(bytes.fromhex('498b442410')) + 4] = 8
        self.assertRaises(Rejected, self.check)

    def test_wrong_object_returned(self):
        self.build()
        self.body[self.body.rindex(bytes.fromhex('488b842460010000')) + 4] = 104
        self.assertRaises(Rejected, self.check)

    def test_failure_path_skips_result_clear(self):
        self.build()
        at = next(i for i, name in self.fixups if name == 'fail')
        struct.pack_into('<i', self.body, at, self.labels['done'] - self.base - at - 4)
        self.assertRaises(Rejected, self.check)

    def test_failed_cast_must_keep_null_bypass_local(self):
        self.build()
        at = next(i for i, name in self.fixups if name == 'cast0')
        struct.pack_into('<i', self.body, at, self.labels['cast1'] - self.base - at - 4)
        self.assertRaises(Rejected, self.check)

    def test_ambiguous_trace_start(self):
        self.build()
        marker_size = struct.calcsize('<3sII3sI3sI')
        self.body.extend(self.body[:marker_size])
        self.assertRaises(Rejected, self.check)
