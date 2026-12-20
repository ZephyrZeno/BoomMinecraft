"""Test the linked reference read, null check, interface result and static wrapper."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
import unittest


spec = spec_from_file_location('reference_dispatch',
                               Path(__file__).resolve().parents[1] / 'scripts/original-reference-field-dispatch.py')
R = module_from_spec(spec)
spec.loader.exec_module(R)


class ReferenceDispatch(unittest.TestCase):
    base = 0x140000000

    def setUp(self):
        self.configure()

    def configure(self, result='LView;'):
        scalar = result in ('Z', 'I')
        code = bytes.fromhex('2a b40003 b900040100 ' + ('ac' if scalar else 'b80005 b0'))
        pcs = [0, 1, 4, 9] if scalar else [0, 1, 4, 9, 12]
        self.method = dict(UID=32, Class=4, descriptor='()' + result, access=1, max_stack=1, max_locals=1,
                           Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest(), original_handlers=[],
                           emitted_PCs=pcs)
        self.field = dict(opcode=180, caller=32, PC=1, end_PC=4, constant=3, storage_bytes=8,
                          reference=True, map_id=17, label='boom_field_map17', field=dict(descriptor='LBox;'))
        self.rows = [dict(receiver_class=4, offset=8), dict(receiver_class=5, offset=16)]
        self.calls = [
            dict(caller=32, opcode=185, PC=4, end_PC=9, constant=4, label='boom_batch_call_4_4_185',
                 kind='interface-dispatch', member=dict(interface=True, owner='Box', descriptor='()LItem;')),
            dict(caller=32, opcode=184, PC=9, end_PC=12, constant=5, label='boom_m41',
                 target=41, kind='selected', member=dict(descriptor='(LItem;)LView;'))]
        if scalar:
            self.calls.pop()
            self.calls[0]['member']['descriptor'] = '()' + result
        self.symbols = dict(boom_m32_body=128, boom_batch_call_4_4_185=32, boom_m41=48,
                            boom_exception_materialize=64, boom_field_address=80, boom_field_map17=800,
                            boom_batch_field_record17=1024, boom_runtime_type_map=1080)
        self.labels = ''.join(f'boom_m32_body_L{p}:\n mov DWORD PTR [rsp+232], {p}\n' for p in pcs)
        self.data = bytearray(1280)
        struct.pack_into('<3si3siBi', self.data, 800, bytes.fromhex('4c8d05'), 1024-807,
                         bytes.fromhex('4c8d0d'), 1080-814, 0xe9, 80-819)
        struct.pack_into('<6IQ4I', self.data, 1024, 0x464d4150, 1, 2, 8, 1, 0,
                         self.base+1056, 4, 8, 5, 16)
        code = bytearray()
        self.marks = {}
        fixups = []

        def emit(data):
            code.extend(bytes.fromhex(data))

        def mark(name):
            self.marks[name] = len(code) + 128

        def branch(op, target, size=4):
            emit(op)
            fixups.append((len(code), target, size))
            code.extend(bytes(size))

        for pc in pcs:
            emit('c78424')
            code.extend(struct.pack('<II', 232, pc))
            mark(pc)
            if pc == 0:
                emit('488b8424 c0000000 48898424 c8000000')
            elif pc == 1:
                emit('488b8c24 c8000000 488b542430')
                branch('e8', 800)
                emit('4c8b542430 41833a00')
                branch('74', 'load', 1)
                emit('41c74204 01000000 41c74208 20000000')
                branch('e9', 'throw')
                mark('load')
                emit('488b00 48898424 c8000000')
            elif pc == 4 or (pc == 9 and not scalar):
                if pc == 4:
                    emit('4c8b542430 41c74204 04000000 41c74208 20000000 4883bc24 c8000000 00')
                    branch('75', 'receiver', 1)
                    mark('null')
                    emit('4c8b542430 41c702 04000000 41c74204 04000000 41c74208 20000000')
                    branch('eb', 'throw', 1)
                    mark('receiver')
                emit('488b8424 c8000000 4889442440 488b4c2430 488d542440')
                mark(f'call{pc}')
                branch('e8', 32 if pc == 4 else 48)
                emit('4c8b542430 41833a00')
                branch('75', 'throw', 1)
                emit('48898424 c8000000')
            else:
                emit('8b8424 c8000000' if scalar else '488b8424 c8000000')
                if result == 'Z':
                    emit('83e001')
                branch('eb', 'done', 1)
        mark('throw')
        emit('488b4c2430')
        branch('e8', 64)
        emit('33c0')
        mark('done')
        if scalar:
            emit('48898424 00010000')
        emit('c3')
        for pos, target, size in fixups:
            dest = self.marks[target] if isinstance(target, str) else target
            code[pos:pos+size] = (dest - 128 - pos - size).to_bytes(size, 'little', signed=True)
        self.data[128:128+len(code)] = code
        self.materialized = dict(runtime_functions=[(128, 128+len(code), 0)])

    def virtual_section(self, address, size):
        return dict(flags=0x60000000 if address < 1024 else 0x40000000)

    def at(self, address, size):
        return bytes(self.data[address:address+size])

    def verify(self):
        return R.verify(self, self.symbols, self.materialized, self.method, self.labels,
                        self.field, self.rows, self.calls)

    def reject(self, *positions):
        for pos in positions:
            with self.subTest(offset=pos):
                self.data[pos] ^= 1
                try:
                    self.assertRaises(ValueError, self.verify)
                finally:
                    self.data[pos] ^= 1

    def test_linked_reference_passes_through_wrapper(self):
        proof = self.verify()
        self.assertEqual([c['PC'] for c in proof['calls']], [4, 9])
        self.assertEqual(proof['field']['rows'], 2)
        self.assertEqual(proof['load_RVA'], self.marks['load'])
        self.assertEqual(proof['return_RVA'], self.marks[12])
        self.assertEqual(proof['throw_RVA'], self.marks['throw'])
        self.assertFalse(proof['execution_inferred'])

    def test_boolean_forwarder_checks_field_argument_mask_and_spill(self):
        self.configure('Z')
        proof = self.verify()
        self.assertEqual([c['PC'] for c in proof['calls']], [4])
        self.assertEqual(proof['return_RVA'], self.marks[9])
        self.assertEqual(proof['throw_RVA'], self.marks['throw'])
        self.reject(self.marks['load'], self.marks['receiver'] + 4, self.marks['call4'] + 1,
                    self.marks[9], self.marks[9] + 3, self.marks[9] + 7, self.marks[9] + 9,
                    self.marks['done'] + 4)

    def test_integer_forwarder_preserves_all_bits(self):
        self.configure('I')
        self.assertEqual(self.verify()['return_RVA'], self.marks[9])
        self.method['descriptor'] = self.calls[0]['member']['descriptor'] = '()Z'
        self.assertRaises(ValueError, self.verify)

    def test_same_opcode_does_not_allow_different_interface_result(self):
        self.configure('Z')
        for desc in ('()I', '()LBox;', '(I)Z', '()V'):
            with self.subTest(desc=desc):
                self.calls[0]['member']['descriptor'] = desc
                self.assertRaises(ValueError, self.verify)

    def test_scalar_return_requires_ireturn(self):
        self.configure('Z')
        code = bytes.fromhex(self.method['Code_hex'])[:-1] + b'\xb0'
        self.method.update(Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest())
        self.assertRaises(ValueError, self.verify)

    def test_boolean_forwarder_checks_both_exception_paths(self):
        self.configure('Z')
        self.reject(self.marks[1] + 33, self.marks['null'] - 1, self.marks['receiver'] - 1,
                    self.marks['call4'] + 15, self.marks['throw'] - 1,
                    self.marks['throw'] + 6, self.marks['throw'] + 11)

    def test_wrong_field_constant(self):
        self.field['constant'] = 6
        self.assertRaises(ValueError, self.verify)

    def test_wrong_receiver_type(self):
        self.calls[0]['member']['owner'] = 'Other'
        self.assertRaises(ValueError, self.verify)

    def test_wrapper_requires_prior_result(self):
        self.calls[1]['member']['descriptor'] = '(LOther;)LView;'
        self.assertRaises(ValueError, self.verify)

    def test_unexpected_handler(self):
        self.method['original_handlers'] = [{}]
        self.assertRaises(ValueError, self.verify)

    def test_changed_pc_or_bytecode(self):
        self.method['emitted_PCs'][2] += 1
        self.assertRaises(ValueError, self.verify)

    def test_field_adapter_and_subclass_offset(self):
        self.reject(803, 810, 815, 1036, 1040, 1068)

    def test_reference_load_width_and_spill(self):
        self.reject(self.marks[0]+4, self.marks[1]+4, self.marks['load'], self.marks['load']+7)

    def test_exception_coordinates(self):
        self.reject(self.marks[1]+33, self.marks[4]+9, self.marks['null']+8, self.marks['null']+16)

    def test_receiver_branches(self):
        self.reject(self.marks['null']-2, self.marks['null']-1, self.marks['receiver']-1)

    def test_argument_and_result_slots(self):
        self.reject(self.marks['receiver']+4, self.marks[9]+12, self.marks[9]-15, self.marks[12]-15)

    def test_callee_and_status_branches(self):
        self.reject(*(self.marks[name]+offset for name in ('call4', 'call9') for offset in (1, 10, 15)))

    def test_return_and_exception_helper(self):
        self.reject(self.marks[12]+4, self.marks['throw']-1, self.marks['throw']+6, self.marks['throw']+11)

    def test_near_conditional_branch_and_truncation(self):
        self.assertEqual(R._branch(bytes.fromhex('0f85 faffffff'), 0, 0x75), (6, 0))
        self.assertRaises(ValueError, R._branch, b'\x0f\x85\x00', 0, 0x75)
