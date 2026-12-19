"""Keep initialization bodies outside the ordinary Java entry directory."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest


spec = spec_from_file_location('initialized', Path(__file__).resolve().parents[1] /
                               'scripts/original-initialized-methods-linked.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


class InitializerBatch(unittest.TestCase):
    def setUp(self):
        digest = sha256(bytes.fromhex('b80007b1')).hexdigest()
        self.init = dict(UID=10, Class=3, name='<clinit>', descriptor='()V', access=8, Code_hex='b80007b1',
                         Code_SHA256=digest, Class_SHA256='a' * 64, original_handlers=[], emitted_PCs=[0, 3])
        self.helper = dict(self.init, UID=11, name='load', Code_hex='b1', emitted_PCs=[0],
                           Code_SHA256=sha256(bytes.fromhex('b1')).hexdigest())
        self.methods = [self.init, self.helper]
        self.selected = {'10': dict(class_id=3, name='<clinit>', descriptor='()V',
                                    source_sha256='a' * 64, code_sha256=digest),
                         '11': dict(class_id=3, name='load', descriptor='()V', source_sha256='a' * 64,
                                    code_sha256=self.helper['Code_SHA256'])}
        self.call = dict(caller=10, PC=0, end_PC=3, opcode=184, constant=7, member=dict(name='load', descriptor='()V'),
                         defining_class=3, target=11, label='boom_m11', kind='original-code')
        self.plans = {'10': [self.call], '11': []}
        self.state = dict(class_id=3, source_sha256='a' * 64, fields=[], dependencies=[2],
                          initializer=dict(method=10, code_sha256=digest, assembly_emitted=True))
        self.descriptors = [dict(cid=3, call='boom_batch_initialize_3', failure='boom_batch_class_failure_root3')]

    def check(self):
        return M.partition(self.methods, self.plans, self.selected, [self.state], dict(descriptors=self.descriptors))

    def test_class_body_is_not_an_ordinary_entry(self):
        self.assertEqual(self.check(), ([self.helper], {10: self.state}))

    def test_changed_class(self):
        self.state['source_sha256'] = 'b' * 64
        self.assertRaises(ValueError, self.check)

    def test_changed_code(self):
        self.init['Code_hex'] = 'b80008b1'
        self.assertRaises(ValueError, self.check)

    def test_partial_trace(self):
        self.init['emitted_PCs'] = [0]
        self.assertRaises(ValueError, self.check)

    def test_duplicate_method(self):
        self.methods.append(self.helper)
        self.assertRaises(ValueError, self.check)

    def test_replaced_implicit_entry(self):
        self.descriptors[0]['call'] = 'boom_m10'
        self.assertRaises(ValueError, self.check)

    def test_missing_invoke(self):
        self.plans['10'].clear()
        self.assertRaises(ValueError, self.check)

    def test_changed_call(self):
        for key, value in dict(PC=1, end_PC=4, constant=6, opcode=182, caller=11, defining_class=4,
                               target=12, label='boom_m10', kind='selected').items():
            with self.subTest(key=key):
                self.plans['10'] = [dict(self.call, **{key: value})]
                self.assertRaises(ValueError, self.check)

    def test_wrong_method_type(self):
        self.call['member']['descriptor'] = '(I)V'
        self.assertRaises(ValueError, self.check)

    def test_non_static_callee(self):
        self.helper['access'] = 1
        self.assertRaises(ValueError, self.check)

    def test_direct_call_to_clinit(self):
        self.plans['11'] = [dict(target=10)]
        self.assertRaises(ValueError, self.check)

    def test_no_translated_body(self):
        self.state['initializer']['assembly_emitted'] = False
        self.assertRaises(ValueError, self.check)

    def test_unchecked_special_setup(self):
        for key, value in dict(diagnostic='pending', fields=[dict(constant=1)], vm_post_initializer='special').items():
            with self.subTest(key=key):
                self.state[key] = value
                self.assertRaises(ValueError, self.check)
                self.state[key] = [] if key == 'fields' else None

    def test_wrong_initializer_owner(self):
        self.state['initializer']['method'] = 11
        self.assertRaises(ValueError, self.check)


class LinkedInitializer(unittest.TestCase):
    def setUp(self):
        # Three different destinations make a swapped dependency, helper or body observable.
        self.symbols = dict(boom_batch_initialize_3=0x1000, boom_class2=0x2000,
                            boom_class_ensure32=0x3000, boom_m10_body=0x4000)
        self.code = bytearray.fromhex(
            '4883ec48 48894c2430 4889542438 '
            '488d0d eb0f0000 488b542430 e8 e11f0000 85c0 750f '
            '488b4c2430 488b542438 e8 ce2f0000 4c8b542430 418b02 4883c448 c3')
        self.frames = {0x1000: 0x1000 + len(self.code), 0x4000: 0x4100}
        self.state = dict(class_id=3, initializer=dict(method=10), dependencies=[2])
        self.flags = 0x60000020

    def at(self, start, size):
        self.assertEqual(start, 0x1000)
        return self.code[:size]

    def virtual_section(self, start, size):
        return dict(flags=self.flags)

    def check(self):
        return M.check_thunk(self, self.symbols, self.frames, self.state)

    def test_checked_call_and_failure_destination(self):
        self.assertEqual(self.check(), dict(UID=10, Class=3, entry_RVA=0x1000, call_RVA=0x102d,
                                           body_RVA=0x4000, done_RVA=0x1032))

    def test_long_branch(self):
        self.code[33:35] = bytes.fromhex('0f850f000000')
        self.code[50] -= 4
        self.frames[0x1000] += 4
        self.assertEqual(self.check()['done_RVA'], 0x1036)

    def test_every_instruction_and_offset(self):
        for i in range(len(self.code)):
            with self.subTest(offset=i):
                self.code[i] ^= 1
                self.assertRaises(ValueError, self.check)
                self.code[i] ^= 1

    def test_non_executable_or_writable(self):
        for self.flags in (0x40000040, 0xe0000020):
            self.assertRaises(ValueError, self.check)

    def test_wrong_class_dependency(self):
        self.symbols['boom_class2'] += 8
        self.assertRaises(ValueError, self.check)

    def test_duplicated_dependency(self):
        self.state['dependencies'].append(2)
        self.assertRaises(ValueError, self.check)

    def test_missing_translated_body(self):
        del self.frames[0x4000]
        self.assertRaises(ValueError, self.check)

    def test_truncated_code(self):
        self.frames[0x1000] -= 1
        self.assertRaises(ValueError, self.check)


if __name__ == '__main__':
    unittest.main()
