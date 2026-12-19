"""Check array invocation paths, including a shared release entry and PE relocations."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
import unittest


spec = spec_from_file_location(
    'array_link', Path(__file__).resolve().parents[1] / 'scripts/original-entry-array-linked.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)
A = M.ACCESS


def site(mode, *callers):
    suffix = A._descriptor(mode)
    member = dict(owner=A.HOLDER, name=mode, descriptor='(' + A.ARRAY + 'I' + suffix, interface=False)
    target = dict(owner=A.FAMILY, name=mode, descriptor='(' + A.HANDLE + A.OBJECT + 'I' + suffix,
                  uid=9, symbol='boom_m9', class_id=25, access=8)
    uses = [dict(caller=dict(name=name, owner=A.HOST, class_id=7, uid=i, descriptor='(I' + suffix),
                 PC=9 if mode.startswith('set') else 8) for i, name in enumerate(callers)]
    return dict(label='boom_batch_call_7_3_182', host=7, constant=3, handle='boom_s7_1', layout='boom_layout25',
                occurrences=uses, member=member, mode=dict(name=mode), target=target)


class LinkedPlan(unittest.TestCase):
    def setUp(self):
        self.site = site('setRelease', 'lazySet', 'setRelease')

    def plan(self):
        return M.plan({self.site['label']: self.site})

    def test_shared_release(self):
        model = self.plan()
        self.assertEqual(model['targets'], ['boom_m9'])
        self.assertEqual([c['call']['caller'] for c in model['callers']], [0, 1])
        self.assertIn('boom_m1_body', model['symbols'])
        self.assertIn('boom_class25', model['symbols'])

    def test_volatile_read(self):
        self.site = site('getVolatile', 'get')
        row, = self.plan()['callers']
        self.assertEqual(row['pcs'], [0, 3, 4, 7, 8, 11])
        self.assertEqual(row['call']['PC'], 8)

    def test_wrong_mode(self):
        self.site['target']['name'] = 'setVolatile'
        with self.assertRaises(ValueError):
            self.plan()

    def test_bad_shape(self):
        self.site['member']['descriptor'] = '(I)V'
        with self.assertRaises(ValueError):
            self.plan()

    def test_missing_caller(self):
        self.site['occurrences'] = []
        with self.assertRaises(ValueError):
            self.plan()

    def test_duplicate_wrapper(self):
        self.site['occurrences'] *= 2
        with self.assertRaises(ValueError):
            self.plan()

    def test_changed_pc(self):
        self.site['occurrences'][1]['PC'] -= 1
        with self.assertRaises(ValueError):
            self.plan()

    def test_wrong_layout(self):
        self.site['layout'] = 'boom_layout35'
        with self.assertRaises(ValueError):
            self.plan()

    def test_different_constant(self):
        self.site['constant'] += 1
        with self.assertRaises(ValueError):
            self.plan()


class Adapter(unittest.TestCase):
    def setUp(self):
        self.site = site('getOpaque', 'getOpaque')
        self.start = 0x10000
        self.code = bytearray()
        self.symbols = {}
        self.edges = [('483b05', self.site['handle']), ('488b0d', 'boom_heap_ptr'),
                      ('e8', 'boom_heap_contains'), ('488d15', self.site['layout']),
                      ('e8', 'boom_object_check'), ('e9', self.site['target']['symbol'])]

    def render(self):
        for index, (opcode, symbol) in enumerate(self.edges):
            if opcode == 'e9':
                self.code.extend(bytes.fromhex('488b4c2420 488b542428 4883c438'))
            self.code.extend(bytes.fromhex(opcode))
            self.symbols.setdefault(symbol, 0x1000 + index * 20)
            delta = self.symbols[symbol] - self.start - len(self.code) - 4
            self.code.extend(struct.pack('<i', delta))

    def verify(self):
        return M._adapter(self.code, self.start, self.symbols, self.site)

    def test_negative_displacement(self):
        self.render()
        self.assertEqual(self.verify()['jump'], self.start + len(self.code) - 5)

    def test_missing_tail_call(self):
        self.render()
        self.code[-5] = 0xe8
        with self.assertRaises(ValueError):
            self.verify()

    def test_argument_vector_lost(self):
        self.render()
        self.code[-10] ^= 8
        with self.assertRaises(ValueError):
            self.verify()

    def test_wrong_address(self):
        self.render()
        for key in self.symbols:
            with self.subTest(symbol=key), self.assertRaises(ValueError):
                M._adapter(self.code, self.start, dict(self.symbols, **{key: self.symbols[key] + 1}), self.site)

    def test_out_of_order_guards(self):
        self.edges[2], self.edges[4] = self.edges[4], self.edges[2]
        self.render()
        with self.assertRaises(ValueError):
            self.verify()

    def test_duplicate_jump(self):
        self.edges.append(self.edges[-1])
        self.render()
        with self.assertRaises(ValueError):
            self.verify()
