"""Source and entry routing for the Object[] signature-polymorphic adapters."""
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import original_entry_auto_batch as auto
from original_entry_next_batch import run

M = auto.M._load('original-entry-array-access')


class ArrayClass(unittest.TestCase):
    def setUp(self):
        self.fields = [dict(name='AA', descriptor=M.HANDLE, access=26),
                       dict(name='array', descriptor=M.ARRAY, access=18)]
        self.methods = [dict(name='<clinit>', descriptor='()V', access=8),
                        dict(name='get', descriptor='(I)' + M.OBJECT, access=17),
                        dict(name='lazySet', descriptor='(I' + M.OBJECT + ')V', access=17)]
        self.code_bytes = {'<clinit>': bytes.fromhex('1201 b80002 b30003 b1'),
                           'get': bytes.fromhex('b20003 2a b40004 1b b60005 b0'),
                           'lazySet': bytes.fromhex('b20003 2a b40004 1b 2c b60006 b1')}
        self.constants = {
            1: M.ARRAY,
            2: dict(owner='java/lang/invoke/MethodHandles', name='arrayElementVarHandle',
                    descriptor='(Ljava/lang/Class;)' + M.HANDLE, interface=False),
            3: dict(owner=M.HOST, name='AA', descriptor=M.HANDLE),
            4: dict(owner=M.HOST, name='array', descriptor=M.ARRAY),
            5: dict(owner=M.HOLDER, name='getVolatile', descriptor='(' + M.ARRAY + 'I)' + M.OBJECT, interface=False),
            6: dict(owner=M.HOLDER, name='setRelease', descriptor='(' + M.ARRAY + 'I' + M.OBJECT + ')V', interface=False)}

    def class_name(self, cp):
        return self.constants[cp]

    def member(self, cp):
        return self.constants[cp]

    def code(self, method):
        return dict(bytes=self.code_bytes[method['name']], handlers=[])

    def wrapper(self, name='get'):
        slot, field = M._initializer(self)
        self.assertEqual(slot, 0)
        return M._wrapper(self, name, M.WRAPPERS[name], field)

    def test_volatile_read(self):
        self.assertEqual(self.wrapper()[1:], (8, 5, self.member(5)))

    def test_release_write(self):
        self.assertEqual(self.wrapper('lazySet')[1:], (9, 6, self.member(6)))

    def test_other_class_literal(self):
        self.constants[1] = '[I'
        with self.assertRaises(ValueError):
            self.wrapper()

    def test_other_factory(self):
        self.constants[2]['name'] = 'byteArrayViewVarHandle'
        with self.assertRaises(ValueError):
            self.wrapper()

    def test_mutable_handle(self):
        self.fields[0]['access'] = 10
        with self.assertRaises(ValueError):
            self.wrapper()

    def test_other_access_mode(self):
        self.constants[5]['name'] = 'get'
        with self.assertRaises(ValueError):
            self.wrapper()

    def test_other_receiver(self):
        self.constants[4]['owner'] = 'other'
        with self.assertRaises(ValueError):
            self.wrapper()

    def test_wrong_index(self):
        self.code_bytes['get'] = self.code_bytes['get'].replace(b'\x1b', b'\x1c')
        with self.assertRaises(ValueError):
            self.wrapper()

    def test_untrusted_domain(self):
        cls = dict(name=M.HOST, origin=dict(loader='bootstrap', source_id='other'))
        with self.assertRaises(ValueError):
            M._jdk([cls], M.HOST)


class ArrayEntry(unittest.TestCase):
    def setUp(self):
        self.failure = dict(class_id=9, kind=0xb001, depth=2, UID=11, PC=9)
        self.runs = {tag: run(tag, 0xb001, 54, [self.failure]) for tag in 'abc'}
        self.sources = SimpleNamespace(classes=[dict(name=M.HOST)])
        self.owner = dict(role='remaining-original-diagnostics')
        self.label = 'boom_batch_call_0_6_182'
        uses = [dict(caller=dict(uid=uid), PC=9) for uid in (11, 12)]
        self.sites = {self.label: dict(host=0, constant=6, occurrences=uses)}
        self.text = ('boom_diagnostic_row54 DWORD 54,3,0,12,6,182\n'
                     ' QWORD OFFSET boom_diagnostic_label54,OFFSET boom_diagnostic_source54,0\n'
                     f'PUBLIC {self.label}\n{self.label} PROC\n lea rdx,boom_diagnostic_row54\n'
                     f' lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\n{self.label} ENDP\n')

    def prepare(self):
        with patch.object(auto.M, '_load', return_value=M), patch.object(M, '_contracts', return_value=self.sites):
            return auto.M.prepare(self.sources, {}, self.runs, self.owner, self.text, None)

    def test_shared_release_origin(self):
        result = self.prepare()
        self.assertEqual(result['stop']['site'], self.failure)
        self.assertEqual(result['stop']['diagnostic']['DWORDs'][3], 12)
        self.assertFalse(result['stop']['implementation_observed'])
        self.assertFalse(result['request']['linked'])

    def test_different_pc(self):
        self.runs['b']['observation']['class_failures']['rows'][0]['PC'] = 8
        with self.assertRaises(ValueError):
            self.prepare()

    def test_unrelated_origin(self):
        self.text = self.text.replace(',12,6,', ',99,6,')
        with self.assertRaises(ValueError):
            self.prepare()

    def test_wrong_constant(self):
        self.text = self.text.replace(',12,6,', ',12,5,')
        with self.assertRaises(ValueError):
            self.prepare()

    def test_missing_stub(self):
        self.text = self.text.replace('lea rdx', 'lea rcx')
        with self.assertRaises(ValueError):
            self.prepare()

    def test_wrong_owner(self):
        self.owner['role'] = 'other'
        with self.assertRaises(ValueError):
            self.prepare()

    def test_duplicate_execution(self):
        self.runs['b'] = self.runs['a']
        with self.assertRaises(ValueError):
            self.prepare()

    def test_ambiguous_cause(self):
        self.runs = {tag: run(tag, 0xb001, 54, [self.failure, dict(self.failure, class_id=14)]) for tag in 'abc'}
        with self.assertRaises(ValueError):
            self.prepare()
