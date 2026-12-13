"""Static reference CAS takes a handle, a null constant and a typed replacement."""
import hashlib
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch


path = Path(__file__).resolve().parents[1] / 'scripts/varhandle-static-reference-cas-source.py'
spec = importlib.util.spec_from_file_location('static_cas_tests', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


def method(owner, name, descriptor):
    return dict(owner=owner, name=name, descriptor=descriptor, interface=False)


class StaticSite(unittest.TestCase):
    def setUp(self):
        host = 'sample/Host'
        handle = dict(owner=host, name='HANDLE', descriptor='L' + M.HANDLE + ';')
        self.refs = {
            1: handle,
            3: method('sample/Factory', 'make', '(Ljava/lang/String;)Lsample/Value;'),
            4: method(M.HANDLE, 'compareAndSet', '(Ljava/lang/Void;Lsample/Value;)Z'),
            5: method('java/lang/invoke/MethodHandles', 'lookup', '()L' + M.LOOKUP + ';'),
            9: method(M.LOOKUP, 'findStaticVarHandle',
                      '(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)L' + M.HANDLE + ';'),
        }
        tables = [
            (host, [('run', '()Z', 9, 'b20001 01 1202 b80003 b60004 ac'),
                    ('<clinit>', '()V', 8, 'b80005 1206 1207 1208 b60009 b30001 b1')]),
            (M.HANDLE, [('compareAndSet', '([Ljava/lang/Object;)Z', 0x191, None)]),
            (M.STATIC, [('compareAndSet', M.CALLBACK, 8, '03 ac')]),
        ]
        classes, raws, selected = [], [], {}
        self.bodies = {}
        uid = 0
        for index, (name, methods) in enumerate(tables):
            origin = dict(loader='bootstrap', source_id='jdk:java.base', sha256='a' * 64)
            cls = dict(id=index, name=name, origin=origin, access=1, method_ids=[])
            classes.append(cls)
            raw = SimpleNamespace(name=name, access=1, methods=[], code=lambda m: self.bodies[m['uid']])
            raws.append(raw)
            for meth, desc, flags, code in methods:
                cls['method_ids'].append(uid)
                raw.methods.append(dict(name=meth, access=flags, descriptor=desc, uid=uid))
                body = bytes.fromhex(code) if code else None
                self.bodies[uid] = dict(bytes=body, handlers=[]) if body else None
                if body:
                    selected[str(uid)] = dict(class_id=index, name=meth, descriptor=desc,
                                              code_sha256=hashlib.sha256(body).hexdigest(), source_sha256=origin['sha256'])
                uid += 1
        self.raw = raws[0]
        self.raw.member = self.refs.__getitem__
        self.raw.cp = {2: (8, 42), 7: (8, 15)}
        self.raw.class_name = {6: host, 8: 'sample/Value'}.__getitem__
        self.raw.text = {15: 'value'}.__getitem__
        self.raw.fields = [dict(handle, access=0x1a, constant_value=None),
                           dict(name='value', descriptor='Lsample/Value;', access=0x4a, constant_value=None)]
        names = {cls['name']: cls for cls in classes}
        self.sources = SimpleNamespace(classes=classes, raw=lambda cls: raws[cls['id']],
                                       lookup=lambda loader, name: names[name])
        self.selection = dict(selected_methods=selected, selected_function_sha256={
            'boom_m3': 'b' * 64, 'boom_m3_body': 'c' * 64})
        root, _, code = M.CALL._method(self.sources, classes[0], 0, selected)
        op = next(op for op in M.IR.stream(code['bytes']) if op['pc'] == 9)
        self.stop = dict(verified=True, original_Context=dict(UID=0, PC=9),
                         caller=dict(original=root, operation=op, member=dict(self.refs[4])),
                         diagnostic=dict(row=5, DWORDs=[5, 3, 0, 0, 4, 182], canonical_symbol='boom_batch_call_0_4_182'))

    def project(self):
        return M.qualify(self.sources, self.selection, self.stop)

    def test_static_arity_and_target(self):
        result = self.project()
        self.assertEqual((result['argv_slots'], result['instance_coordinates']), (3, 0))
        self.assertEqual(result['destination'], 'boom_m3')
        self.assertEqual(result['target']['name'], 'value')
        self.assertFalse(result['linked'] or result['executed'])

    def test_reject_instance_lookup(self):
        self.refs[9]['name'] = 'findVarHandle'
        with self.assertRaises(ValueError):
            self.project()

    def test_reject_wrong_replacement_type(self):
        self.refs[3]['descriptor'] = '(Ljava/lang/String;)Ljava/lang/Object;'
        with self.assertRaises(ValueError):
            self.project()

    def test_reject_nonvolatile_or_nonstatic_target(self):
        for flags in (0x0a, 0x42):
            with patch.dict(self.raw.fields[1], access=flags), self.assertRaises(ValueError):
                self.project()

    def test_reject_nonnull_expected_value(self):
        body = bytearray(self.bodies[0]['bytes'])
        body[3] = 42
        with self.assertRaises(ValueError):
            M._block(dict(bytes=bytes(body), handlers=[]), 9, [178, 1, 18, 184, 182])

    def test_reject_entry_into_middle(self):
        with self.assertRaises(ValueError):
            M._block(dict(bytes=bytes.fromhex('a70006 b20001 01 1202 b80003 b60004 ac'), handlers=[]),
                     12, [178, 1, 18, 184, 182])
        self.bodies[1]['handlers'] = [dict(target=3)]
        with self.assertRaises(ValueError):
            self.project()

    def test_reject_mismatched_diagnostic(self):
        self.stop['diagnostic']['DWORDs'][4] = 3
        with self.assertRaises(ValueError):
            self.project()

    def test_require_selected_callback_and_body(self):
        for key in ('selected_methods', 'selected_function_sha256'):
            with patch.dict(self.selection[key], dict(self.selection[key]), clear=True), self.assertRaises(ValueError):
                self.selection[key].pop('3' if key == 'selected_methods' else 'boom_m3_body')
                self.project()


if __name__ == '__main__':
    unittest.main()
