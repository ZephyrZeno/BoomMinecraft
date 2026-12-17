"""Build tiny original class files for the enum MethodHandle discovery path."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
import unittest


spec = spec_from_file_location('enum_targets', Path(__file__).resolve().parents[1] / 'scripts/original-enum-values-source.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


def fixture(cid, name, *, clone_owner=None, clone_name='clone', missing_cast=False):
    pool = []

    def add(tag, data):
        pool.append(bytes([tag]) + data)
        return len(pool)

    def words(*values):
        return struct.pack('>' + 'H' * len(values), *values)

    def text(value):
        return add(1, words(len(value)) + value.encode('ascii'))

    def klass(value):
        return add(7, words(text(value)))

    def member(tag, owner, method, descriptor):
        pair = add(12, words(text(method), text(descriptor)))
        return add(tag, words(owner, pair))

    parent = 'java/lang/Enum' if cid else 'java/lang/Object'
    flags = 0x4031 if cid else 33
    own, base = klass(name), klass(parent)
    fields = words(0)
    if cid:
        array = '[L' + name + ';'
        label, descriptor = 'values', '()' + array
        fields = words(1, 0x101a, text('$VALUES'), text(array), 0)
        field = member(9, own, '$VALUES', array)
        invoke = member(10, klass(clone_owner or array), clone_name, '()Ljava/lang/Object;')
        code = b'\xb2' + words(field) + b'\xb6' + words(invoke)
        if not missing_cast:
            code += b'\xc0' + words(klass(array))
    else:
        label, descriptor = 'call', '(Ljava/lang/invoke/MemberName;)Ljava/lang/Object;'
        call = member(10, klass('java/lang/invoke/MethodHandle'), 'linkToStatic', descriptor)
        code = b'\x2a\xb8' + words(call)
    code += b'\xb0'
    body = words(1, 1, 0, len(code)) + code + words(0, 0)
    method = words(1, 9, text(label), text(descriptor), 1, text('Code'), 0, len(body)) + body
    data = bytes.fromhex('cafebabe00000041') + words(len(pool) + 1) + b''.join(pool)
    data += words(flags, own, base, 0) + fields + method + words(0)
    origin = dict(loader='vanilla-application', source_id='test', java_class_major=65, sha256=sha256(data).hexdigest())
    cls = dict(id=cid, origin=origin, access=flags, name=name, superclass=parent, interfaces=[], method_ids=[cid])
    fact = dict(class_id=cid, name=label, descriptor=descriptor, source_sha256=origin['sha256'],
                code_sha256=sha256(code).hexdigest())
    return cls, data, fact


class EnumTargets(unittest.TestCase):
    def setUp(self):
        self.classes, self.blobs, self.facts = map(list, zip(*(fixture(i, n) for i, n in
                                                       enumerate(('p/Caller', 'p/Red', 'p/Blue')))))
        self.directory = dict(schema='mhn_raw_Java_call_target_source_v1', ABI=1, pool_bytes=128,
                              row_bytes=32, source_epoch=1, namespace_token=2, original_method_capacity=3,
                              original_Class_count=3, rows=[[i, i, 9, 0, None, None] for i in (1, 2)],
                              row_counts=dict(ready=0, pending=0, gap=2))
        self.site = dict(caller_UID=0, PC=1, target_UID=2, target_Class=2, raw_argument_count=1, user_argument_count=0)
        self.literals = dict(verified=True, sites=[])
        self.selection = dict(selected_methods={'0': self.facts[0]}, selected_classes=[],
                              dispatch_rows_pruned=False, selected_Class_literals={})
        for cid in (1, 2):
            enum, host = self.classes[cid], self.classes[0]['origin']
            literal = dict(caller_class=0, caller_methods=[0], class_sha256=host['sha256'], type_id=cid,
                           diagnostic=None, label=f'literal_{cid}')
            self.selection['selected_Class_literals'][literal['label']] = literal.copy()
            self.literals['sites'].append(dict(site=literal, literal_name=enum['name'],
                                              original_Class=host, selected_callers=[0]))
            field = dict(index=0, name='$VALUES', access=0x101a, descriptor='[L' + enum['name'] + ';',
                         reference=True, declared_storage_bytes=8)
            self.selection['selected_classes'].append(dict(class_id=cid, name=enum['name'], fields=[field],
                                                          source_sha256=enum['origin']['sha256'], diagnostic=None))

    def discover(self):
        return M.discover(self.site, self.directory, self.selection, self.classes,
                          lambda cls: self.blobs[cls['id']], self.literals)

    def test_observed_first_and_peer_only_once(self):
        self.literals['sites'].append(self.literals['sites'][0])
        plan = self.discover()
        self.assertEqual([2, 1], [r['method_id'] for r in plan['compiler_requests']])
        self.assertEqual([True, False], [r['observed'] for r in plan['methods']])
        self.assertFalse(plan['executed'])

    def test_skip_already_selected_peer(self):
        self.selection['selected_methods']['1'] = self.facts[1]
        self.assertEqual([2], [r['method_id'] for r in self.discover()['compiler_requests']])

    def test_missing_observed_literal(self):
        self.literals['sites'].pop()
        with self.assertRaises(ValueError):
            self.discover()

    def test_unbound_literal(self):
        self.literals['sites'][0]['site']['label'] = 'unknown'
        with self.assertRaises(ValueError):
            self.discover()

    def test_wrong_storage(self):
        self.selection['selected_classes'][0]['fields'][0]['index'] = 4
        with self.assertRaises(ValueError):
            self.discover()

    def test_invalid_clone_or_cast(self):
        for options in (dict(clone_owner='[Lp/Red;'), dict(clone_name='replace'), dict(missing_cast=True)):
            self.classes[2], self.blobs[2], fact = fixture(2, 'p/Blue', **options)
            self.selection['selected_classes'][1]['source_sha256'] = fact['source_sha256']
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.discover()

    def test_wrong_method_handle_pc(self):
        self.site['PC'] = 0
        with self.assertRaises(ValueError):
            self.discover()

    def test_peer_bytecode_changed(self):
        self.blobs[1] += b'\0'
        with self.assertRaises(ValueError):
            self.discover()


if __name__ == '__main__':
    unittest.main()
