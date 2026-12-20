"""Build tiny original class files for the enum MethodHandle discovery path."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
import unittest


spec = spec_from_file_location('enum_targets', Path(__file__).resolve().parents[1] / 'scripts/original-enum-values-source.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


def fixture(cid, name, *, clone_owner=None, clone_name='clone', missing_cast=False, literal=None, wide=False):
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
        names = [literal] if isinstance(literal, str) else literal or []
        for item in reversed(names):
            cp = klass(item)
            code = (b'\x13' + words(cp) if wide else bytes([18, cp])) + b'\x57' + code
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

    def sibling(self, *, wide=False, name='p/Query'):
        host, blob, fact = fixture(0, name, literal='p/Red', wide=wide)
        host.update(id=3, method_ids=[3])
        self.classes.append(host)
        self.blobs.append(blob)
        self.selection['selected_methods']['3'] = dict(fact, class_id=3)
        self.directory.update(original_Class_count=4, original_method_capacity=4)
        item = self.literals['sites'][0]
        raw = M.STATIC.I.Source(blob)
        cp = M.STATIC.I.stream(raw.code(raw.methods[0])['bytes'])
        item['site'].update(caller_class=3, caller_methods=[3], constant=next(iter(cp))['operand']['Constant'],
                            class_sha256=host['origin']['sha256'])
        item.update(original_Class=host['origin'], selected_callers=[3],
                    original_instructions=[dict(UID=3, PCs=[0], Code_SHA256=fact['code_sha256'])])
        self.selection['selected_Class_literals']['literal_1'] = item['site'].copy()
        return item

    def batch(self):
        plan = M.discover(self.site, self.directory, self.selection, self.classes,
                          lambda cls: self.blobs[cls['id']], self.literals, include_siblings=True)
        return [(m['request']['method_id'], m['observed']) for m in plan['methods']]

    def pending(self):
        host, blob, fact = fixture(0, 'p/Properties', literal=['p/Red', 'p/Blue'], wide=True)
        host.update(id=3, method_ids=[3])
        self.classes.append(host)
        self.blobs.append(blob)
        self.selection['selected_methods']['3'] = dict(fact, class_id=3)
        self.directory.update(original_Class_count=4, original_method_capacity=4,
                              rows=[[i, i, 9, 2, None, f'boom_m{i}'] for i in (1, 2)],
                              row_counts=dict(ready=0, pending=2, gap=0))
        raw = M.STATIC.I.Source(blob)
        constants = [op['operand']['Constant'] for op in M.STATIC.I.stream(raw.code(raw.methods[0])['bytes'])
                     if op['opcode'] == 19]
        for cid, cp in enumerate(constants, 1):
            self.selection['selected_Class_literals'][f'literal_{cid}'].update(
                caller_class=3, caller_methods=[3], class_sha256=host['origin']['sha256'], constant=cp)
        raw = M.STATIC.I.Source(self.blobs[0])
        op = next(o for o in M.STATIC.I.stream(raw.code(raw.methods[0])['bytes']) if o['pc'] == 1)
        location = dict(original=dict(UID=0), operation=op, member=raw.member(op['operand']['Constant']))
        return dict(verified=True, next_is_original_Java_Code_gap=True, direct_caller_inferred=False,
                    diagnostic=dict(row=7, DWORDs=[7, 1, 2, 2, 0, 0], canonical_symbol='boom_m2'),
                    target=dict(UID=2, ClassID=2, Class='p/Blue', name='values', descriptor='()[Lp/Blue;',
                                origin=self.classes[2]['origin'], Code_SHA256=self.facts[2]['code_sha256'],
                                already_selected_Code=False),
                    failures=[dict(class_id=3, UID=0, PC=1, depth=2)],
                    class_failure_locations={'3': location})

    def discover_pending(self, stop):
        return M.discover_pending(stop, self.directory, self.selection, self.classes,
                                  lambda cls: self.blobs[cls['id']])

    def test_pending_target_first_with_independent_literal_caller(self):
        plan = self.discover_pending(self.pending())
        self.assertEqual([(m['request']['method_id'], m['observed']) for m in plan['methods']],
                         [(2, True), (1, False)])
        self.assertEqual(plan['literal_host'], 3)
        self.assertEqual([record['original_instructions'][0]['PCs'] for record in plan['literal_sites']],
                         [[0], [4]])
        self.assertFalse(plan['direct_caller_inferred'])
        self.assertFalse(plan['executed'])

    def test_pending_rejects_wrong_target_and_ambiguous_failure(self):
        stop = self.pending()
        self.assertRaises(ValueError, self.discover_pending, dict(stop, direct_caller_inferred=True))
        self.assertRaises(ValueError, self.discover_pending, dict(stop, failures=stop['failures'] * 2))
        self.assertRaises(ValueError, self.discover_pending,
                          dict(stop, diagnostic=dict(stop['diagnostic'], canonical_symbol='boom_m1')))
        self.assertRaises(ValueError, self.discover_pending, dict(stop, target=dict(stop['target'], Code_SHA256='0' * 64)))

    def test_pending_rejects_stale_literal_source(self):
        stop = self.pending()
        self.selection['selected_methods']['3']['code_sha256'] = '0' * 64
        self.assertRaises(ValueError, self.discover_pending, stop)

    def test_pending_rejects_missing_caller_and_swapped_constant(self):
        stop = self.pending()
        a, b = self.selection['selected_Class_literals'].values()
        a['caller_methods'] = []
        self.assertRaises(ValueError, self.discover_pending, stop)
        a.update(caller_methods=[3], constant=b['constant'])
        self.assertRaises(ValueError, self.discover_pending, stop)

    def test_pending_rejects_ordinary_empty_peer(self):
        stop = self.pending()
        self.directory['rows'][0] = [1, 1, 9, 0, None, None]
        self.directory['row_counts'].update(pending=1, gap=1)
        self.assertRaises(ValueError, self.discover_pending, stop)

    def test_pending_rejects_different_handle_location(self):
        stop = self.pending()
        stop['class_failure_locations']['3']['member']['name'] = 'linkToVirtual'
        self.assertRaises(ValueError, self.discover_pending, stop)

    def test_sibling_requires_explicit_batch(self):
        self.sibling()
        self.assertEqual([2], [r['method_id'] for r in self.discover()['compiler_requests']])
        self.assertEqual([(2, True), (1, False)], self.batch())

    def test_wide_constant(self):
        self.sibling(wide=True)
        self.assertEqual([(2, True), (1, False)], self.batch())

    def test_other_package(self):
        self.sibling(name='other/Query')
        self.assertEqual([(2, True)], self.batch())

    def test_other_archive(self):
        self.sibling()['original_Class']['source_id'] = 'other'
        self.assertEqual([(2, True)], self.batch())

    def test_sibling_stale_pc(self):
        self.sibling()['original_instructions'][0]['PCs'] = [1]
        with self.assertRaises(ValueError):
            self.batch()

    def test_sibling_different_class_bytes(self):
        self.sibling()
        self.blobs[3] += b'0'
        with self.assertRaises(ValueError):
            self.batch()

    def test_sibling_stale_selection(self):
        self.sibling()
        self.selection['selected_methods']['3']['code_sha256'] = '0' * 64
        with self.assertRaises(ValueError):
            self.batch()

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
