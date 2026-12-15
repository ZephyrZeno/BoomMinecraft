"""Check JNA Pointer constructor admission against a batch with extra virtual targets."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
from struct import pack
from types import SimpleNamespace
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    'structure_ctor', Path(__file__).resolve().parents[1] / 'scripts/jna-structure-constructor-linked.py')
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)
batch_spec = importlib.util.spec_from_file_location(
    'pointer_batch', Path(__file__).resolve().parents[1] / 'scripts/jna-pointer-constructor-batch.py')
B = importlib.util.module_from_spec(batch_spec)
batch_spec.loader.exec_module(B)


def class_bytes(name, base, constructor=None, *, read=False, read_owner=2, hidden=False):
    """Minimal class files with the same two-byte operand indices as the test method."""
    def text(value):
        data = value.encode('ascii')
        return pack('>BH', 1, len(data)) + data

    pool = [text(name), pack('>BH', 7, 1), text(base), pack('>BH', 7, 3),
            text('<init>'), text(C.SIGNATURE), text('read'), text('()V'), text('Code'),
            pack('>BHH', 12, 5, 6), pack('>BHH', 12, 7, 8)]
    pool.extend([text('padding')] * (257 - len(pool)))
    pool.append(pack('>BHH', 10, 4, 10))
    pool.extend([text('padding')] * (514 - len(pool)))
    pool.append(pack('>BHH', 10, read_owner, 11))

    def method(index, code, access):
        body = pack('>HHI', 2, 2, len(code)) + code + bytes(4)
        return pack('>HHHHHI', access, index, index + 1, 1, 9, len(body)) + body

    methods = []
    if constructor:
        methods.append(method(5, constructor, 1))
    if read:
        methods.append(method(7, b'\xb1', 2 if hidden else 1))
    return (pack('>IHHH', 0xcafebabe, 0, 52, len(pool) + 1) + b''.join(pool)
            + pack('>6H', 1, 2, 4, 0, 0, len(methods)) + b''.join(methods) + bytes(2))


class StructureConstructor(unittest.TestCase):
    def setUp(self):
        code = bytes.fromhex('2a2bb701022ab60203b1')
        digest = sha256(code).hexdigest()
        common = dict(UID=33, name='<init>', descriptor=C.SIGNATURE, Code_SHA256=digest)
        self.root = dict(common, ClassID=7, Class='Child', origin=dict(sha256='child'),
                         Code_length=10, already_selected_Code=False)
        self.method = dict(common, Class=7, access=1, Class_SHA256='child', Code_hex=code.hex(),
                           original_handlers=[], emitted_PCs=[0, 1, 2, 5, 6, 9])
        self.parent = dict(caller=33, PC=2, opcode=183, constant=258, target=11, defining_class=1, kind='selected',
                           member=dict(owner=C.STRUCTURE, name='<init>', descriptor=C.SIGNATURE, interface=False))
        self.read = dict(caller=33, PC=6, opcode=182, constant=515, kind='inherited-or-special-resolution',
                         member=dict(owner='Child', name='read', descriptor='()V', interface=False))
        self.request = dict(verified=True, direct_method_ids=[33], deferred_UIDs=[],
                            original_method_roots=[dict(UID=45), self.root],
                            calls=[dict(caller=45), self.parent, self.read])
        self.replay = dict(verified=True, original_methods=[dict(UID=45), self.method], failed_methods=[])
        selected = {'11': dict(class_id=1, name='<init>', descriptor=C.SIGNATURE, source_sha256='base'),
                    '12': dict(class_id=1, name='read', descriptor='()V', source_sha256='base', code_sha256='read')}
        self.table = dict(id=5, diagnostic=None, resolved_method=12, interface=False,
                          array_target=None, array_error=1,
                          rows=[dict(receiver=7, error=0, target=12), dict(receiver=9, error=0, target=45)])
        self.prev = dict(selected_methods=deepcopy(selected), selected_dispatch_sites={},
                         selected_dispatch_tables={'5': deepcopy(self.table)})
        selected['33'] = dict(class_id=7, name='<init>', descriptor=C.SIGNATURE,
                              source_sha256='child', code_sha256=digest)
        label = 'boom_batch_call_7_515_182'
        site = dict(label=label, caller_methods=[33], caller_class=7, class_sha256='child', opcode=182,
                    dispatch=dict(interface=False, symbolic_owner=7, receiver_constraint=7),
                    table=5, diagnostic=None, resolved_method=12)
        self.selection = dict(selected_methods=selected, selected_dispatch_sites={label: site},
                              selected_dispatch_tables={'5': self.table}, dispatch_rows_pruned=False)
        self.directory = dict(records=[dict(owner=7, method=33, available=True, target_emitted=True,
                                            descriptor=C.SIGNATURE, source_sha256='child', code_sha256=digest,
                                            parameters=[dict(kind=8, type_id=2)])])
        self.update = dict(verified=True, all_old_Java_and_initialization_PROCs_preserved=True,
                           covered_UIDs=[33], added_ready_indices=[0], pending_method_UIDs=[])
        self.update['linked'] = C.CTOR.FAMILY.plan(self.directory, self.update, selected, [33])
        self.qualified = dict(caller=33, PC=6, end_PC=9, label=label, table=5,
                              inherited=dict(method=12, owner=1, Code_SHA256='read', selected=True))
        text = C.PATH.EXPANDED.T.D.table_source(self.table)
        retained = dict(table_id=5, original_table=deepcopy(self.table), extension_rows=[],
                        canonical_section_alignment_and_export_prefix='',
                        complete_runtime_table_Source_SHA256=sha256(text.encode()).hexdigest())
        self.dispatch = dict(verified=True, qualified=[self.qualified],
                             projection=dict(verified=True, retained_tables=[retained], receiver_pruning=False))

    def plan(self, **kwargs):
        return C.plan(self.request, self.replay, self.prev, self.selection,
                      self.directory, self.update, self.dispatch, **kwargs)

    def reject(self, row, **changes):
        for key, value in changes.items():
            saved = row[key]
            with self.subTest(field=key):
                row[key] = value
                with self.assertRaises(ValueError):
                    self.plan()
                row[key] = saved

    def select_union(self, *, base=C.UNION, middle=C.STRUCTURE, shadow=None, read_owner=2, hidden=False):
        code = bytes.fromhex(self.method['Code_hex'])
        parent_code = bytes.fromhex('2a2bb70102b1')
        files = {7: class_bytes('Child', base, code, read=shadow == 7, read_owner=read_owner),
                 2: class_bytes(C.UNION, middle, parent_code, read=shadow == 2),
                 1: class_bytes(C.STRUCTURE, 'java/lang/Object', read=True, hidden=hidden)}
        digests = {cid: sha256(data).hexdigest() for cid, data in files.items()}
        self.parent['member']['owner'] = C.UNION
        self.parent['defining_class'] = 2
        self.method['Class_SHA256'] = self.root['origin']['sha256'] = digests[7]
        self.selection['selected_methods']['33']['source_sha256'] = digests[7]
        self.selection['selected_dispatch_sites'][self.qualified['label']]['class_sha256'] = digests[7]
        for state in (self.prev, self.selection):
            selected = state['selected_methods']
            selected['11'].update(class_id=2, source_sha256=digests[2], code_sha256=sha256(parent_code).hexdigest())
            selected['12'].update(source_sha256=digests[1], code_sha256=sha256(b'\xb1').hexdigest())
        self.qualified['inherited']['Code_SHA256'] = selected['12']['code_sha256']
        self.directory['records'][0]['source_sha256'] = digests[7]
        self.update['linked'] = C.CTOR.FAMILY.plan(self.directory, self.update, selected, [33])
        return files

    def test_union_constructor_and_inherited_structure_read(self):
        model = self.plan(class_files=self.select_union())
        self.assertEqual((model['target'], model['inherited']), (11, 12))
        self.assertEqual(model['path']['tables']['5'], self.table)

    def test_union_requires_three_original_files(self):
        files = self.select_union()
        for bad in (None, {1: files[1], 7: files[7]}, {**files, 2: files[7]}):
            with self.assertRaises(ValueError):
                self.plan(class_files=bad)

    def test_union_rejects_broken_superclass_chain(self):
        for changes in (dict(base=C.STRUCTURE), dict(middle='Other')):
            files = self.select_union(**changes)
            with self.assertRaisesRegex(ValueError, 'superclass chain'):
                self.plan(class_files=files)

    def test_union_rejects_shadowed_read(self):
        for cid in (2, 7):
            files = self.select_union(shadow=cid)
            with self.assertRaisesRegex(ValueError, 'Shadowed'):
                self.plan(class_files=files)

    def test_union_rejects_wrong_read_reference(self):
        files = self.select_union(read_owner=4)
        with self.assertRaisesRegex(ValueError, 'method reference'):
            self.plan(class_files=files)

    def test_union_rejects_private_read(self):
        files = self.select_union(hidden=True)
        with self.assertRaisesRegex(ValueError, 'instance method'):
            self.plan(class_files=files)

    def test_union_rejects_stale_parent_code(self):
        files = self.select_union()
        for state in (self.prev, self.selection):
            state['selected_methods']['11']['code_sha256'] = 'stale'
        with self.assertRaisesRegex(ValueError, 'method Code'):
            self.plan(class_files=files)

    def test_only_direct_constructor_selected(self):
        model = self.plan()
        self.assertEqual(model['call'], dict(caller=33, PC=2, end_PC=5, label='boom_m11'))
        self.assertEqual(model['inherited'], 12)
        self.assertEqual(model['path']['tables']['5'], self.table)
        self.assertTrue({'boom_m45', 'boom_m11_body', 'boom_m12_body', 'boom_t2'} <= set(model['symbols']))

    def test_wrong_parent(self):
        self.reject(self.parent, PC=1, opcode=182, constant=2, kind='pending', defining_class=9)
        self.reject(self.parent['member'], owner='Other', descriptor='()V', interface=True)

    def test_wrong_read(self):
        self.reject(self.read, caller=45, opcode=183, PC=5, constant=3)
        self.reject(self.read['member'], owner=C.STRUCTURE, name='write', descriptor='(I)V')

    def test_bad_method(self):
        self.reject(self.method, Code_hex='2a2ab701022ab60203b1', Code_SHA256='bad', Class_SHA256='bad',
                    access=8, original_handlers=[1], emitted_PCs=[0, 1, 2, 6, 9])

    def test_batch_ambiguity(self):
        self.reject(self.request, direct_method_ids=[33, 45], deferred_UIDs=[45],
                    original_method_roots=[self.root, self.root])
        self.reject(self.replay, original_methods=[self.method, self.method], failed_methods=[45])

    def test_directory_still_pending(self):
        self.reject(self.update, pending_method_UIDs=[33], covered_UIDs=[], added_ready_indices=[])

    def test_refuse_pruning(self):
        self.reject(self.dispatch['projection'], receiver_pruning=True, retained_tables=[])
        self.reject(self.table, rows=self.table['rows'][:1])

    def test_reject_shadowed_read(self):
        self.reject(self.qualified['inherited'], selected=False, owner=2, method=45, Code_SHA256='other')
        self.reject(self.qualified, label='other', PC=2, end_PC=10)

    def test_reject_changed_parent_selection(self):
        self.reject(self.selection['selected_methods']['11'], class_id=9, name='read', source_sha256='other')

    def test_both_paths_verified_without_execution_claim(self):
        model = self.plan()
        image, materialized = type('Image', (), {'frames': [(8, 9, 1)]})(), {}
        with (patch.object(C.CTOR, 'verify', return_value={'verified': True}) as ctor,
              patch.object(C.PATH, 'verify', return_value={'calls': [6]}) as path,
              patch.object(C.CTOR.FAMILY.ENTRIES, 'instance_entry', return_value='jump') as entry):
            proof = C.verify(image, {}, materialized, model)
            ctor.assert_called_once_with(image, {}, materialized, model)
            path.assert_called_once_with(image, {}, model['path'], materialized)
            entry.assert_called_once_with(image, {}, 12, 0, {8})
            self.assertFalse(proof['executed'])
            entry.return_value = 'pending'
            with self.assertRaises(ValueError):
                C.verify(image, {}, materialized, model)


class PointerBatch(unittest.TestCase):
    def setUp(self):
        self.classes, self.raw, self.selected = {}, {}, {}
        self.pending = dict(verified=True, diagnostic_only=True, rows=[])
        self.table = dict(id=5, resolved_method=12, interface=False, rows=[])
        self.selection = dict(selected_methods=self.selected, selected_dispatch_tables={'5': self.table},
                              selected_dispatch_sites={}, dispatch_rows_pruned=False)
        self.add(1, 12, C.STRUCTURE, 'java/lang/Object', None, read=True)
        self.add(2, 11, C.UNION, C.STRUCTURE, bytes.fromhex('2a2bb70102b1'))
        self.add(3, 70, 'First', C.UNION, bytes.fromhex('2a2bb701022ab60203b1'))
        target = self.add(4, 71, 'Observed', C.UNION, bytes.fromhex('2a2bb701022ab60203b1'))
        self.stop = dict(verified=True, next_is_original_Java_Code_gap=True, actual_build='server', actual_PE='pe',
                         target=target, diagnostic=dict(canonical_symbol='boom_m71'), actual_observation='run',
                         constructor_candidate=dict(from_retained_class_context=True, pending=self.pending['rows'][1]))
        self.observed = dict(verified=True, deferred_UIDs=[], direct_method_ids=[71], dispatch_rows_pruned=False,
                             actual_build='server', actual_PE='pe', entry='run', virtual_sites=[self.site(71)])

    def lookup(self, loader, name):
        return next(row for row in self.classes.values() if row['name'] == name and row['origin']['loader'] == loader)

    def add(self, cid, uid, name, base, code, **options):
        data = class_bytes(name, base, code, **options)
        raw = C.CLASSFILE.Source(data)
        origin = dict(loader='vanilla-application', sha256=sha256(data).hexdigest())
        ids = [uid + i for i in range(len(raw.methods))]
        cls = dict(id=cid, name=name, access=raw.access, method_ids=ids, origin=origin)
        self.classes[cid] = cls
        self.raw[cid] = raw
        item, _, _ = B.B._method(self.sources(), cls, 0, self.selected)
        if cid <= 2:
            self.selected[str(uid)] = dict(class_id=cid, name=item['name'], descriptor=item['descriptor'],
                                           code_sha256=item['Code_SHA256'], source_sha256=origin['sha256'])
        else:
            self.pending['rows'].append(dict(Class=cid, UID=uid, symbol=f'boom_m{uid}', descriptor=C.SIGNATURE,
                                              Java_implementation_supplied=False, original_Class_SHA256=origin['sha256'],
                                              original_Code_SHA256=item['Code_SHA256']))
            self.table['rows'].append(dict(receiver=cid, target=12, error=0))
        return item

    def sources(self):
        return SimpleNamespace(classes=self.classes, lookup=self.lookup, raw=lambda cls: self.raw[cls['id']])

    def site(self, uid):
        return dict(caller=uid, PC=6, table=5, table_selected=True, site_selected=False, site=f'site{uid}',
                    inherited=dict(resolved_method=12, resolved_owner=1))

    def prepare(self, *, wrong_owner=False):
        def layer(sources, selection, cache, roots, interfaces, inherited):
            sites = [dict(self.site(r['UID']), groups={12: [3, 4], 55: [6]}) for r in roots]
            if wrong_owner:
                sites[-1]['inherited']['resolved_owner'] = 2
            other = dict(name='read', descriptor='()V', already_selected_Code=False)
            return sites, {12: (dict(other, already_selected_Code=True), None), 55: (other, None)}

        with (patch.object(B.Q.V.I, '_cache', return_value={}),
              patch.object(B.Q, '_dispatch_layer', side_effect=layer)):
            return B.prepare(self.sources(), self.selection, self.stop, self.pending, self.observed)

    def test_batch_preserves_observed_first_and_retains_override(self):
        result = self.prepare()
        self.assertEqual([r['method_id'] for r in result['compiler_requests']], [71, 70])
        self.assertEqual(result['additional_constructor_ids'], [70])
        self.assertEqual([r['status'] for r in result['dispatch_sources']], ['selected', 'retained'] * 2)
        self.assertFalse(result['dispatch_rows_pruned'] or result['execution_inferred'] or result['linked'])

    def test_exclude_nonmatching_methods_and_pool_operands(self):
        self.add(5, 80, 'MissingRead', C.UNION, bytes.fromhex('2a2bb70102b1'))
        self.add(6, 81, 'WrongOwner', C.UNION, bytes.fromhex('2a2bb701022ab60203b1'), read_owner=4)
        self.add(7, 82, 'Override', C.UNION, bytes.fromhex('2a2bb701022ab60203b1'), read=True)
        self.assertEqual(self.prepare()['skipped_constructors'], {i: 'different-body' for i in (80, 81, 82)})

    def test_exclude_existing_call_site(self):
        self.selection['selected_dispatch_sites']['boom_batch_call_3_515_182'] = {}
        self.assertEqual(self.prepare()['skipped_constructors'], {70: 'existing-site'})

    def test_exclude_receiver_with_an_error(self):
        self.table['rows'][0]['error'] = 1
        self.assertEqual(self.prepare()['direct_method_ids'], [71])

    def test_reject_missing_observed_constructor(self):
        self.selected.pop('11')
        with self.assertRaisesRegex(ValueError, 'does not belong'):
            self.prepare()

    def test_reject_stale_constructor_digest(self):
        self.pending['rows'][0]['original_Code_SHA256'] = 'stale'
        with self.assertRaisesRegex(ValueError, 'identity changed'):
            self.prepare()

    def test_reject_duplicate_pending_entry(self):
        self.pending['rows'].append(self.pending['rows'][0])
        with self.assertRaisesRegex(ValueError, 'duplicate pending'):
            self.prepare()

    def test_reject_duplicate_receiver(self):
        self.table['rows'].append(self.table['rows'][0])
        with self.assertRaisesRegex(ValueError, 'Duplicate receiver'):
            self.prepare()

    def test_reject_different_inherited_method_owner(self):
        with self.assertRaisesRegex(ValueError, 'same read'):
            self.prepare(wrong_owner=True)

    def test_reject_different_observation(self):
        self.observed['actual_PE'] = 'other'
        with self.assertRaisesRegex(ValueError, 'Different startup'):
            self.prepare()


if __name__ == '__main__':
    unittest.main()
