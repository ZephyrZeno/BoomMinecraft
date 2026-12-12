"""Admission, inverse and field layout tests without local game files."""
import copy
import importlib.util
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location('test_lookup_'+name, ROOT/'scripts'/(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


K = load('lookup-named-class-source')
D = load('lookup-named-class-loading-source')
R = load('named-generated-class-runtime-source')
H = load('hidden-class-template-capacity-source')
N = D.L.N
observer_spec = importlib.util.spec_from_file_location('lookup_entry', Path(__file__).with_name('lookup_named_class_entry.py'))
A = importlib.util.module_from_spec(observer_spec)
observer_spec.loader.exec_module(A)


class KernelTests(unittest.TestCase):
    def test_kernel_preserves_legacy_templates_and_only_changes_define0(self):
        for limit in (64, 512):
            source, _ = H.project_kernel(H.original_kernel(), limit)
            out, proof = K.project(K.KERNEL, source)
            self.assertEqual(K.restore(out, proof), source)
            before, after = H.procedures(source), H.procedures(out)
            self.assertEqual(set(after), set(before))
            self.assertEqual([name for name in after if before[name] != after[name]], ['hcd6_define0'])
            body = after['hcd6_define0']
            self.assertLess(body.index(' ja hcd6_bounds'), body.index(' jne hcd6_check_hidden_bytes'))
            call = body.index(' call '+K.ENTRY)
            self.assertEqual(body[:call].count(' call boom_mhn_method_scratch_set'), 2)
            self.assertLess(call, body.index('hcd6_reserve_hidden:'))
            self.assertNotIn('hcd6_success', body[call:body.index('hcd6_reserve_hidden:')])
            with self.assertRaises(ValueError):
                K.project(K.KERNEL, out)
            with self.assertRaises(ValueError):
                K.restore(out.replace(' jne hcd6_reserve_hidden', ' je hcd6_reserve_hidden'), proof)

    def test_service_splice_requires_owned_transaction_and_rejects_drift(self):
        source = """OPTION CASEMAP:NONE
.code
cdb_name_matches PROC PRIVATE FRAME
 cmp eax,46
 jne cdb_n_normalized
 mov eax,47
cdb_n_normalized:
 ret
cdb_name_matches ENDP
cdb_define_transaction PROC PRIVATE FRAME
cdb_t_original_generated_PD:
 cmp DWORD PTR [r12+16],6
 jne cdb_t_PD_ready
cdb_t_PD_ready:
 ret
cdb_define_transaction ENDP
cdb_bind_generated_bootstrap_null PROC PRIVATE FRAME
 cmp DWORD PTR [rsi+16],6
 jne cdbpd_done
 cmp DWORD PTR [rsi+8],0
 jne cdbpd_done
 cmp DWORD PTR [rsi+12],0
 je cdbpd_done
 cmp DWORD PTR [rax+24],0
 jne cdbpd_done
cdbpd_done:
 ret
cdb_bind_generated_bootstrap_null ENDP
END
"""
        out, proof = K.project(K.SERVICE, source)
        self.assertEqual(K.restore(out, proof), source)
        self.assertEqual(out.count('PUBLIC '+K.ENTRY), 1)
        self.assertEqual(out.count(' call cdb_define_transaction'), 1)
        for bad in (source.replace('cdb_t_original_generated_PD:', 'other:'),
                    source.replace(' cmp eax,46', ' cmp eax,47'), source+source):
            with self.assertRaises(ValueError):
                K.project(K.SERVICE, bad)


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        common = dict(defining_loader=0, module=0, definition_state_initialized=False)
        base = dict(common, class_id=0, policy=0, dependencies=[])
        host = dict(common, class_id=1, policy=5, dependencies=[0], name='p/Host', original_Class_SHA256='ab'*32,
                    runtime_package=8, PD_alias_owner=1)
        child = dict(common, class_id=2, policy=0, dependencies=[1], dependency_count=1, name='p/New',
                     original_Class_SHA256='cd'*32, runtime_package=8, PD_alias_owner=2, parent=1,
                     original_Class_access=0x30, ordinary_generated=True, executable_admission_pending=True)
        self.model = dict(type_capacity=3, bootstrap_root_ClassID=0, rows=[base, host, child])
        self.facts = dict(class_id=2, lookup_type_id=1, lookup_name='p/Host', lookup_hash='ab'*32, package=8,
                          class_hash='cd'*32, name='p/New')

    def test_admit_only_unpublished_tail(self):
        old = copy.deepcopy(self.model)
        result, order = D.admit(self.model, self.facts)
        self.assertEqual(order, [0, 1])
        self.assertEqual(self.model, old)
        self.assertEqual(result['rows'][:2], old['rows'][:2])
        child = result['rows'][-1]
        self.assertEqual(child['policy'], 8)
        self.assertTrue(child['lookup_strong_link_required'])
        self.assertFalse(child['definition_state_initialized'])
        self.assertFalse(child['class_initialization_requested'])
        with self.assertRaises(ValueError):
            D.admit(result, self.facts)

    def test_malformed_or_unrelated_definition_is_not_admitted(self):
        for i, field, bad in ((0, 'policy', 1), (1, 'dependencies', [1]), (1, 'policy', 6),
                              (1, 'original_Class_SHA256', 'cd'*32), (1, 'runtime_package', 4),
                              (1, 'PD_alias_owner', 0), (1, 'module', 1), (1, 'definition_state_initialized', True),
                              (2, 'defining_loader', 1), (2, 'module', 2), (2, 'parent', 0),
                              (2, 'dependencies', [1, 0]), (2, 'name', 'p/Old'), (2, 'original_Class_access', 32),
                              (2, 'PD_alias_owner', 1), (2, 'executable_admission_pending', False),
                              (2, 'original_Class_SHA256', 'ab'*32), (2, 'definition_state_initialized', True)):
            with self.subTest(row=i, field=field):
                model = copy.deepcopy(self.model)
                model['rows'][i][field] = bad
                with self.assertRaises(ValueError):
                    D.admit(model, self.facts)


class NamedFieldTests(unittest.TestCase):
    def setUp(self):
        self.parent = N.compact_layout(0, [])
        fields = []
        for i, (name, descriptor, access) in enumerate([('a', 'I', 16), ('root', 'Lx/Data;', 8),
                                                        ('b', 'Ljava/lang/Object;', 16)]):
            kind, width, ref = N.shape(descriptor)
            fields.append(dict(id=i, index=i, class_id=1, name=name, descriptor=descriptor, access=access,
                               kind=kind, storage_bytes=width, reference=ref))
        layout = N.subclass_layout(1, fields, self.parent)
        fields[0]['offset'], fields[2]['offset'] = 8, 0
        self.record = dict(type_id=1, raw_class_name='java/lang/invoke/BoundMethodHandle$Species_LI',
                           source_sha256='cd'*32, definition_flags=4, fields=fields, static_fields=fields[1:2],
                           own_instance_fields=fields[::2], compact_layout=layout, parent_layout=self.parent)

    def project(self):
        rows, arena, ranges = [], [], [[0, 0]]
        R.append_named_fields(rows, arena, ranges, self.record, N)
        return rows, arena, ranges

    def test_reference_and_primitive_instance_maps_exclude_static_root(self):
        rows, arena, ranges = self.project()
        self.assertEqual(ranges, [[0, 0], [0, 3]])
        self.assertEqual([f['address_map'] for f in rows], [0, None, 2])
        self.assertEqual([f['storage_bytes'] for f in rows], [4, 8, 8])
        self.assertEqual(arena, list(map(ord, 'arootb')))

    def test_reject_stale_offset_and_width(self):
        for key, value in (('offset', 0), ('storage_bytes', 8), ('reference', True), ('kind', 9), ('class_id', 2)):
            with self.subTest(key=key):
                original = copy.deepcopy(self.record)
                self.record['fields'][0][key] = value
                with self.assertRaises(ValueError):
                    self.project()
                self.record = original

    def test_ordinary_static_only_profile_still_has_no_instance_map(self):
        static = dict(self.record['fields'][1], id=0, index=0)
        self.record.update(raw_class_name='p/Proxy', fields=[static], static_fields=[static],
                           own_instance_fields=[], definition_flags=0)
        rows, _, _ = self.project()
        self.assertIsNone(rows[0]['address_map'])


class LookupObserverTests(unittest.TestCase):
    def setUp(self):
        rows = [dict(class_id=cid, name_id=i, defining_loader=0) for i, cid in enumerate(A.FIRST_IDS, 1)]
        rows.append(dict(class_id=116049, name_id=5, defining_loader=2))
        self.old = dict(rows=rows, name_capacity=50, type_capacity=116050, Source_epoch=123)
        self.new = dict(self.old, name_capacity=51, type_capacity=116051, Source_epoch=124)
        self.proxy = dict(class_ids=[116049, *A.FIRST_IDS[1:]], symbol='boom_named_app_observe',
                          report_name='app.bin')
        self.lookup = dict(class_ids=[116050, 4865, 4941, 4775], report_name='lookup.bin')

    def test_capacity_append_reindexes_both_tables_for_the_defining_loader(self):
        old = A.render(self.old, self.proxy)
        new = A.rebind(self.old, self.new, self.proxy, old)
        self.assertEqual(new, old.replace('[r10+105*4]', '[r10+107*4]')
                                 .replace('[r11+105*32+20]', '[r11+107*32+20]'))
        self.assertNotEqual(old, new)
        first = dict(class_ids=A.FIRST_IDS, symbol=A.FIRST, report_name='named-structure-definition.bin')
        previous = A.render(self.old, first)
        self.assertEqual(A.rebind(self.old, self.new, first, previous), previous)

    def test_reject_unrelated_old_observer_or_stale_epoch(self):
        old = A.render(self.old, self.proxy)
        with self.assertRaises(ValueError):
            A.rebind(self.old, self.new, self.proxy, old.replace('105*4', '107*4'))
        with self.assertRaises(ValueError):
            A.rebind(self.old, dict(self.new, Source_epoch=123), self.proxy, old)

    def reports(self):
        raw = {}
        for spec in (self.proxy, self.lookup):
            buf = bytearray(192)
            struct.pack_into('<4I', buf, 0, 0x4644534e, 1, 192, 1)
            buf[16:48] = buf[48:80] = struct.pack('<4I2Q', 20, 57, 47313, 0, 0, 7)
            struct.pack_into('<Q', buf, 80, 8*spec['class_ids'][0])
            for i, cid in enumerate(spec['class_ids']):
                struct.pack_into('<2I', buf, 88+8*i, cid+1, 2)
            struct.pack_into('<4IQ', buf, 120, 2, 116051, 51, 3, 124)
            raw[spec['report_name']] = buf
        return raw

    def test_new_class_has_independent_commit_and_initialization_results(self):
        raw = self.reports()
        _, result = A.decode(raw, [self.proxy], self.lookup, self.new)
        self.assertTrue(result['generated_Class_committed'])
        self.assertFalse(result['full_game_ready'])
        struct.pack_into('<I', raw['lookup.bin'], 120, 0)
        _, result = A.decode(raw, [self.proxy], self.lookup, self.new)
        self.assertTrue(result['generated_Class_committed'])
        self.assertEqual(result['generated_clinit_state'], 0)
        struct.pack_into('<2I', raw['lookup.bin'], 88, 0, 0)
        _, result = A.decode(raw, [self.proxy], self.lookup, self.new)
        self.assertFalse(result['generated_Class_committed'])

    def test_missing_parent_shared_mirror_or_different_return_is_rejected(self):
        for offset, value in [(100, 1), (80, 8*116049), (144, 1)]:
            raw = self.reports()
            struct.pack_into('<I', raw['lookup.bin'], offset, value)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                A.decode(raw, [self.proxy], self.lookup, self.new)
        raw = self.reports()
        for offset in (16, 48):
            struct.pack_into('<I', raw['lookup.bin'], offset, 21)
        with self.assertRaises(ValueError):
            A.decode(raw, [self.proxy], self.lookup, self.new)


if __name__ == '__main__':
    unittest.main()
