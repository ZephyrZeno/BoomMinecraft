"""Small source fixtures for the ordinary virtual projector; no JVM/game run."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('virtual_source_api', ROOT / 'scripts/generated-virtual-dispatch-source.py')
API = importlib.util.module_from_spec(spec)
spec.loader.exec_module(API)


def class_bytes(name, parent, access, methods, interfaces=()):
    entries, indices = [], {}
    def add(key, payload):
        if key not in indices:
            indices[key] = len(entries) + 1
            entries.append(payload)
        return indices[key]
    def utf(text):
        raw = text.encode('utf-8')
        return add(('utf', text), b'\1' + struct.pack('>H', len(raw)) + raw)
    def cls(text):
        value = utf(text)
        return add(('class', text), b'\7' + struct.pack('>H', value))
    this, super_ = cls(name), cls(parent) if parent else 0
    interface_ids = [cls(name) for name in interfaces]
    code_name = utf('Code')
    encoded = []
    for method_name, flags in methods:
        mname, descriptor = utf(method_name), utf('()V')
        if flags & (0x100 | 0x400):
            encoded.append(struct.pack('>4H', flags, mname, descriptor, 0))
        else:
            body = struct.pack('>HHI', 1, 0 if flags & 8 else 1, 1) + b'\xb1\0\0\0\0'
            encoded.append(struct.pack('>5HI', flags, mname, descriptor, 1, code_name, len(body)) + body)
    return (b'\xca\xfe\xba\xbe\0\0\0A' + struct.pack('>H', len(entries) + 1) + b''.join(entries) +
            struct.pack('>4H', access, this, super_, len(interface_ids)) + b''.join(struct.pack('>H',i)for i in interface_ids) + struct.pack('>2H',0,len(methods)) + b''.join(encoded) + b'\0\0')


def fixture():
    definitions = [
        ('java/lang/Object', '', 'bootstrap', 0x21, [('probe', 1)]),
        ('p/Base', 'java/lang/Object', 'bootstrap', 0x421,
         [('clear', 0), ('secret', 2), ('staticValue', 8), ('abstractValue', 0x401)]),
        ('p/Child', 'p/Base', 'bootstrap', 0x21, [('clear', 0), ('abstractValue', 1)]),
        ('p/OtherLoader', 'p/Base', 'vanilla-application', 0x21, [('clear', 0), ('abstractValue', 1)]),
        ('q/OtherPackage', 'p/Base', 'bootstrap', 0x21, [('clear', 0), ('abstractValue', 1)]),
        ('p/Grand', 'p/Child', 'bootstrap', 0x21, []),
        ('p/NoLayout', 'p/Base', 'bootstrap', 0x21, [('clear', 0)]),
        ('p/Interface', 'java/lang/Object', 'bootstrap', 0x601, []),
    ]
    classes, raw, next_method = [], {}, 0
    for cid, (name, parent, loader, access, methods) in enumerate(definitions):
        blob = class_bytes(name, parent, access, methods)
        ids = list(range(next_method, next_method + len(methods)))
        next_method += len(methods)
        classes.append(dict(id=cid, name=name, access=access, superclass=parent, interfaces=[], fields=[],
            method_ids=ids, origin=dict(loader=loader, source_id='fixture', sha256=hashlib.sha256(blob).hexdigest())))
        raw[cid] = blob
    layouts = [dict(class_id=cid, candidate=None if cid in (6, 7) else {}) for cid in range(len(classes))]
    return classes, layouts, raw


class VirtualSourceTests(unittest.TestCase):
    def test_interface_resolution_preserves_public_target_requirement(self):
        definitions=[('java/lang/Object','',0x21,[],[]),('p/I','java/lang/Object',0x601,[('m',0x401)],[]),('p/Good','java/lang/Object',0x21,[('m',1)],['p/I']),('p/Bad','java/lang/Object',0x21,[('m',0)],['p/I'])];classes=[];raw={};mid=0
        for cid,(name,parent,access,methods,interfaces)in enumerate(definitions):
            blob=class_bytes(name,parent,access,methods,interfaces);raw[cid]=blob;ids=list(range(mid,mid+len(methods)));mid+=len(methods);classes.append(dict(id=cid,name=name,access=access,superclass=parent,interfaces=interfaces,fields=[],method_ids=ids,origin=dict(loader='bootstrap',source_id='fixture',sha256=hashlib.sha256(blob).hexdigest())))
        projector=API.VirtualDispatchProjector(classes,[dict(class_id=i,candidate=None if i==1 else{})for i in range(4)],lambda row:raw[row['id']]);plan=projector.project(1,'m','()V',interface=True);rows={r['receiver']:r for r in plan['rows']};self.assertEqual(rows[2]['target'],classes[2]['method_ids'][0]);self.assertEqual(rows[3]['error'],15)
        with self.assertRaises(ValueError):projector.project(1,'m','()V')
    def setUp(self):
        self.classes, self.layouts, self.raw = fixture()
        self.reads = []
        def read(row):
            self.reads.append(row['id'])
            return self.raw[row['id']]
        self.projector = API.VirtualDispatchProjector(self.classes, self.layouts, read, array_type_ids=[8])

    def test_same_package_override_and_inheritance(self):
        plan = self.projector.project(1, 'clear', '()V')
        base = self.classes[1]['method_ids'][0]
        child = self.classes[2]['method_ids'][0]
        selected = {r['receiver']: r['target'] for r in plan['rows']}
        self.assertNotEqual(base, child)
        self.assertEqual(selected[1], base)
        self.assertEqual(selected[2], child)
        self.assertEqual(selected[5], child)

    def test_other_package_or_loader_homonym_does_not_override(self):
        plan = self.projector.project(1, 'clear', '()V')
        selected = {r['receiver']: r['target'] for r in plan['rows']}
        self.assertEqual(selected[3], self.classes[1]['method_ids'][0])
        self.assertEqual(selected[4], self.classes[1]['method_ids'][0])

    def test_unselected_is_not_pruned_and_layout_omission_is_explicit(self):
        plan = self.projector.project(1, 'clear', '()V')
        self.assertIn(6, plan['all_nominal_descendants'])
        self.assertNotIn(6, plan['receivers'])
        self.assertNotIn(6, self.reads)
        self.assertTrue(plan['normal_layout_domain_unpruned_by_selection'])
        self.assertFalse(any('provided' in row for row in plan['target_declarations']))

    def test_raw_class_cache_is_shared_across_projections(self):
        self.projector.project(1, 'clear', '()V')
        before = list(self.reads)
        self.projector.project(1, 'abstractValue', '()V')
        self.assertEqual(self.reads, before)
        self.assertEqual(len(self.reads), len(set(self.reads)))

    def test_abstract_error_rows_are_preserved(self):
        plan = self.projector.project(1, 'abstractValue', '()V')
        base = next(row for row in plan['rows'] if row['receiver'] == 1)
        self.assertEqual(base, dict(receiver=1, target=None, error=14))
        self.assertIn(' DWORD 1,14\n QWORD 0', API.render_virtual_dispatch(plan))

    def test_constraints_and_object_array_target(self):
        first = self.projector.project(1, 'clear', '()V')
        narrowed = self.projector.project(1, 'clear', '()V', receiver_constraint=2)
        self.assertEqual(first['rows'], narrowed['rows'])
        self.assertNotEqual(API.dispatch_symbols(first)['constraints'], API.dispatch_symbols(narrowed)['constraints'])
        asm = API.render_virtual_dispatch(narrowed)
        self.assertIn('QWORD OFFSET boom_t1,OFFSET boom_t2', asm)
        self.assertIn('jmp boom_batch_virtual_invoke', asm)
        self.assertNotIn('call boom_m', asm)
        obj = self.projector.project(0, 'probe', '()V', receiver_constraint=8)
        self.assertEqual(obj['array_target'], 0)
        self.assertIn('OFFSET boom_m0', API.render_virtual_dispatch(obj))

    def test_private_static_special_interface_and_bad_constraint_rejected(self):
        for name in ('secret', 'staticValue', '<init>'):
            with self.assertRaises(ValueError):
                self.projector.project(1, name, '()V')
        with self.assertRaises(ValueError):
            self.projector.project(7, 'clear', '()V')
        with self.assertRaises(ValueError):
            self.projector.project(1, 'clear', '()V', receiver_constraint=0)
        with self.assertRaises(ValueError):
            self.projector.project(1, 'clear', '()V', receiver_constraint=8)

    def test_changed_class_bytes_or_invalid_coverage_rejected(self):
        raw = dict(self.raw)
        raw[1] = raw[1][:-1] + bytes([raw[1][-1] ^ 1])
        p = API.VirtualDispatchProjector(self.classes, self.layouts, lambda row: raw[row['id']])
        with self.assertRaises(ValueError):
            p.project(1, 'clear', '()V')
        with self.assertRaises(ValueError):
            API.VirtualDispatchProjector(self.classes, self.layouts[:-1], lambda row: self.raw[row['id']])
        duplicate = copy.deepcopy(self.classes)
        duplicate[2]['method_ids'][0] = duplicate[1]['method_ids'][0]
        with self.assertRaises(ValueError):
            API.VirtualDispatchProjector(duplicate, self.layouts, lambda row: self.raw[row['id']])

    def test_explicit_scopes_disambiguate_same_declaration_tables_without_changing_rows(self):
        plan=self.projector.project(1,'clear','()V')
        legacy=API.render_virtual_dispatch(plan,label='entry_a')
        scoped=API.render_virtual_dispatch(plan,label='entry_a',scope='proxy_a_cp1')
        old=API.dispatch_symbols(plan,label='entry_a');new=API.dispatch_symbols(plan,label='entry_a',scope='proxy_a_cp1')
        restored=scoped
        for key in('table','rows','constraints'):restored=restored.replace(new[key],old[key])
        self.assertEqual(restored,legacy)
        other=API.dispatch_symbols(plan,label='entry_b',scope='proxy_b_cp1')
        self.assertNotEqual(new['table'],other['table'])
        with self.assertRaises(ValueError):API.render_virtual_dispatch(plan,scope='invalid:scope')


if __name__ == '__main__':
    unittest.main()
