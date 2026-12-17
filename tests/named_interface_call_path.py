"""Check a generated proxy shared by two invokeinterface sites and repeated bytecodes."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest
from unittest.mock import patch


spec = spec_from_file_location('proxy_path', Path(__file__).resolve().parents[1] /
                               'scripts' / 'named-interface-call-path.py')
BATCH = module_from_spec(spec)
spec.loader.exec_module(BATCH)


class ProxyCalls(unittest.TestCase):
    base = 0x140000000

    def setUp(self):
        self.table = dict(id=20, resolved_method=63, interface=True, array_target=None, array_error=13,
                          rows=[], diagnostic=None)
        self.row = dict(receiver=81, error=0, target=301)
        self.added = dict(self.table, rows=[self.row])
        self.sites, self.classes, self.code, selected = {}, {}, {}, {}
        for cid, uid, cp, count in [(1, 11, 7, 2), (2, 12, 8, 1)]:
            label = f'boom_batch_call_{cid}_{cp}_185'
            self.sites[label] = dict(label=label, caller_class=cid, caller_methods=[uid], constant=cp,
                                     opcode=185, descriptor='(J)V', class_sha256=str(cid), table=20,
                                     resolved_method=63, diagnostic=None,
                                     dispatch=dict(interface=True, symbolic_owner=3, receiver_constraint=3))
            self.classes[cid] = dict(id=cid, method_ids=[uid], origin=dict(loader='test', sha256=str(cid)))
            code = bytes([185, 0, cp, 3, 0])*count + b'\xb1'
            self.code[cid] = code
            selected[str(uid)] = dict(class_id=cid, name='call', descriptor='()V', source_sha256=str(cid),
                                       code_sha256=sha256(code).hexdigest())
        self.selection = dict(selected_methods=selected, selected_dispatch_sites=self.sites,
                              selected_dispatch_tables={'20': self.table}, dispatch_rows_pruned=False)
        self.record = dict(type_id=81)
        self.change = dict(tables={'20': self.added}, sites=dict(self.sites), receiver=81)
        self.render = BATCH.PATH.EXPANDED.T.D.table_source
        self.assembly = {'20': (self.render(self.table), self.render(self.added))}
        self.cache = SimpleNamespace(site=self.sites.__getitem__, table=lambda _: self.table)

    def raw(self, host):
        method = dict(name='call', descriptor='()V')
        return SimpleNamespace(methods=[method], code=lambda _: dict(bytes=self.code[host['id']]),
                               member=lambda _: dict(owner='Service', interface=True, descriptor='(J)V'))

    def lookup(self, loader, name):
        return dict(id=3) if (loader, name) == ('test', 'Service') else None

    def project(self):
        # Only the class cache and the separately tested Java resolver are replaced.
        with patch.object(BATCH.CALL.V.I, '_cache', return_value=self.cache), \
                patch.object(BATCH.PATH.EXPANDED, 'interface_extension', return_value=([self.row], [])):
            return BATCH.project(self, self.selection, self.record, self.change, self.assembly)

    def test_repeated_positions_and_shared_table(self):
        paths = self.project()
        self.assertEqual([(v['caller'], v['PC']) for v in paths['candidate']['calls']],
                         [(11, 0), (11, 5), (12, 0)])
        self.assertEqual(paths['parent']['calls'], paths['candidate']['calls'])
        self.assertEqual(paths['parent']['tables']['20']['rows'], [])
        self.assertEqual(paths['candidate']['tables']['20']['rows'], [self.row])
        self.assertNotIn('boom_m301', paths['parent']['symbols'])
        self.assertIn('boom_m301', paths['candidate']['symbols'])
        self.assertFalse(paths['execution_inferred'])

    def test_site_omitted(self):
        self.change['sites'].pop('boom_batch_call_2_8_185')
        with self.assertRaises(ValueError):
            self.project()

    def test_mismatched_class_origin(self):
        self.classes[2]['origin']['sha256'] = 'changed'
        with self.assertRaises(ValueError):
            self.project()

    def test_incorrect_category_two_argument_count(self):
        self.code[1] = self.code[1].replace(b'\x07\x03', b'\x07\x02')
        self.selection['selected_methods']['11']['code_sha256'] = sha256(self.code[1]).hexdigest()
        with self.assertRaises(ValueError):
            self.project()

    def test_reserved_operand(self):
        self.code[1] = self.code[1].replace(b'\x07\x03\x00', b'\x07\x03\x01')
        self.selection['selected_methods']['11']['code_sha256'] = sha256(self.code[1]).hexdigest()
        with self.assertRaises(ValueError):
            self.project()

    def test_changed_original_code(self):
        self.code[1] = self.code[1][5:]
        with self.assertRaises(ValueError):
            self.project()

    def test_rejects_unlisted_caller(self):
        self.sites['boom_batch_call_1_7_185']['caller_methods'].append(91)
        with self.assertRaises(ValueError):
            self.project()

    def test_pruned_original_dispatch(self):
        self.selection['dispatch_rows_pruned'] = True
        with self.assertRaises(ValueError):
            self.project()

    def test_wrong_implementation(self):
        self.change['tables']['20'] = dict(self.added, rows=[dict(self.row, target=300)])
        with self.assertRaises(ValueError):
            self.project()

    def test_existing_receiver_must_survive(self):
        self.table['rows'] = [dict(receiver=5, error=0, target=43)]
        self.assembly['20'] = self.render(self.table), self.render(self.added)
        with self.assertRaises(ValueError):
            self.project()
        self.added['rows'] = self.table['rows'] + [self.row]
        self.assembly['20'] = self.render(self.table), self.render(self.added)
        self.assertEqual(len(self.project()['candidate']['tables']['20']['rows']), 2)

    def test_extra_receiver_bytes(self):
        old, new = self.assembly['20']
        self.assembly['20'] = old, new + ' DWORD 82,0\n QWORD OFFSET boom_m302\n'
        with self.assertRaises(ValueError):
            self.project()

    def at(self, rva, size):
        return bytes(self.data[rva:rva+size])

    def virtual_section(self, rva, size):
        return dict(flags=0x40000000 if rva >= 512 else 0x60000020)

    def image(self, appended):
        self.frames, self.data = [], bytearray(1024)
        self.symbols = dict(boom_batch_virtual_invoke=352, boom_m301=416, boom_t3=768, boom_batch_vtable20=512)
        struct.pack_into('<4I2Q2I', self.data, 512, 0x56445350, 1, int(appended), 0, self.base+552, 0, 13, 0)
        if appended:
            struct.pack_into('<IIQ', self.data, 552, 81, 0, self.base+416)
        for i, label in enumerate(self.sites):
            start, bridge, constraints = 64+i*96, 256+i*32, 608+i*16
            self.symbols[f'boom_m{11+i}_body'] = start
            self.symbols[label] = bridge
            self.symbols['boom_batch_vconstraints_' + label] = constraints
            struct.pack_into('<QQ', self.data, constraints, self.base+768, self.base+768)
            struct.pack_into('<3si3siBi', self.data, bridge, bytes.fromhex('4c8d05'), 512-bridge-7,
                             bytes.fromhex('4c8d0d'), constraints-bridge-14, 0xe9, 352-bridge-19)
            here = start
            for j in range(3-i):
                struct.pack_into('<4sI', self.data, here, bytes.fromhex('c7442430'), j*5)
                here += 8
                if j < 2-i:
                    struct.pack_into('<Bi', self.data, here, 0xe8, bridge-here-5)
                    here += 5
            self.frames.append((start, here, 0))

    def test_parent_and_candidate_have_different_rows(self):
        paths = self.project()
        for appended in [False, True]:
            self.image(appended)
            proof = BATCH.verify(self, self.symbols, paths, appended=appended)
            self.assertEqual(proof['dispatch'], dict(tables=1, sites=2, rows=int(appended)))
            self.assertEqual(len(proof['calls']), 3)
            with self.assertRaises(ValueError):
                BATCH.verify(self, self.symbols, paths, appended=not appended)

    def test_one_bridge_retargets_another_table(self):
        self.image(True)
        self.data[288+3] += 8
        with self.assertRaises(ValueError):
            BATCH.verify(self, self.symbols, self.project(), appended=True)

    def test_new_row_points_to_wrong_code(self):
        self.image(True)
        self.data[560] += 8
        with self.assertRaises(ValueError):
            BATCH.verify(self, self.symbols, self.project(), appended=True)

    def test_wrong_call_at_second_pc(self):
        self.image(True)
        self.data[64+13+8] = 0x90
        with self.assertRaises(ValueError):
            BATCH.verify(self, self.symbols, self.project(), appended=True)


class DispatchOwners(unittest.TestCase):
    def setUp(self):
        self.supplement = dict(receiver=81, tables={})
        self.plans, self.units, self.installed, self.reads = [], [], {}, []
        for role, keys in [('one', (20, 21)), ('two', (32,))]:
            owner = dict(object=role + '.obj', assembly=role + '.asm')
            self.installed[role] = owner
            unit = dict(role=role, previous=owner['object'], original_assembly=owner['assembly'],
                        object=role + '-new.obj', assembly=dict(path=role + '-new.asm', digest=role), complete_COFF_equal=True,
                        exports=['other', *['boom_batch_vtable' + str(key) for key in keys]])
            self.units.append(unit)
            changes = []
            for key in keys:
                row = dict(receiver=81, target=301 + key, error=0)
                self.supplement['tables'][str(key)] = dict(id=key, interface=True, resolved_method=100 + key,
                                                           rows=[dict(row, receiver=4), row])
                changes.append(dict(row, table_id=key, interface=True, resolved_method=100 + key,
                                    old_rows=1, new_rows=2))
            self.plans.append(dict(role=role, detail=dict(dispatch_tables=changes),
                                   assembly=unit['assembly'], original_assembly=owner['assembly'],
                                   replaced_object=owner['object'], exact_complete_source_inverse=True))

    def read(self, ref):
        if isinstance(ref, dict):
            ref = ref['path']
        self.reads.append(ref)
        return 'contents of ' + ref

    def bind(self):
        return BATCH.owner_assemblies(self.supplement, self.plans, self.units, self.installed, self.read)

    def test_shared_and_separate_owners_are_read_once(self):
        self.units.reverse()
        pairs = self.bind()
        self.assertEqual(set(pairs), {'20', '21', '32'})
        self.assertIs(pairs['20'], pairs['21'])
        self.assertEqual(pairs['32'], ('contents of two.asm', 'contents of two-new.asm'))
        self.assertEqual(self.reads, ['one.asm', 'one-new.asm', 'two.asm', 'two-new.asm'])

    def project(self):
        selection = dict(dispatch_rows_pruned=False, selected_dispatch_tables={}, selected_dispatch_sites={})
        for key, table in self.supplement['tables'].items():
            selection['selected_dispatch_tables'][key] = dict(table, rows=table['rows'][:-1])
            selection['selected_dispatch_sites'][key] = dict(table=table['id'], opcode=185,
                                                              dispatch=dict(resolved_owner=4))
        selection['selected_dispatch_sites']['another'] = dict(selection['selected_dispatch_sites']['20'])
        selection['selected_dispatch_sites']['unrelated'] = dict(table=88, opcode=182)
        projection = BATCH.interface_projection(selection, 4, 81, self.plans)
        self.assertEqual(1, len(selection['selected_dispatch_tables']['20']['rows']))
        return projection

    def test_filter_shared_object_and_preserve_extra_callers(self):
        self.plans[0]['detail']['dispatch_tables'].append(dict(table_id=88, interface=False))
        self.units[0]['exports'].append('boom_batch_vtable88')
        projection = self.project()
        self.assertEqual(self.supplement['tables'], projection['tables'])
        self.assertEqual({'20', '21', '32', 'another'}, set(projection['sites']))
        self.assertEqual(set(self.bind()), set(projection['tables']))

    def test_missing_selected_interface_table(self):
        self.plans[0]['detail']['dispatch_tables'].pop()
        self.assertRaises(ValueError, self.project)

    def test_changed_selected_interface_table(self):
        change = self.plans[0]['detail']['dispatch_tables'][0]
        for values in [dict(receiver=7), dict(interface=False), dict(error=3), dict(target=None),
                       dict(resolved_method=99), dict(old_rows=0), dict(new_rows=4)]:
            with self.subTest(values=values), patch.dict(change, values):
                self.assertRaises(ValueError, self.project)

    def test_reject_a_second_update_to_the_same_table(self):
        self.plans.append(self.plans[0])
        self.assertRaises(ValueError, self.project)

    def test_incomplete_owner_set(self):
        self.units.pop()
        self.plans.pop()
        self.assertRaises(ValueError, self.bind)

    def test_repeated_owner(self):
        self.plans[1] = self.plans[0]
        self.assertRaises(ValueError, self.bind)

    def test_changed_installed_object(self):
        self.installed['one']['object'] = 'older.obj'
        self.assertRaises(ValueError, self.bind)

    def test_unverified_replacement(self):
        for values in [dict(complete_COFF_equal=False), dict(assembly=dict(path='other.asm', digest='other')),
                       dict(original_assembly='other.asm'), dict(object='one.obj')]:
            with self.subTest(values=values), patch.dict(self.units[0], values):
                self.assertRaises(ValueError, self.bind)

    def test_crossed_table_exports(self):
        self.units[1]['exports'].append('boom_batch_vtable20')
        self.assertRaises(ValueError, self.bind)

    def test_missing_export(self):
        self.units[0]['exports'].pop()
        self.assertRaises(ValueError, self.bind)

    def test_changed_receiver_or_implementation(self):
        change = self.plans[0]['detail']['dispatch_tables'][0]
        for field in ('receiver', 'target', 'error', 'old_rows', 'new_rows', 'resolved_method'):
            with self.subTest(field=field), patch.dict(change, {field: change[field] + 1}):
                self.assertRaises(ValueError, self.bind)

    def test_repeated_table(self):
        rows = self.plans[1]['detail']['dispatch_tables']
        rows.append(rows[0])
        self.assertRaises(ValueError, self.bind)


if __name__ == '__main__':
    unittest.main()
