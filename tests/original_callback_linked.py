"""Check receiver subsets and preservation of the original table prefix."""
from copy import deepcopy
from types import SimpleNamespace
import struct
import unittest
from unittest.mock import patch

from management_library import load


LINK = load('original-callback-linked')


class PackageDispatch(unittest.TestCase):
    def setUp(self):
        self.label = 'boom_generated_virtual_dispatch_22'
        self.table = dict(resolved_method=22, symbolic_owner=7, receiver_constraint=7,
                          resolved_owner=7, array_target=None, normal_layout_domain_unpruned_by_selection=True,
                          rows=[dict(receiver=7, target=22, error=0), dict(receiver=8, target=32, error=0)])
        self.symbols = {self.label: 100, 'boom_generated_virtual_table_22': 200,
                        'boom_batch_virtual_invoke': 450, 'boom_t7': 800, 'boom_m22': 510, 'boom_m32': 750}
        base = 0x140000000
        self.data = bytearray(400)
        struct.pack_into('<3si3sici', self.data, 100, b'\x4c\x8d\x05', 200 - 107,
                         b'\x4c\x8d\x0d', 272 - 114, b'\xe9', 450 - 119)
        struct.pack_into('<4I2Q2I', self.data, 200, 0x56445350, 1, 2, 0, base + 240, 0, 13, 0)
        struct.pack_into('<2IQ2IQ2Q', self.data, 240, 7, 0, base + 510, 8, 0, base + 750, base + 800, base + 800)
        self.image = SimpleNamespace(base=base, at=lambda offset, n: self.data[offset:offset + n],
                                     virtual_section=lambda rva, n: dict(flags=0x20000000 if rva == 100 else 0))

    def verify(self):
        return LINK._package_dispatch(self.image, self.symbols, self.label, self.table)

    def test_virtual_invocation_uses_both_receivers(self):
        self.assertEqual(self.verify()['receiver_count'], 2)

    def test_reject_redirected_load_jump_or_receiver(self):
        for at in (103, 110, 115, 208, 216, 232, 240, 248, 260, 264, 272, 280):
            with self.subTest(offset=at):
                self.data[at] ^= 1
                self.assertRaises(ValueError, self.verify)
                self.data[at] ^= 1

    def test_reject_pruned_projection_and_writable_table(self):
        with patch.dict(self.table, normal_layout_domain_unpruned_by_selection=False):
            self.assertRaises(ValueError, self.verify)
        self.image.virtual_section = lambda rva, n: dict(flags=0x20000000 if rva == 100 else 0x80000000)
        self.assertRaises(ValueError, self.verify)


class InheritedDeclaration(unittest.TestCase):
    def setUp(self):
        method = dict(name='call', descriptor='()Ljava/lang/Object;', access=0x401)
        self.child = SimpleNamespace(name='p/Task', access=0x601, interfaces=['p/Callable'], methods=[])
        self.parent = SimpleNamespace(name='p/Callable', access=0x601, interfaces=[], methods=[method])
        classes = {i: dict(id=i, name=raw.name, access=raw.access, method_ids=ids,
                           origin=dict(loader='app', sha256=str(i) * 64))
                   for i, raw, ids in [(1, self.child, []), (2, self.parent, [41])]}
        self.sources = SimpleNamespace(classes=classes, types={1: dict(ancestors=[2])},
                                       raw=lambda row: {1: self.child, 2: self.parent}[row['id']],
                                       ty=lambda loader, desc: dict(id=2 if (loader, desc) ==
                                                                    ('app', 'Lp/Callable;') else 3))
        self.plan = dict(interface=dict(class_id=1, name='p/Task', source_sha256='1' * 64),
                         host=dict(class_id=5), sam_name=method['name'], sam_descriptor=method['descriptor'])

    def test_inherited_method_keeps_child_interface_identity(self):
        proof = LINK.sam_declarations(self.sources, self.plan)
        self.assertEqual(proof['interface_type_id'], 1)
        self.assertEqual(proof['SAM_original_declarations'][0]['holder'], 2)
        self.assertEqual(LINK._declaration(self.plan, proof, sources=self.sources), 41)
        self.assertRaises(ValueError, LINK._declaration, self.plan, proof)

    def package_child(self):
        package = load('normal-lambda-package-instance-source')
        host = dict(id=5, name='p/Host', access=0x20, origin=dict(loader='app', java_class_major=65))
        child = self.sources.classes[1]
        self.sources.classes[5] = host
        self.child.access = child['access'] = 0x600
        child['origin']['java_class_major'] = 65
        self.sources.summary = dict(class_literals=dict(loader_keys=['app'], index='original'))
        self.sources._original_package_mirror_rows = {
            c['id']: dict(type_id=c['id'], module=7, loader=0, major=65, raw_access=c['access'])
            for c in (host, child)}
        self.plan.update(rule=package.BOUND_OWNER_RULE,
                         host=dict(class_id=5, name=host['name'], origin=deepcopy(host['origin'])),
                         interface_package_access=deepcopy(package.runtime_package_access(self.sources, host, child)))

    def test_package_child_inherits_public_method(self):
        self.package_child()
        proof = LINK.sam_declarations(self.sources, self.plan)
        self.assertEqual(proof['interface_type_id'], 1)
        self.assertEqual(proof['SAM_original_UID'], 41)
        self.assertEqual(proof['SAM_original_declarations'][0]['holder'], 2)

    def test_package_child_requires_current_access_proof(self):
        self.package_child()
        for changes in (dict(interface_package_access=None), dict(rule='other')):
            with patch.dict(self.plan, changes), self.assertRaises(ValueError):
                LINK.sam_declarations(self.sources, self.plan)
        for changes in (dict(module=8), dict(loader=1), dict(raw_access=0x601)):
            with patch.dict(self.sources._original_package_mirror_rows[1], changes), self.assertRaises(ValueError):
                LINK.sam_declarations(self.sources, self.plan)

    def test_package_child_cannot_shadow_or_replace_public_parent(self):
        self.package_child()
        with patch.object(self.child, 'interfaces', ['other/Callable']), self.assertRaises(ValueError):
            LINK.sam_declarations(self.sources, self.plan)
        with patch.object(self.parent, 'access', 0x600), patch.dict(self.sources.classes[2], access=0x600):
            self.assertRaises(ValueError, LINK.sam_declarations, self.sources, self.plan)
        with patch.object(self.child, 'methods', [dict(self.parent.methods[0], access=1)]), \
                patch.dict(self.sources.classes[1], method_ids=[43]), self.assertRaises(ValueError):
            LINK.sam_declarations(self.sources, self.plan)

    def test_rejects_changed_parent_or_shared_name_in_another_loader(self):
        proof = LINK.sam_declarations(self.sources, self.plan)
        for origin, change in [(1, dict(loader='other')), (1, dict(sha256='3' * 64)),
                               (2, dict(sha256='4' * 64))]:
            with self.subTest(origin=origin, change=change), patch.dict(
                    self.sources.classes[origin]['origin'], change), self.assertRaises(ValueError):
                LINK._declaration(self.plan, proof, sources=self.sources)
        for edges in ([], ['other/Callable'], ['p/Callable', 'p/Another']):
            with patch.object(self.child, 'interfaces', edges), self.assertRaises(ValueError):
                LINK.sam_declarations(self.sources, self.plan)

    def test_rejects_shadowed_or_ambiguous_inherited_method(self):
        proof = LINK.sam_declarations(self.sources, self.plan)
        for method in [dict(self.parent.methods[0], access=1), dict(self.parent.methods[0], name='other')]:
            with patch.object(self.child, 'methods', [method]), self.assertRaises(ValueError):
                LINK._declaration(self.plan, proof, sources=self.sources)
        with patch.object(self.parent, 'methods', self.parent.methods * 2), patch.dict(
                self.sources.classes[2], method_ids=[41, 42]), self.assertRaises(ValueError):
            LINK.sam_declarations(self.sources, self.plan)

    def test_rejects_unverified_method_id_and_access(self):
        proof = LINK.sam_declarations(self.sources, self.plan)
        row = proof['SAM_original_declarations'][0]
        with patch.dict(proof, SAM_original_UID=82), patch.dict(row, UID=82), self.assertRaises(ValueError):
            LINK._declaration(self.plan, proof, sources=self.sources)
        with patch.dict(self.parent.methods[0], access=1), self.assertRaises(ValueError):
            LINK._declaration(self.plan, proof, sources=self.sources)

    def redeclare(self):
        self.child.methods = [dict(self.parent.methods[0])]
        self.sources.classes[1]['method_ids'] = [43]
        return LINK.sam_declarations(self.sources, self.plan)

    def test_same_erased_method_on_direct_parent_and_child(self):
        proof = self.redeclare()
        self.assertEqual(proof['SAM_original_UID'], 43)
        self.assertEqual([m['UID'] for m in proof['SAM_original_declarations']], [43, 41])
        for key, value in [('UID', 43), ('holder', 1), ('original_Class_SHA256', 'f' * 64)]:
            with patch.dict(proof['SAM_original_declarations'][1], {key: value}), self.assertRaises(ValueError):
                LINK._declaration(self.plan, proof, sources=self.sources)
        self.assertRaises(ValueError, LINK._declaration, self.plan, proof)

    def test_redeclared_parent_must_be_the_exact_loaded_abstract_method(self):
        proof = self.redeclare()
        for change in [dict(access=1), dict(name='other'), dict(descriptor='()V')]:
            with patch.dict(self.parent.methods[0], change), self.assertRaises(ValueError):
                LINK._declaration(self.plan, proof, sources=self.sources)
        with patch.dict(self.sources.classes[1]['origin'], loader='other'), self.assertRaises(ValueError):
            LINK._declaration(self.plan, proof, sources=self.sources)
        with patch.object(self.parent, 'interfaces', ['p/Other']), self.assertRaises(ValueError):
            LINK._declaration(self.plan, proof, sources=self.sources)


def table(tid, rows):
    body = ''.join(f' DWORD {cid},0\n QWORD OFFSET boom_m{uid}\n' for cid, uid in rows)
    return (f'\nboom_batch_vtable{tid} DWORD 056445350h,1,{len(rows)},0\n'
            f' QWORD OFFSET boom_batch_vrows{tid},0\n DWORD 0,0\nboom_batch_vrows{tid} LABEL BYTE\n' + body)


class CallbackTables(unittest.TestCase):
    def setUp(self):
        self.records = [dict(type_id=i, methods=[{}, {}, dict(id=i + 50)],
                             contract=dict(host=dict(class_id=2), constant=i, interface=dict(class_id=3)),
                             object_constructor=dict(class_id=1)) for i in (10, 11)]
        self.sam = {10: 70, 11: 71}
        self.selected = {}
        self.changes = []
        self.before = self.after = ''
        for tid, method, rows in [(1, 70, [(10, 60)]), (2, 71, [(11, 61)]), (3, 72, [(10, 72), (11, 72)])]:
            self.selected[str(tid)] = dict(id=tid, resolved_method=method, interface=True)
            self.changes.append(dict(id=tid, resolved_method=method, old_rows=1, new_rows=1 + len(rows),
                                     appended_receiver_types=[i for i, _ in rows]))
            self.before += table(tid, [(4, 5)])
            self.after += table(tid, [(4, 5)] + rows)
        self.inherited = [
            dict(type_id=cid, host=2, CP=cid, resolved_UID=72, entry='boom_m72', normal_entry_not_body=True,
                 selected_target=dict(UID=72, holder=1, access=1),
                 selection=dict(kind='original-Object-superclass', maximal=[72], candidates=[72]))
            for cid in (10, 11)]

    def project(self):
        return LINK._tables(self.records, self.sam, self.changes, self.inherited, self.selected,
                            self.before, self.after)

    def test_interface_can_inherit_from_object(self):
        tables = self.project()
        self.assertEqual([len(t['appended']) for t in tables], [1, 1, 2])
        self.assertEqual(tables[1]['appended'], [dict(receiver=11, target=61)])

    def test_redeclaration_dispatches_the_parent_to_the_same_generated_bridge(self):
        self.selected['4'] = dict(id=4, resolved_method=81, interface=True)
        self.before += table(4, [(4, 5)])
        self.after += table(4, [(4, 5), (10, 60)])
        change = dict(id=4, resolved_method=81, old_rows=1, new_rows=2, appended_receiver_types=[10])
        args = (self.inherited, self.selected, self.before, self.after)
        self.assertRaises(ValueError, LINK._tables, self.records, self.sam, self.changes, *args,
                          parents={10: {81}})
        result = LINK._tables(self.records, self.sam, self.changes + [change], *args, parents={10: {81}})
        self.assertEqual(result[-1]['appended'], result[0]['appended'])
        self.selected['4']['interface'] = False
        self.assertRaises(ValueError, LINK._tables, self.records, self.sam, self.changes + [change], *args,
                          parents={10: {81}})

    def comparator(self):
        signature = dict(name='equals', descriptor='(Ljava/lang/Object;)Z')
        record = self.records[0]
        record['object_constructor']['class_sha256'] = 'object'
        record['contract']['interface'].update(name='java/util/Comparator', source_sha256='comparator')
        record['contract']['comparator_declarations'] = dict(
            equals=dict(signature, method=72, class_id=3, class_sha256='comparator', access=0x401, code_sha256=None),
            inherited=dict(signature, method=55, class_id=1, class_sha256='object', access=1, code_sha256='body'))
        self.inherited[0].update(entry='boom_m55', original_Code_selected=True,
                                 selected_target=dict(signature, UID=55, holder=1, access=1,
                                                      Code_SHA256='body', original_Class_origin=dict(sha256='object')),
                                 selection=dict(kind='original-Object-superclass', maximal=[55], candidates=[55]))
        self.changes[2].update(appended_receiver_types=[10], new_rows=2)
        self.inherited.pop()
        self.after = self.after.replace(table(3, [(4, 5), (10, 72), (11, 72)]), table(3, [(4, 5), (10, 55)]))

    def test_comparator_equals_uses_concrete_object_target(self):
        self.comparator()
        entry = self.project()[2]
        self.assertEqual(entry['method'], 72)
        self.assertEqual(entry['appended'], [dict(receiver=10, target=55)])

    def test_comparator_equals_cannot_point_to_abstract_declaration(self):
        self.comparator()
        self.after = self.after.replace('boom_m55\n', 'boom_m72\n')
        self.assertRaises(ValueError, self.project)

    def test_comparator_equals_needs_matching_original_method(self):
        self.comparator()
        self.inherited[0]['selected_target']['Code_SHA256'] = 'other'
        self.assertRaises(ValueError, self.project)

    def test_comparator_equals_requires_interface_table(self):
        self.comparator()
        self.selected['3']['interface'] = False
        self.assertRaises(ValueError, self.project)

    def test_reject_default_interface_method_on_virtual_table(self):
        self.selected['3']['interface'] = False
        self.inherited[0]['selection']['kind'] = 'original-maximally-specific-interface'
        self.inherited[0]['selected_target']['holder'] = 3
        self.assertRaises(ValueError, self.project)

    def test_reject_omitted_and_repeated_inherited_receiver(self):
        missing = self.inherited.pop()
        self.assertRaises(ValueError, self.project)
        self.inherited.extend([missing, missing])
        self.assertRaises(ValueError, self.project)

    def test_reject_changed_retained_prefix(self):
        self.after = self.after.replace('boom_m5\n', 'boom_m6\n', 1)
        self.assertRaises(ValueError, self.project)

    def test_reject_swapped_functional_interface(self):
        self.changes[0]['appended_receiver_types'] = [11]
        self.assertRaises(ValueError, self.project)

    def test_expansion_only_appends_generated_receivers(self):
        before = dict(tables={'1': dict(id=1, resolved_method=70, rows=[dict(receiver=4, target=5, error=0)])},
                      sites={}, symbols=[])
        original = deepcopy(before)
        plan = dict(dispatch={}, tables=self.project(), receivers=[10, 11])
        path = LINK.expand_paths(before, plan)
        self.assertEqual(path['tables']['1']['rows'][-1], dict(receiver=10, target=60, error=0))
        self.assertEqual(before, original)
        plan['tables'][0]['appended'][0]['receiver'] = 4
        self.assertRaises(ValueError, LINK.expand_paths, before, plan)

    def test_virtual_getter_keeps_both_targets_and_rejects_interface_table(self):
        site = dict(label='getter', opcode=182, table=1, resolved_method=70,
                    dispatch=dict(symbolic_owner=3, receiver_constraint=4))
        table = dict(id=1, interface=False, resolved_method=70, array_target=None,
                     rows=[dict(receiver=3, target=70, error=0), dict(receiver=4, target=72, error=0)])
        plan = dict(dispatch={'getter': dict(site=site, table=table)}, tables=[])
        original = dict(tables={}, sites={}, symbols=[])
        path = LINK.expand_paths(original, plan)
        self.assertEqual(path['tables']['1'], table)
        self.assertTrue({'boom_m70', 'boom_m72', 'boom_t3', 'boom_t4'} <= set(path['symbols']))
        self.assertEqual(original, dict(tables={}, sites={}, symbols=[]))
        table['interface'] = True
        self.assertRaises(ValueError, LINK.expand_paths, original, plan)
        site['opcode'] = 183
        self.assertRaises(ValueError, LINK.expand_paths, original, plan)

    def test_reject_conflicting_adapter_table(self):
        site = dict(label='adapter', opcode=185, table=1, resolved_method=70)
        entry = dict(site=site, table=dict(id=1, interface=True, resolved_method=70))
        original = dict(tables={'1': dict(id=1, resolved_method=71)}, sites={}, symbols=[])
        plan = dict(dispatch={'adapter': entry}, tables=[])
        self.assertRaises(ValueError, LINK.expand_paths, original, plan)


if __name__ == '__main__':
    unittest.main()
