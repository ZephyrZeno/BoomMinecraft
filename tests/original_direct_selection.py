"""Check compact direct-call selections against both diagnostic banks."""
from copy import deepcopy
from hashlib import sha256
from io import BytesIO
import json
import unittest
import zipfile

from management_library import load
from original_string_literals_linked import class_file


D = load('original-direct-selection')


class DirectSelection(unittest.TestCase):
    def setUp(self):
        self.parent = dict.fromkeys(D.PATCH.SOURCE.IDENTITIES, 'locked')
        self.parent.update(selected_methods={}, selected_function_sha256={}, requested_method_roots=[],
                           exports=[], unprovided_diagnostic_symbols=['boom_m1', 'boom_m9'],
                           selected_classes=[dict(class_id=4, name='Example', source_sha256='a' * 64, fields=[])])
        self.roots = []
        self.methods = []
        self.blocks = {}
        for uid, name, desc in [(1, 'create', '()LExample;'), (2, '<init>', '()V')]:
            method = dict(UID=uid, name=name, descriptor=desc, access=1, Code_SHA256=str(uid) * 64)
            origin = dict(loader='bootstrap', sha256='a' * 64)
            self.roots.append(dict(method, ClassID=4, Class='Example', owner='Example', loader='bootstrap',
                                   already_selected_Code=False, origin=origin))
            self.methods.append(dict(method, Class=4, Class_SHA256='a' * 64, declared_slot=uid - 1,
                                     bindings=[], deferred_types=[], original_handlers=[]))
            self.blocks[uid] = {s: f'{s} PROC\n ret\n{s} ENDP\n'
                                for s in (f'boom_m{uid}', f'boom_m{uid}_body')}
        self.request = dict(verified=True, selection='base', original_method_roots=self.roots,
                            deferred_UIDs=[], dispatch_rows_pruned=False,
                            required_interface_sites=[], required_interface_tables=[])
        self.ordinary = dict(verified=True, retired=[dict(symbol='boom_m1', ordinary_factory=False)])
        self.ctors = dict(verified=True, retired=[dict(UID=2, symbol='boom_m2', Class=4, slot=1,
                          original_Class_SHA256='a' * 64, original_Code_SHA256='2' * 64,
                          descriptor='()V', Java_implementation_supplied=False)])

    def read(self, ref):
        self.assertEqual(ref, 'base')
        return self.parent

    def create(self):
        return D.create('base', self.request, self.methods, self.blocks,
                        ordinary=self.ordinary, constructors=self.ctors, read=self.read)

    def test_both_banks_round_trip_without_replacing_parent_maps(self):
        before = deepcopy(self.parent)
        patch = self.create()
        selection = D.PATCH.restore(patch, read=self.read)
        self.assertEqual(self.parent, before)
        self.assertEqual(selection['exports'], ['boom_m1', 'boom_m2'])
        self.assertEqual(selection['unprovided_diagnostic_symbols'], ['boom_m9'])
        self.assertEqual(selection['selected_methods']['2']['name'], '<init>')
        self.assertEqual(len(selection['selected_function_sha256']), 4)
        self.assertEqual(patch['retired'], ['boom_m1'])
        self.assertFalse(patch['classes'] or patch['pending'])

    def test_missing_body_and_duplicate_registration(self):
        body = self.blocks[2].pop('boom_m2_body')
        self.assertRaises(ValueError, self.create)
        self.blocks[2]['boom_m2_body'] = body
        self.parent['selected_function_sha256']['boom_m2_body'] = 'b' * 64
        self.assertRaises(ValueError, self.create)

    def test_wrong_constructor_slot_or_digest(self):
        self.ctors['retired'][0]['slot'] = 0
        self.assertRaises(ValueError, self.create)
        self.ctors['retired'][0].update(slot=1, original_Code_SHA256='1' * 64)
        self.assertRaises(ValueError, self.create)

    def test_selection_must_cover_exact_retirement_sets(self):
        self.ordinary['retired'].append(dict(symbol='boom_m2', ordinary_factory=False))
        self.assertRaises(ValueError, self.create)
        self.ordinary['retired'].pop()
        self.ctors['retired'].clear()
        self.assertRaises(ValueError, self.create)

    def test_different_class_or_transformation(self):
        self.roots[0]['origin']['transformed'] = True
        self.assertRaises(ValueError, self.create)
        self.roots[0]['origin'].pop('transformed')
        self.parent['selected_classes'][0]['source_sha256'] = 'd' * 64
        self.assertRaises(ValueError, self.create)

    def test_new_handler_or_dispatch_requires_full_selection(self):
        self.methods[1]['original_handlers'] = [{}]
        self.assertRaises(ValueError, self.create)
        self.methods[1]['original_handlers'].clear()
        self.request['required_interface_tables'] = [9]
        self.assertRaises(ValueError, self.create)

    def test_tampered_patch_or_changed_parent(self):
        patch = self.create()
        patch['additions']['selected_methods']['2']['name'] = 'unrelated'
        self.assertRaises(ValueError, D.PATCH.restore, patch, read=self.read)
        self.request['selection'] = 'other'
        self.assertRaises(ValueError, self.create)


class DirectStrings(unittest.TestCase):
    def setUp(self):
        # Two loads use the same resolver but have different instruction widths.
        code = bytes.fromhex('12 09 57 13 00 09 57 b1')
        blob = class_file(code, b'hi')
        digest = sha256(blob).hexdigest()
        origin = dict(loader='bootstrap', sha256=digest)
        self.originals = {3: (dict(name='Example', id=3, origin=origin, method_ids=[41]), blob)}
        self.parent = dict.fromkeys(D.PATCH.SOURCE.IDENTITIES, 'locked')
        self.parent.update(selected_methods={}, selected_function_sha256={}, requested_method_roots=[],
                           exports=[], unprovided_diagnostic_symbols=['boom_m41', 'boom_m42'],
                           selected_classes=[dict(class_id=3, name='Example', source_sha256=digest, fields=[])])
        root = dict(UID=41, name='run', descriptor='()V', access=9, Code_SHA256=sha256(code).hexdigest())
        self.request = dict(verified=True, selection='parent', deferred_UIDs=[], dispatch_rows_pruned=False,
                            required_interface_sites=[], required_interface_tables=[],
                            original_method_roots=[dict(root, ClassID=3, Class='Example', owner='Example',
                                                        origin=origin, loader='bootstrap', already_selected_Code=False)])
        label = 'boom_batch_literal_load_3_9'
        binding = dict(kind='string_literal_resolution', caller_class=3, caller_method=41, constant=9,
                       resolved_method=None, descriptor='Ljava/lang/String;', label=label, protocol='java/lang/String')
        self.method = dict(root, Class=3, Class_SHA256=digest, declared_slot=0, Code_hex=code.hex(),
                           bindings=[dict(binding, opcode=op) for op in (18, 19)], emitted_PCs=[0, 2, 3, 6, 7],
                           deferred_types=[], original_handlers=[])
        self.units = [dict(UID=41, complete_COFF_equal=True, imports=[label, 'boom_trace_enter'])]
        self.procs = {41: {s: f'{s} PROC\n ret\n{s} ENDP\n' for s in ('boom_m41', 'boom_m41_body')}}
        self.arguments = dict(ordinary=dict(verified=True, retired=[dict(symbol='boom_m41', ordinary_factory=False)]),
                              constructors=dict(verified=True, retired=[]), read=lambda _: self.parent)
        self.alias = dict(class_id=3, constant=9, symbol=label, canonical=0)
        self.entry = dict(id=0, utf16=[104, 105], java_hash=3329)

    def create(self):
        index = BytesIO()
        with zipfile.ZipFile(index, 'w') as archive:
            archive.writestr('bindings.jsonl', json.dumps(self.alias))
            archive.writestr('canonical.jsonl', json.dumps(self.entry))
        metadata = dict(abi=1, compact_strings=True, canonical_strings=1, root_cells=2, entry_page_size=256)
        return D.create_with_strings('parent', self.request, [self.method], self.procs, originals=self.originals,
                                     metadata=metadata, index=index, units=self.units, **self.arguments)

    def test_distinct_load_positions_reuse_one_import(self):
        before = deepcopy(self.parent)
        patch, calls = self.create()
        self.assertEqual(self.parent, before)
        self.assertEqual([(row['PC'], row['end_PC'], row['canonical']) for row in calls], [(0, 2, 0), (3, 6, 0)])
        result = D.PATCH.restore(patch, read=self.arguments['read'])
        self.assertEqual(result['unprovided_diagnostic_symbols'], ['boom_m42'])
        self.assertFalse(patch['classes'])
        self.assertEqual(result['exports'], ['boom_m41'])

    def test_plain_direct_mode_still_rejects_unverified_literals(self):
        self.assertRaises(ValueError, D.create, 'parent', self.request, [self.method], self.procs, **self.arguments)

    def test_missing_or_unrelated_resolver_import(self):
        label = self.alias['symbol']
        for imports in ([], [label, 'boom_batch_literal_load_3_8']):
            self.units[0]['imports'] = imports
            self.assertRaisesRegex(ValueError, 'caller imports', self.create)

    def test_unpaired_or_different_object(self):
        self.units[0]['complete_COFF_equal'] = False
        self.assertRaises(ValueError, self.create)
        self.units[0].update(UID=42, complete_COFF_equal=True)
        self.assertRaises(ValueError, self.create)

    def test_non_string_binding_is_not_admitted(self):
        self.method['bindings'][1]['kind'] = 'literal_resolution'
        self.assertRaises(ValueError, self.create)

    def test_missing_repeat_or_changed_original_instruction(self):
        self.method['bindings'].pop()
        self.assertRaises(ValueError, self.create)
        self.method['Code_hex'] = 'b1'
        self.assertRaises(ValueError, self.create)

    def test_changed_utf16_or_alias(self):
        self.entry['utf16'][0] = 105
        self.assertRaises(ValueError, self.create)
        self.entry['utf16'][0] = 104
        self.alias['canonical'] = 1
        self.assertRaises(ValueError, self.create)
