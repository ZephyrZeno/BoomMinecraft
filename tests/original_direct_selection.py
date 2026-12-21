"""Check compact direct-call selections against both diagnostic banks."""
from copy import deepcopy
import unittest

from management_library import load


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
