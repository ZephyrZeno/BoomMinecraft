"""Synthetic bank extension tests. No installed classes or files are required."""
import copy
import importlib.util
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location('test_lookup_tables',
    Path(__file__).resolve().parents[1]/'scripts/lookup-hidden-tables-source.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class Extension(unittest.TestCase):
    def setUp(self):
        self.names = ['previous', 'java/lang/invoke/LambdaForm$DMH', 'java/lang/invoke/LambdaForm$MH']
        self.old = dict(templates=[dict(index=0)], all_slots=[dict(type_id=10)],
                        all_named_additions=[dict(type_id=11)], all_normal_additions=[dict(type_id=12)])
        policy = dict(profile=1, lookup_type_id=4925, loader_index=0, module_index=0, flags=10,
                      initialize_mask=2, class_data_mode=1, class_data_type_id=4925, class_flags=3,
                      nullable_initializer=0, static_root_cells=1, method_count=2)
        self.bank = dict(templates=copy.deepcopy(self.old['templates']), slots=[dict(type_id=10)],
            model=dict(template_internal_names=self.names[:1], template_policies=[policy],
                       template_sha256s=['0'*64], template_defined_names=self.names[:1],
                       template_definition_sources=[None]))
        self.ns = dict(templates=copy.deepcopy(self.old['templates']), slots=[], lookup_type=4925, flags=10, initialize=1)
        for index, (family, key, _) in enumerate(M.E.B.FAMILIES, 1):
            sha = str(index)*64
            common = dict(definition_profile=family.PROFILE, class_file=dict(digest=dict(sha256=sha)))
            common[key] = 'proof'+str(index)
            self.ns['templates'].append(dict(common, index=index))
            cid = 12+index
            entry = dict(class_id=cid, name='invokeStatic' if index == 1 else 'invoke', id=100+index*2)
            init = dict(class_id=cid, name='<clinit>', id=entry['id']+1)
            self.ns['slots'].append(dict(common, class_id=cid, type_id=cid, template_index=index,
                                        methods=[entry, init], static_field=dict(index=0), source_sha256=sha))
        self.ns['all_slots'] = self.old['all_slots']+self.ns['slots']

    def append(self):
        return M._append(self.bank, self.old, self.ns, self.names)

    def test_sparse_hidden_index(self):
        before = copy.deepcopy((self.bank, self.old, self.ns))
        model, slots = self.append()
        self.assertEqual((self.bank, self.old, self.ns), before)
        self.assertEqual([s['type_id'] for s in slots], [10, 13, 14])
        self.assertEqual([s['class_root_index'] for s in slots[1:]], [13, 14])
        self.assertEqual([s['first_method_uid'] for s in slots[1:]], [102, 104])
        self.assertEqual(model['template_internal_names'], self.names)
        self.assertEqual(model['template_policies'], self.bank['model']['template_policies']*3)

    def test_wrong_proof(self):
        self.ns['slots'][1]['typed_reference_dataflow_source'] = 'proof1'
        with self.assertRaises(ValueError):
            self.append()

    def test_missing_slot(self):
        self.ns['slots'].pop()
        with self.assertRaises(ValueError):
            self.append()

    def test_foreign_owner(self):
        self.ns['slots'][0]['methods'][1]['class_id'] = 14
        with self.assertRaises(ValueError):
            self.append()

    def test_named_collision(self):
        self.old['all_named_additions'][0]['type_id'] = 13
        with self.assertRaises(ValueError):
            self.append()

    def test_original_policy_changed(self):
        self.bank['model']['template_policies'][0]['initialize_mask'] = 1
        with self.assertRaises(ValueError):
            self.append()

    def test_reversed_original_names(self):
        self.names[1:] = reversed(self.names[1:])
        with self.assertRaises(ValueError):
            self.append()

    def test_entry_kind(self):
        self.ns['slots'][1]['methods'][0]['name'] = 'invokeStatic'
        with self.assertRaises(ValueError):
            self.append()


if __name__ == '__main__':
    unittest.main()
