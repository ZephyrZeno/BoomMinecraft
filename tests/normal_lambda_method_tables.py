"""The normal pool excludes constructors even though generated method IDs include them."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location(
    'lambda_method_tables', Path(__file__).resolve().parents[1] / 'scripts/normal-lambda-method-tables.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class MethodTables(unittest.TestCase):
    def setUp(self):
        self.virtual = dict(original_Class_count=3, original_method_capacity=10,
                            normal_method_rows=4, rows=[[i, 1, i, 0, 0, 0] for i in range(10)])
        self.targets = dict(original_Class_count=3, original_method_capacity=10,
                            row_counts=dict(ready=0, pending=1, gap=0),
                            rows=[[5, 1, 1, 2, None, 'boom_m5']])
        self.before = 'boom_normal_method_pool DWORD 04E4D5448h,1,3,7\n'
        self.after = 'boom_normal_method_pool DWORD 04E4D5448h,1,5,11\n'
        self.namespace = dict(old_type_capacity=3, old_method_capacity=10, type_capacity=5,
                              method_capacity=16, new_normal_additions=[])
        self.members = dict(baseline=dict(normal_method_rows=7, type_capacity=3, method_capacity=10, MHCT_rows=1),
                            constructors_excluded_from_NMTH_and_MHCT=True, NMTH_rows=[], MHCT_rows=[], members=[],
                            required_new_compiled_raw_entries=[], new_type_capacity=5, new_method_capacity=16)
        self.populate()

    def populate(self, comparator=None):
        for cid in (3, 4):
            record = dict(type_id=cid, methods=[], contract=dict(sam_name='apply'))
            self.namespace['new_normal_additions'].append(record)
            methods = [(4098, '<init>', '()V'), (4105, '$capture', '()LF;'), (4113, 'apply', '(LO;)LO;')]
            if cid == 4 and comparator is not None:
                plan, methods = comparator
                record['contract'] = plan
            for slot, (access, name, descriptor) in enumerate(methods):
                uid = 10 + (cid - 3) * 3 + slot
                code = f'{uid:064x}'
                record['methods'].append(dict(id=uid, class_id=cid, name=name, descriptor=descriptor,
                                              access=access, code_sha256=code))
                self.members['members'].append(dict(type_id=cid, declared_slot=slot, name=name, access=access,
                                                    descriptor=descriptor, Code_SHA256=code))
                if not slot:
                    continue
                rows = self.members['NMTH_rows']
                rows.append(dict(ordinal=7 + len(rows), owner=cid, slot=slot, modifiers=access, name=name))
                self.members['MHCT_rows'].append(dict(UID=uid, holder=cid, modifiers=access, state=1,
                                                      entry=f'boom_m{uid}', pending=None))
                self.members['required_new_compiled_raw_entries'].append(f'boom_m{uid}')
        self.exports = set(self.members['required_new_compiled_raw_entries'])

    def project(self):
        return M.project(self.namespace, self.members, self.virtual, self.targets,
                         self.before, self.after, self.exports)

    def test_live_count_and_independent_nonconstructor_rows(self):
        old = deepcopy((self.namespace, self.members, self.virtual, self.targets))
        left, right = self.project()
        self.assertEqual((self.namespace, self.members, self.virtual, self.targets), old)
        self.assertEqual(left['normal_method_rows'], 11)
        self.assertEqual(len(left['rows']), 16)
        self.assertEqual([r[0] for r in right['rows']], [5, 11, 12, 14, 15])
        self.assertEqual(right['row_counts'], dict(ready=4, pending=1, gap=0))

    def mixed(self):
        from serializable_comparator import S, integer_contract
        plan = integer_contract()
        self.namespace.update(method_capacity=17, new_normal_additions=[])
        self.members.update(new_method_capacity=17, NMTH_rows=[], MHCT_rows=[], members=[],
                            required_new_compiled_raw_entries=[])
        self.after = self.after.replace('5,11', '5,12')
        self.populate((plan, S.declarations(plan['factory_descriptor'])))
        return self.namespace['new_normal_additions'][-1]

    def test_mixed_cohort_retains_private_hook_and_excludes_both_constructors(self):
        self.mixed()
        left, right = self.project()
        self.assertEqual((len(left['rows']), left['normal_method_rows']), (17, 12))
        self.assertEqual([row[0] for row in right['rows']], [5, 11, 12, 14, 15, 16])
        self.assertEqual(self.members['NMTH_rows'][-1]['name'], 'writeReplace')
        self.assertEqual(right['rows'][-1][2] & 7, 2)

    def test_hook_requires_exact_comparator_declarations(self):
        record = self.mixed()
        original = deepcopy(record)
        for change in [dict(name='replace'), dict(access=4113), dict(descriptor='()V')]:
            record['methods'][-1] = dict(original['methods'][-1], **change)
            with self.subTest(change=change):
                self.assertRaises(ValueError, M._declarations, record)
        record['methods'] = original['methods']
        record['contract'] = dict(sam_name='compare')
        self.assertRaises(ValueError, M._declarations, record)
        record['contract'] = original['contract']
        record['methods'].pop()
        self.assertRaises(ValueError, M._declarations, record)

    def test_reject_missing_entry_even_when_body_exists(self):
        self.exports.remove('boom_m14')
        self.exports.add('boom_m14_body')
        self.assertRaises(ValueError, self.project)

    def test_reject_wrong_or_duplicate_header_and_stale_counts(self):
        header = self.after
        for changed in (header + header, '', header.replace('5,11', '4,11'), header.replace('5,11', '5,9')):
            self.after = changed
            self.assertRaises(ValueError, self.project)
        self.after = header
        self.members['baseline']['normal_method_rows'] = 4
        self.assertRaises(ValueError, self.project)

    def test_reject_reordered_or_missing_rows(self):
        for field in ('members', 'MHCT_rows', 'NMTH_rows'):
            with self.subTest(field=field):
                saved = self.members[field]
                self.members[field] = saved[::-1]
                self.assertRaises(ValueError, self.project)
                self.members[field] = saved[:-1]
                self.assertRaises(ValueError, self.project)
                self.members[field] = saved

    def test_reject_altered_declaration_or_generated_id(self):
        record = self.namespace['new_normal_additions'][1]
        original = record['methods'][2]
        for key, value in [('code_sha256', '0' * 64), ('access', 4105), ('class_id', 3), ('id', 12)]:
            with self.subTest(key=key):
                record['methods'][2] = dict(original, **{key: value})
                self.assertRaises(ValueError, self.project)

    def test_reject_constructor_as_normal_target(self):
        self.members['MHCT_rows'][0].update(UID=10, entry='boom_m10')
        self.assertRaises(ValueError, self.project)


if __name__ == '__main__':
    unittest.main()
