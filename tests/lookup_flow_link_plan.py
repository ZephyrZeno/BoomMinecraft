"""Checks for varying numbers of templates, assigned slots, and linked calls."""
from pathlib import Path
import copy
import importlib.util
import unittest


path = Path(__file__).resolve().parents[1]/'scripts/lookup-flow-link-plan.py'
spec = importlib.util.spec_from_file_location('flow_link_tests', path)
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)
archive_spec = importlib.util.spec_from_file_location('flow_archive_tests',
                                                     path.with_name('lookup-flow-archive-source.py'))
A = importlib.util.module_from_spec(archive_spec)
archive_spec.loader.exec_module(A)


class ArchiveTests(unittest.TestCase):
    def read(self, ref):
        return self.sources[ref]

    def checked(self, ref):
        if ref not in self.sources:
            raise ValueError('Missing names file')

    def test_archive_names_from_latest_named_extension(self):
        self.sources = {'new': dict(verified=True, outputs=dict(archive_names='extended'),
                                    parent_family='unused'), 'extended': b'new names'}
        self.assertEqual(A.archive_names(self, 'new'), ('extended', ['new', 'extended']))

    def test_retain_archive_names_across_hidden_extensions(self):
        self.sources = {'second': dict(verified=True, outputs={}, previous_Source='first'),
                        'first': dict(verified=True, outputs={}, previous_loading_Source='named'),
                        'named': dict(verified=True, outputs=dict(archive_names='names')), 'names': b'names'}
        self.assertEqual(A.archive_names(self, 'second'), ('names', ['second', 'first', 'named', 'names']))

    def test_original_archive_family(self):
        self.sources = {'base': dict(verified=True, outputs={}, parent_family='family'),
                        'family': dict(archive_Source='archive'),
                        'archive': dict(outputs=dict(names='names')), 'names': b'original'}
        self.assertEqual(A.archive_names(self, 'base'), ('names', ['base', 'family', 'archive', 'names']))

    def test_archive_history_must_resolve(self):
        for change in (dict(previous_Source='current'), dict(verified=False),
                       dict(outputs=dict(archive_names='missing')), dict(outputs=dict(archive_names=None))):
            self.sources = {'current': dict(verified=True, outputs={}, previous_Source='prior'),
                            'prior': dict(verified=True, outputs=dict(archive_names='names')), 'names': b'old'}
            self.sources['current'].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                A.archive_names(self, 'current')

    def batch(self, count):
        self.sources = {}
        groups, slots, compiled = [], [], []
        for i in range(count):
            index = 98+i
            types = list(range(100+i*2, 102+i*2))
            selected = [dict(template_index=index, type_id=t, definition_profile='flow') for t in types]
            item = dict(family='typed', request_group=f'request_{i}')
            group = dict(item, namespace=i, profile='flow')
            local = dict(class_file=f'class_{i}', slots=selected)
            self.sources[i] = copy.deepcopy(local)
            slots.extend(selected)
            groups.append(dict(local, template_index=index, group=group))
            compiled.append(dict(item, template_index=index, types=types, class_file=local['class_file']))
        return groups, dict(slots=copy.deepcopy(slots)), dict(groups=compiled), dict(groups=count, slots=len(slots))

    def test_all_templates_of_one_family(self):
        for count in (1, 2, 3, 11):
            self.assertEqual(A.profiles(self, *self.batch(count)),
                             {98+i: 'flow' for i in range(count)})

    def test_wrong_input_or_profile(self):
        for changes in (dict(namespace=0), dict(family='other'), dict(request_group='request_0'),
                        dict(profile='other')):
            args = self.batch(3)
            args[0][1]['group'].update(changes)
            with self.assertRaises(ValueError):
                A.profiles(self, *args)

    def test_foreign_class_or_reordered_types(self):
        for changes in (dict(template_index=100), dict(types=[103, 102]), dict(class_file='class_0')):
            args = self.batch(3)
            args[2]['groups'][1].update(changes)
            with self.assertRaises(ValueError):
                A.profiles(self, *args)
        args = self.batch(3)
        self.sources[1]['class_file'] = 'class_0'
        with self.assertRaises(ValueError):
            A.profiles(self, *args)

    def test_incomplete_or_reordered_projection(self):
        for key in ('groups', 'slots', 'compiled', 'order', 'count'):
            groups, ns, compiled, plan = self.batch(3)
            if key == 'groups':
                groups.pop()
            elif key == 'slots':
                ns['slots'].pop()
            elif key == 'compiled':
                compiled['groups'].pop()
            elif key == 'order':
                ns['slots'].reverse()
            else:
                plan['groups'] = 2
            with self.assertRaises(ValueError):
                A.profiles(self, groups, ns, compiled, plan)

    def test_duplicate_template_cannot_overwrite_profile(self):
        groups, ns, compiled, plan = self.batch(3)
        groups[1]['template_index'] = compiled['groups'][1]['template_index'] = 98
        for s in groups[1]['slots']+self.sources[1]['slots']+ns['slots'][2:4]:
            s['template_index'] = 98
        with self.assertRaises(ValueError):
            A.profiles(self, groups, ns, compiled, plan)


def slot(caller, pcs):
    return dict(definition=dict(runtime_type_id=caller), call_sites=[dict(
        constant=22, label='site_'+str(caller), mode=2, source_opcode=182,
        caller_type_id=caller, user_parameter_type_ids=[5], user_argument_count=1,
        return_type_id=5, occurrences=[dict(method_ordinal=0, PC=pc, opcode=182) for pc in pcs])])


def example(count):
    types = list(range(30, 30+count))
    slots = [slot(t, [1, 7] if t % 2 else [3]) for t in types]
    calls = F.packets(slots, 'typed', types)
    additions = [dict(role=f'{name}{i}', object=f'object_{name}_{i}')
                 for i in types for name in ('methods', 'support')]
    changes = [dict(row, previous=None, complete_COFF_equal=True) for row in additions]
    changes.append(dict(role='old', object='updated', previous='prior', complete_COFF_equal=True))
    plan = dict(verified=True, parent=10, namespace=90, groups=count, slots=len(slots),
                additions=additions, parent_objects=2, calls=calls,
                occurrences=sum(len(s['original_call_PCs']) for s in calls))
    build = dict(verified=True, parent=10, namespace=90, changed_units=changes,
                 added_object_count=len(additions), objects=['retained']+[x['object'] for x in changes])
    linked = [dict(copy.deepcopy(call), RVA=64+i*64) for i, call in enumerate(calls)]
    return plan, build, linked


class LinkPlanTests(unittest.TestCase):
    def test_counts_are_derived_from_the_batch(self):
        for n in (1, 2, 3, 11):
            plan, build, linked = example(n)
            build['changed_units'].reverse()
            result = F.check_image(plan, build, linked[::-1])
            self.assertEqual((result['groups'], result['added_objects'], result['packets'],
                              result['occurrences']), (n, 2*n, n, n+n//2))
            self.assertFalse(result['full_game_ready'])

    def test_constant_indices_belong_to_their_caller(self):
        rows = F.packets([slot(20, [10]), slot(21, [10, 20])], 'typed', [20, 21])
        self.assertEqual([(r['caller'], r['CP']) for r in rows], [(20, 22), (21, 22)])
        self.assertEqual([p['PC'] for p in rows[1]['original_call_PCs']], [10, 20])

    def test_reject_callers_and_position_collisions(self):
        for slots, assigned in [([slot(1, [1])], [2]), ([slot(1, [2, 2])], [1]),
                                ([slot(1, [])], [1]), ([slot(1, [5])]*2, [1, 1])]:
            with self.assertRaises(ValueError):
                F.packets(slots, 'typed', assigned)
        for cp, pc in [(22, 8), (23, 5)]:
            first = slot(1, [5])
            other = slot(1, [pc])['call_sites'][0]
            other['constant'] = cp
            first['call_sites'].append(other)
            with self.assertRaises(ValueError):
                F.packets([first], 'typed', [1])

    def test_wrong_site_shape(self):
        for changes in (dict(caller_type_id=2), dict(source_opcode=184), dict(mode=1),
                        dict(constant=0), dict(user_argument_count=2)):
            item = slot(1, [4])
            item['call_sites'][0].update(changes)
            with self.assertRaises(ValueError):
                F.packets([item], 'typed', [1])

    def test_machine_unit_must_be_added_once(self):
        for changes in (dict(previous='foreign'), dict(role='old'), dict(object='new'),
                        dict(complete_COFF_equal=False)):
            plan, build, linked = example(3)
            build['changed_units'][0].update(changes)
            with self.assertRaises(ValueError):
                F.check_image(plan, build, linked)

    def test_link_selection_must_contain_the_planned_objects(self):
        for value in ('wrong', 'object_methods_30'):
            plan, build, linked = example(2)
            build['objects'][2] = value
            with self.assertRaises(ValueError):
                F.check_image(plan, build, linked)

    def test_wrong_image(self):
        for changes in (dict(verified=False), dict(diagnostic_only=True), dict(namespace=80),
                        dict(parent=11), dict(added_object_count=4)):
            plan, build, linked = example(3)
            build.update(changes)
            with self.assertRaises(ValueError):
                F.check_image(plan, build, linked)

    def test_every_packet_belongs_to_its_original_caller(self):
        for changes in (dict(label='site_31'), dict(CP=99), dict(caller=31), dict(RVA=128), dict(RVA=0),
                        dict(return_type=6), dict(user_count=2), dict(original_call_PCs=[]), dict(family='long')):
            plan, build, linked = example(3)
            linked[0].update(changes)
            with self.assertRaises(ValueError):
                F.check_image(plan, build, linked)

    def test_repeated_site_cannot_drop_one_occurrence(self):
        plan, build, linked = example(3)
        linked[1]['original_call_PCs'].pop()
        with self.assertRaises(ValueError):
            F.check_image(plan, build, linked)
        with self.assertRaises(ValueError):
            F.check_image(plan, build, linked[:1])


if __name__ == '__main__':
    unittest.main()
