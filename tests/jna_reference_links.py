"""The caller, receiver and reflection checks must cover retained and new entries together."""
from copy import deepcopy
import json
import unittest

import jna_reference_constructor_batch as fixtures
from lookup_field_flow_linked import load


LINK = load('jna-reference-links')


class ReferenceLinks(unittest.TestCase):
    def setUp(self):
        fixture = fixtures.ReferenceConstructors()
        fixture.setUp()
        self.request = fixture.prepare()
        self.old = fixture.selection
        self.current = deepcopy(self.old)
        for root in self.request['original_method_roots']:
            self.current['selected_methods'][str(root['UID'])] = dict(
                class_id=root['ClassID'], name=root['name'], descriptor=root['descriptor'],
                source_sha256=root['origin']['sha256'], code_sha256=root['Code_SHA256'])
        self.source, = self.request['virtual_sites']
        self.label = self.source['site']
        self.site = self.current['selected_dispatch_sites'][self.label] = fixture.site(self.label)
        self.table = self.current['selected_dispatch_tables']['15'] = fixture.dispatch
        self.calls = [dict(caller=20, PC=self.source['PC'], label=self.label, table=15)]
        self.constructors = dict(sites=[dict(index=i, row=row)
                                        for i, row in enumerate(fixture.directory['records'])])

    def plan(self):
        return LINK.plan(self.old, self.current, self.request, self.calls, self.constructors)

    def reuse(self, site=True):
        self.old['selected_dispatch_tables']['15'] = deepcopy(self.table)
        self.source['table_selected'] = True
        if site:
            self.old['selected_dispatch_sites'][self.label] = deepcopy(self.site)
            self.source['site_selected'] = True

    def test_full_table_including_override_and_error(self):
        plan = self.plan()
        self.assertEqual(plan['ordinary'], [21, 40])
        self.assertEqual(plan['targets'], [21, 40])
        self.assertEqual(plan['tables']['15']['rows'][-1]['error'], 4)

    def add_initializer(self):
        self.request['required_class_ids'] = [9]
        self.current['selected_classes'].append(dict(
            class_id=9, source_sha256='host', diagnostic=None,
            initializer=dict(method=90, code_sha256='body', assembly_emitted=True)))
        self.current['selected_methods']['90'] = dict(
            class_id=9, name='<clinit>', descriptor='()V', source_sha256='host', code_sha256='body')

    def test_class_initializer_is_separate_from_virtual_targets(self):
        self.add_initializer()
        plan = self.plan()
        self.assertEqual(plan['initializers'], [90])
        self.assertEqual(plan['targets'], [21, 40])

    def test_reject_unrequested_class(self):
        self.add_initializer()
        self.request['required_class_ids'].clear()
        with self.assertRaises(ValueError):
            self.plan()

    def test_reject_wrong_initializer_body(self):
        self.add_initializer()
        self.current['selected_methods']['90']['code_sha256'] = 'other'
        with self.assertRaises(ValueError):
            self.plan()

    def test_reject_pending_initializer(self):
        self.add_initializer()
        self.current['selected_classes'][-1]['initializer']['assembly_emitted'] = False
        with self.assertRaises(ValueError):
            self.plan()

    def test_new_site_on_existing_table(self):
        self.reuse(site=False)
        self.assertEqual(self.plan()['sites'][self.label], self.site)

    def test_reused_site_after_serialization(self):
        self.reuse()
        self.request = json.loads(json.dumps(self.request))
        self.assertEqual(self.plan()['targets'], [21, 40])

    def test_repeated_calls_share_metadata(self):
        self.calls.append(dict(self.calls[0], PC=19))
        self.request['virtual_sites'].append(dict(self.source, PC=19))
        plan = self.plan()
        self.assertEqual((len(plan['calls']), len(plan['sites']), len(plan['tables'])), (2, 1, 1))

    def test_stale_bytecode(self):
        self.current['selected_methods']['40']['code_sha256'] = 'different'
        with self.assertRaises(ValueError):
            self.plan()

    def test_stale_reflection_slot(self):
        self.constructors['sites'][1]['index'] = 9
        with self.assertRaises(ValueError):
            self.plan()

    def test_duplicate_call_position(self):
        self.calls *= 2
        with self.assertRaises(ValueError):
            self.plan()

    def test_extra_call_position(self):
        self.calls.append(dict(self.calls[0], PC=20))
        with self.assertRaises(ValueError):
            self.plan()

    def test_dropped_error(self):
        self.table['rows'].pop()
        with self.assertRaises(ValueError):
            self.plan()

    def test_dropped_override(self):
        self.table['rows'].pop(1)
        with self.assertRaises(ValueError):
            self.plan()

    def test_duplicate_receiver(self):
        self.table['rows'].append(self.table['rows'][0])
        with self.assertRaises(ValueError):
            self.plan()

    def test_retained_target_changed(self):
        self.reuse()
        self.old['selected_dispatch_tables']['15']['rows'][1]['target'] = 21
        with self.assertRaises(ValueError):
            self.plan()

    def test_retained_site_changed(self):
        self.reuse()
        self.old['selected_dispatch_sites'][self.label]['constant'] += 1
        with self.assertRaises(ValueError):
            self.plan()

    def test_unrelated_table(self):
        self.current['selected_dispatch_tables']['99'] = dict(self.table, id=99)
        with self.assertRaises(ValueError):
            self.plan()


if __name__ == '__main__':
    unittest.main()
