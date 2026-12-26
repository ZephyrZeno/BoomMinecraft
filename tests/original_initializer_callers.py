"""Assembly ownership for original initializer bodies and their retained callbacks."""
from hashlib import sha256
import unittest
from unittest.mock import Mock

from management_library import load

M = load('original-initializer-callers')


def body(uid):
    return f'boom_m{uid}_body PROC\n ret\nboom_m{uid}_body ENDP\n'


def digest(blob):
    return dict(size=len(blob), sha256=sha256(blob).hexdigest())


class Callers(unittest.TestCase):
    def setUp(self):
        self.plan = dict(receivers=[30, 31], execution_inferred=False, traces=[], enclosing=[])
        self.selection = dict(dispatch_rows_pruned=False, selected_methods={}, selected_function_sha256={})
        self.guard = dict(verified=True, objects=[], changes=[])
        self.owners, self.blobs, self.units = {}, {}, {}
        self.read_unit = Mock(side_effect=lambda obj: self.units[obj['path']])
        self.read_source = Mock(side_effect=lambda src: self.blobs[src['path']])
        for i in range(2):
            init, uid = i+10, i+20
            label = f'outer{i}'
            outer = dict(implementation_member=dict(method=uid), binding_label=label,
                         source_instruction=dict(method=init, code_sha256=f'init{i}'))
            self.plan['traces'].append(dict(UID=uid, sites=[dict(caller=uid)]))
            trace = dict(UID=init, sites=[dict(caller=init, label=label)])
            self.plan['enclosing'].append(dict(enclosing=trace, owner=i, outer=dict(contract=outer)))
            self.selection['selected_methods'][str(init)] = dict(class_id=i, name='<clinit>', descriptor='()V',
                                                                 source_sha256=str(i), code_sha256=f'init{i}')
            self.selection['selected_methods'][str(uid)] = dict(class_id=i, name='apply', source_sha256=str(i))
        for key, methods in [('a', [10, 11]), ('b', [20, 21])]:
            # The two independent objects have the same filename.
            obj = dict(path=key+'/actual.obj', digest=digest(key.encode()))
            data = ''.join(body(u) for u in [*methods, 99]).replace('\n', '\r\n').encode()
            source = dict(path=key+'/actual.asm', digest=digest(data))
            policy = dict(original_sha256=source['digest']['sha256'], projected_sha256=key)
            self.guard['objects'].append(obj)
            self.guard['changes'].append(dict(object=obj, policy=policy))
            self.units[obj['path']] = dict(verified=True, object=obj, source=source, plan=dict(assembly=source),
                                            policy=dict(policy), paired_sha256=key, normalized_sha256=key)
            self.blobs[source['path']] = data
            for uid in methods:
                name = f'boom_m{uid}_body'
                self.owners[name] = [obj]
                self.selection['selected_function_sha256'][name] = sha256(body(uid).encode()).hexdigest()

    def collect(self):
        return M.collect(self.plan, self.selection, self.owners, self.guard, self.read_unit, self.read_source)

    def test_nested_callers_share_each_read(self):
        self.assertEqual(self.collect(), {u: body(u) for u in [10, 11, 20, 21]})
        self.assertEqual((self.read_unit.call_count, self.read_source.call_count), (2, 2))

    def test_direct_initializers_need_no_wrappers(self):
        self.plan['traces'] = [p['enclosing'] for p in self.plan.pop('enclosing')]
        self.assertEqual(self.collect(), {u: body(u) for u in [10, 11]})
        self.assertEqual(self.read_unit.call_count, 1)

    def test_missing_initializer_fails_before_loading_assembly(self):
        self.plan['enclosing'].pop()
        with self.assertRaises(ValueError):
            self.collect()
        self.read_source.assert_not_called()

    def test_mismatched_outer_host(self):
        self.plan['enclosing'].reverse()
        with self.assertRaises(ValueError):
            self.collect()

    def test_duplicate_body_owner(self):
        self.owners['boom_m20_body'] *= 2
        with self.assertRaises(ValueError):
            self.collect()

    def test_object_missing_from_guarded_program(self):
        self.guard['objects'].pop()
        with self.assertRaises(ValueError):
            self.collect()

    def test_conflicting_policy(self):
        self.units['b/actual.obj']['policy']['projected_sha256'] = 'stale'
        with self.assertRaises(ValueError):
            self.collect()

    def test_modified_assembly_outside_procedure(self):
        self.blobs['a/actual.asm'] += b'\n'
        with self.assertRaises(ValueError):
            self.collect()

    def test_changed_selected_method(self):
        self.selection['selected_function_sha256']['boom_m11_body'] = 'changed'
        with self.assertRaises(ValueError):
            self.collect()


if __name__ == '__main__':
    unittest.main()
