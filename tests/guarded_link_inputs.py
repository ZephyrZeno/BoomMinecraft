"""Link a mixed set of assembled and cached components into a guarded image."""
from copy import deepcopy
from hashlib import sha256
import unittest

from management_library import load


G = load('guarded-link-inputs')
DIGEST = sha256(G.STACK.STACK_CHECK).hexdigest()


def obj(name):
    return dict(path=name + '.obj', digest=dict(size=40, sha256=sha256(name.encode()).hexdigest()))


def policy(count):
    return dict(helper_sha256=DIGEST, sites=count, registers=dict(rcx=count),
                fast_depth=G.STACK.FAST_DEPTH, max_depth=G.STACK.MAX_DEPTH,
                min_remaining=G.STACK.MIN_REMAINING)


class GuardedLinkInputs(unittest.TestCase):
    def setUp(self):
        self.old = dict(verified=True, objects=[obj(k) for k in ('a', 'b', 'c', 'helper')], sites=5,
                        changes=[dict(index=0, object=obj('a'), policy=policy(3)),
                                 dict(index=2, object=obj('c'), policy=policy(2)),
                                 dict(index=None, object=obj('helper'),
                                      policy=dict(sites=0, projected_sha256=DIGEST))])
        self.rows = [
            dict(role='factory', object=obj('f'), policy=policy(4)),
            dict(role='table', previous=obj('b'), object=obj('t')),
            dict(role='methods', object=obj('m'), policy=policy(6)),
            dict(role='cached', previous=obj('a'), object=obj('a2'), policy=policy(3))]
        self.required = [r['role'] for r in self.rows]
        self.new = ['methods', 'factory']

    def build(self):
        return G.compose(self.old, self.rows, required_roles=self.required, additions=self.new)

    def test_helper_follows_new_objects_and_indices_follow_link_order(self):
        previous = deepcopy(self.old)
        result = self.build()
        self.assertEqual(self.old, previous)
        self.assertEqual(result['sites'], 15)
        self.assertEqual([r['index'] for r in result['changes']], [0, 2, 3, 4, None])
        self.assertEqual(result['objects'], [obj(n) for n in ('a2', 't', 'c', 'm', 'f', 'helper')])
        self.assertEqual(result['changes'][1], self.old['changes'][1])
        self.assertEqual(result['selection']['replaced_roles'], ['cached', 'table'])

    def test_missing_required_component(self):
        self.rows.pop()
        self.assertRaises(ValueError, self.build)

    def test_additions_need_explicit_order(self):
        self.new.pop()
        self.assertRaises(ValueError, self.build)

    def test_reject_new_object_alias_even_of_replaced_input(self):
        self.rows[0]['object'] = obj('A')
        self.assertRaises(ValueError, self.build)

    def test_reject_duplicate_slot_or_helper_replacement(self):
        for target in ('a', 'helper'):
            self.rows[1]['previous'] = obj(target)
            self.assertRaises(ValueError, self.build)

    def test_reject_stale_predecessor_digest(self):
        self.rows[1]['previous']['digest'] = obj('older')['digest']
        self.assertRaises(ValueError, self.build)

    def test_reject_dropped_guard_or_changed_method_inventory(self):
        for value in (None, policy(4), dict(policy(3), registers=dict(rbx=3))):
            self.rows[-1]['policy'] = value
            self.assertRaises(ValueError, self.build)

    def test_reject_different_depth_or_helper_policy(self):
        for change in (dict(min_remaining=1), dict(helper_sha256='f' * 64), dict(max_depth=999)):
            self.rows[0]['policy'] = dict(policy(4), **change)
            self.assertRaises(ValueError, self.build)

    def test_reject_mismatched_guard_total_or_register_count(self):
        self.old['sites'] += 1
        self.assertRaises(ValueError, self.build)
        self.old['sites'] -= 1
        self.rows[0]['policy']['registers']['rcx'] += 1
        self.assertRaises(ValueError, self.build)

    def test_duplicate_new_role(self):
        self.rows[0]['role'] = self.rows[2]['role']
        self.assertRaises(ValueError, self.build)
