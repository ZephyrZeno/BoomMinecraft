"""Original code must reach both generated factories and the installed interface table."""
from copy import deepcopy
import unittest

from management_library import load


CHECK = load('original-callback-batch-linked')


class CallbackBatch(unittest.TestCase):
    def setUp(self):
        self.methods = [dict(UID=42, Class=10, emitted_PCs=[0, 5, 10, 15, 20, 23],
                             Code_hex='ba00010000b900050100ba00020000b900050100b80006b1')]
        steps, uses, sites = [], [], []
        label = 'boom_batch_call_10_5_185'
        for pc, cp, factory in [(0, 1, 71), (10, 2, 74)]:
            site = dict(caller=42, PC=pc, end_PC=pc + 5, label=f'boom_batch_call_10_{cp}_186')
            sites.append(dict(site, factory=factory))
            steps.append(dict(site, kind='invokedynamic', opcode=186, operand={'Constant': cp}))
            use = dict(caller=42, PC=pc + 5, end_PC=pc + 10, opcode=185, label=label)
            uses.append(use)
            steps.append(dict(use, kind='interface-dispatch', constant=5))
        steps.append(dict(caller=42, PC=20, end_PC=23, opcode=184, label='boom_m66',
                          kind='selected', target=66, constant=6))
        table = dict(id=7, resolved_method=13, interface=True, rows=[], array_target=None)
        consumer = dict(label=label, opcode=185, table=7, resolved_method=13,
                        dispatch=dict(symbolic_owner=21, receiver_constraint=21))
        dispatch = dict(positions=uses, sites={label: consumer}, tables={'7': table})
        self.batch = dict(steps=steps, dispatch=dispatch)
        rows = [dict(receiver=51, target=72), dict(receiver=52, target=75)]
        self.moves = [dict(table=deepcopy(table), sites=deepcopy(uses), receivers=deepcopy(rows))]
        change = dict(id=7, method=13, old_rows=0, new_rows=2, appended=rows)
        targets = [(70, 'boom_m1'), (71, 'boom_m70'), (72, 'boom_m61'),
                   (73, 'boom_m1'), (74, 'boom_m73'), (75, 'boom_m62')]
        self.plan = dict(receivers=[51, 52], targets=targets, sites=sites, dispatch={}, tables=[change])

    def prepare(self):
        return CHECK.prepare(self.methods, self.batch, self.plan, self.moves)

    def test_both_bridges_and_repeated_use_without_mutating_original(self):
        before = deepcopy(self.batch)
        runtime, symbols = self.prepare()
        self.assertEqual(self.batch, before)
        self.assertEqual(runtime['tables']['7']['rows'], [dict(receiver=51, target=72, error=0),
                                                        dict(receiver=52, target=75, error=0)])
        self.assertTrue({'boom_m61', 'boom_m62', 'boom_m66', 'boom_m72', 'boom_m75_body',
                         'boom_lambda_failure_root51', 'boom_class52', 'boom_batch_vtable7',
                         'boom_batch_call_10_1_186', 'boom_batch_call_10_2_186'} <= symbols)

    def test_same_factory_at_two_offsets(self):
        self.methods[0]['Code_hex'] = self.methods[0]['Code_hex'].replace('ba0002', 'ba0001')
        self.batch['steps'][2].update(operand={'Constant': 1}, label='boom_batch_call_10_1_186')
        self.plan['sites'][1].update(label='boom_batch_call_10_1_186', factory=71)
        self.plan['targets'] = self.plan['targets'][:3]
        self.plan['receivers'].pop()
        self.moves[0]['receivers'].pop()
        self.plan['tables'][0]['appended'].pop()
        self.plan['tables'][0]['new_rows'] = 1
        runtime, symbols = self.prepare()
        self.assertEqual(len(runtime['positions']), 2)
        self.assertNotIn('boom_batch_call_10_2_186', symbols)

    def test_lost_direct_call(self):
        self.batch['steps'].pop()
        self.assertRaisesRegex(ValueError, 'coverage', self.prepare)

    def test_same_constant_with_different_label(self):
        self.batch['steps'][2]['label'] = self.batch['steps'][0]['label']
        self.assertRaisesRegex(ValueError, 'factory call', self.prepare)

    def test_swapped_bridge_targets(self):
        rows = self.plan['tables'][0]['appended']
        rows[0]['target'], rows[1]['target'] = rows[1]['target'], rows[0]['target']
        self.assertRaisesRegex(ValueError, 'installed callback targets', self.prepare)

    def test_repeated_factory_position(self):
        self.plan['sites'].append(self.plan['sites'][0])
        self.assertRaisesRegex(ValueError, 'plan differs', self.prepare)

    def test_missing_consumer_position(self):
        self.moves[0]['sites'].pop()
        self.assertRaisesRegex(ValueError, 'SAM consumer', self.prepare)

    def test_move_repeated(self):
        self.moves.append(deepcopy(self.moves[0]))
        self.assertRaisesRegex(ValueError, 'SAM table', self.prepare)

    def test_original_table_already_modified(self):
        self.batch['dispatch']['tables']['7']['rows'].append(dict(receiver=51, target=72, error=0))
        self.assertRaisesRegex(ValueError, 'SAM table', self.prepare)

    def test_missing_symbol_stops_before_reading_image(self):
        _, symbols = self.prepare()
        symbols.remove('boom_m75_body')
        self.assertRaisesRegex(ValueError, 'symbols', CHECK.verify, None, dict.fromkeys(symbols), None,
                               self.methods, self.batch, self.plan, self.moves, None)
