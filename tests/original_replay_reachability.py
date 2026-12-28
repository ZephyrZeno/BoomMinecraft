"""Original resolution sites constrain launch prefetch without admitting a partial executable."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().parents[1] / 'scripts' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


R = load('original-replay-reachability')
C = load('original-entry-call-batch')


class Scheduling(unittest.TestCase):
    def setUp(self):
        # Missing.run() terminates the normal edge. Its handler calls live().
        code = bytes.fromhex('b80009 b80001 b1 57 b80002 b1')
        handlers = [dict(start=0, end=3, target=7, catch_type=None)]
        pcs = [0, 7, 8, 11]
        self.host = dict(id=0, name='demo/Host', access=1, method_ids=[5, 6, 7],
                         origin=dict(sha256='a' * 64, loader='vanilla-application'))
        self.classes = [self.host]
        methods = [dict(name=name, descriptor='()V', access=9, code=dict(bytes=b'\xb1', handlers=[]))
                   for name in ('entry', 'dead', 'live')]
        methods[0]['code'] = dict(bytes=code, handlers=handlers)
        self.file = SimpleNamespace(name='demo/Host', access=1, methods=methods,
                                    cp=[None] + [(10, 0)] * 9, code=lambda m: m['code'], member=self.member)
        self.failure = dict(kind='missing_class_resolution', caller_method=5, caller_class=0, opcode=184,
                            constant=9, protocol='demo/Missing', descriptor='()V', implemented=False,
                            label='boom_batch_missing_class_0_9_184')
        text = ('boom_m5_body_L0:\n    call boom_batch_missing_class_0_9_184\n'
                'boom_m5_body_L7:\nboom_m5_body_L8:\n    call boom_m7\nboom_m5_body_L11:\n'
                '    call boom_exception_match32\n    cmp DWORD PTR [rsp+96], 8\n'
                '    je boom_m5_body_L7\nboom_m5_body_unhandled:\n')
        self.data = text.encode()
        sha = sha256(self.data).hexdigest()
        self.method = dict(Class=0, UID=5, Class_SHA256=self.host['origin']['sha256'], declared_slot=0,
                           Code_SHA256=sha256(code).hexdigest(), Code_hex=code.hex(), access=9, name='entry',
                           descriptor='()V', emitted_PCs=pcs, reference_maps=[dict(pc=i) for i in pcs],
                           original_handlers=deepcopy(handlers), bindings=[self.failure], assembly_SHA256=sha)
        site = dict(UID=5, Class=0, PC=0, label=self.failure['label'], binding=self.failure,
                    negative_proof_qualified=False)
        self.source = dict(verified=True, Source_only=True, nominal_ids_unchanged=True,
                           complete_classpath_negative_proven=False, unresolved_bridges_implemented=False,
                           method_machine_admitted=False, actual_graph_installed=False, full_game_ready=False,
                           original_methods=[self.method], missing_class_call_sites=[site],
                           failed_methods=[dict(UID=6, diagnostic='Missing interface')])
        self.unit = dict(UID=5, complete_COFF_equal=True, assembly=dict(digest=dict(sha256=sha)),
                         exports=['boom_m5', 'boom_m5_body'], imports=['boom_m7', self.failure['label']])
        self.machine = dict(verified=True, complete_COFF_equal=True, linked=False, executed=False,
                            actual_graph_installed=False, units=[self.unit])

    def lookup(self, loader, name):
        return self.host if name == self.host['name'] else None

    def raw(self, cls):
        return self.file

    def member(self, cp):
        return dict(owner='demo/Missing' if cp == 9 else self.host['name'],
                    name={1: 'dead', 2: 'live', 9: 'run'}[cp], interface=False, descriptor='()V')

    def replay(self):
        return R.Replay(self, [(self.source, self.machine)], lambda ref: self.data)

    def test_resolution_walk_defers_only_a_known_missing_direct_supertype(self):
        replay = self.replay()
        self.file.parent = 'demo/Parent'
        self.file.interfaces = ['demo/I']
        state = dict(class_id=0, name=self.file.name, access=1, source_sha256=self.host['origin']['sha256'])
        for missing in ('demo/Parent', 'demo/I'):
            state.update(diagnostic='Definition required: ' + missing)
            with self.assertRaises(R.PendingDefinition) as caught:
                replay.check_definition(self, self.host, state)
            self.assertEqual(caught.exception.detail['missing'], missing)
            self.assertEqual(caught.exception.detail['owner'], self.file.name)
        for field, bad in [('name', 'Other'), ('class_id', 1), ('source_sha256', '0' * 64)]:
            self.assertRaisesRegex(ValueError, 'Different original definition',
                                   replay.check_definition, self, self.host, dict(state, **{field: bad}))
        self.file.interfaces.append(self.host['name'])
        for text in ('Different field', 'Definition required: demo/Host', 'Definition required: demo/Unrelated'):
            self.assertRaisesRegex(ValueError, 'Unverified class state',
                                   replay.check_definition, self, self.host, dict(state, diagnostic=text))

    def test_resolution_walk_preserves_catch_and_skips_dead_method(self):
        replay = self.replay()
        root, _, _ = C._method(self, self.host, 0, {})
        ordinary = C.discover_roots(self, dict(selected_methods={}), [root])
        batch = C.discover_roots(self, dict(selected_methods={}), [root], replay=replay)
        self.assertEqual([r['UID'] for r in ordinary['original_method_roots']], [5, 6, 7])
        self.assertEqual([r['UID'] for r in batch['original_method_roots']], [5, 7])
        self.assertEqual([(r['PC'], r['target']) for r in batch['calls']], [(8, 7)])
        self.assertEqual(replay.proofs[5]['resolution_PCs'], [0])
        self.assertEqual(replay.proofs[5]['handler_targets'], [7])
        self.assertEqual(replay.failed, [6])
        self.assertEqual(replay.scheduled([R._request(self.method), dict(method_id=6)]), [5])
        self.assertFalse(batch['linked'] or batch['executed'])

    def test_resolution_walk_needs_both_assembly_and_machine_evidence(self):
        for patch in (dict(imports=[]), dict(complete_COFF_equal=False), dict(exports=['boom_m5'])):
            old = dict(self.unit)
            self.unit.update(patch)
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                self.replay()
            self.unit.update(old)
        self.data = self.data.replace(b'96], 8', b'96], 9')
        self.assertRaises(ValueError, self.replay)
        self.method['assembly_SHA256'] = self.unit['assembly']['digest']['sha256'] = sha256(self.data).hexdigest()
        self.assertRaisesRegex(ValueError, 'handler dispatch', self.replay)

    def test_resolution_walk_does_not_cross_original_code_or_class_boundaries(self):
        replay = self.replay()
        row = R._request(self.method)
        root, _, _ = C._method(self, self.host, 0, {})
        for key in ('class_sha256', 'code_sha256', 'descriptor', 'name'):
            self.assertRaises(ValueError, replay.scheduled, [dict(row, **{key: 'wrong'})])
        self.assertRaises(ValueError, replay.instructions, dict(root, Code_SHA256='wrong'), [])
        self.file.methods[0]['code']['handlers'] = []
        self.assertRaisesRegex(ValueError, 'handler method changed', self.replay)

    def test_resolution_walk_rejects_stale_missing_owner(self):
        self.failure['protocol'] = 'demo/Other'
        self.assertRaisesRegex(ValueError, 'resolution member', self.replay)
        self.failure['protocol'] = 'demo/Missing'
        self.lookup = lambda loader, name: self.host
        self.assertRaisesRegex(ValueError, 'present', self.replay)

    def test_resolution_walk_rejects_duplicate_pairs_and_mixed_failure_identity(self):
        pairs = [(self.source, self.machine)] * 2
        self.assertRaises(ValueError, R.Replay, self, pairs, lambda ref: self.data)
        self.source['failed_methods'][0]['UID'] = 5
        self.assertRaises(ValueError, self.replay)
