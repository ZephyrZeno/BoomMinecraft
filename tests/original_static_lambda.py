"""Source and PE checks for a non-capturing reference Function factory."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import struct
import unittest
from types import SimpleNamespace
from unittest.mock import patch


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, Path(__file__).resolve().parents[1] / 'scripts' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


S = load('original-static-lambda-consumers')
L = load('original-static-lambda-linked')
OBJ = 'Ljava/lang/Object;'
ARRAY = '[Lexample/Group;'
FUNCTION = 'java/util/function/Function'
FACTORY = f'()L{FUNCTION};'
LABEL = 'boom_batch_call_4_9_186'


def sample():
    contract = dict(rule=S.M.C.RULE, captures=[], host=dict(name='example/Host', class_id=4),
                    implementation=dict(owner='example/Host', reference_kind=6),
                    implementation_member=dict(owner='example/Host', class_id=4, method=13, access=10),
                    interface=dict(name=FUNCTION, class_id=3), generated_name='example/Host$Fn',
                    source_instruction=dict(method=12, pc=5, code_sha256='original'),
                    constant=9, binding_label=LABEL, factory_descriptor=FACTORY, sam_name='apply',
                    sam_descriptor=L.APPLY[1], sam_arguments=[OBJ], instantiated_arguments=[ARRAY],
                    sam_result=OBJ, implementation_arguments=[ARRAY], implementation_result=OBJ,
                    instantiated_result=OBJ)
    methods = [dict(id=i, class_id=20, name=name, descriptor=d)
               for i, (name, d) in enumerate([('<init>', '()V'), ('$capture', FACTORY), L.APPLY], 40)]
    record = dict(type_id=20, class_id=20, contract=contract, methods=methods,
                  layout=dict(abi=2, payload_bytes=0, reference_prefix=0, fields=[]),
                  object_constructor=dict(method=7, class_id=2))
    facts = dict(host_type_id=4, interface_type_id=3, SAM_original_UID=16, type_ids={OBJ: 2, ARRAY: 8})
    normal = dict(per_record={'20': facts}, original_array_types=[dict(id=8, name=ARRAY, kind=3)])
    return record, normal


class Metadata(unittest.TestCase):
    def setUp(self):
        self.rec, self.normal = sample()
        self.old = dict(type_capacity=20, method_capacity=40, field_capacity=10)
        self.new = dict(type_capacity=21, method_capacity=43, field_capacity=10, new_capture_fields=0,
                        new_reference_fields=0, new_scalar_fields=0, **{'old_' + k: v for k, v in self.old.items()})
        self.bindings = {'example/Host$Fn': 20, 'example/Host': 4, 'java/lang/Object': 2, FUNCTION: 3, ARRAY: 8}

    def test_append_and_array_class(self):
        self.assertEqual(S.check_tail([self.rec], self.old, self.new), [20])
        self.assertEqual(S.check_bindings(self.rec, self.bindings, self.normal), self.bindings)

    def test_tail_identity_and_captures(self):
        for part, field, value in [('methods', 'id', 43), ('contract', 'captures', [OBJ]),
                                   ('contract', 'binding_label', 'other'), ('contract', 'sam_name', 'get')]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                r = deepcopy(self.rec)
                (r['methods'][2] if part == 'methods' else r[part])[field] = value
                S.check_tail([r], self.old, self.new)
        with self.assertRaises(ValueError):
            S.check_tail([self.rec], self.old, dict(self.new, field_capacity=11))

    def test_array_evidence(self):
        for rows in [[], self.normal['original_array_types'] * 2, [dict(name=ARRAY, id=8, kind=1)]]:
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                S.check_bindings(self.rec, self.bindings, dict(self.normal, original_array_types=rows))

    def test_constant_pool_owner_or_cast(self):
        for key in self.bindings:
            with self.subTest(key=key), self.assertRaises(ValueError):
                S.check_bindings(self.rec, {**self.bindings, key: 999}, self.normal)
        self.rec['contract']['implementation_member']['access'] = 2
        with self.assertRaises(ValueError):
            S.check_bindings(self.rec, self.bindings, self.normal)


class InterfaceInitializerActions(unittest.TestCase):
    def setUp(self):
        self.rec, self.normal = sample()
        self.api = S.M.STATIC.F
        self.cohort = self.api.OLD.F
        self.source = self.cohort.E
        self.rec['layout'] = self.source.capture_layout([])
        self.old = dict(type_capacity=20, method_capacity=40, field_capacity=10)
        self.new = dict(type_capacity=21, method_capacity=43, field_capacity=10, new_capture_fields=0,
                        new_reference_fields=0, new_scalar_fields=0, **{'old_' + k: v for k, v in self.old.items()})
        p = self.plan = self.rec['contract']
        host = 'example/Effect'
        origin = dict(sha256='original-class', loader='application', source_id=5)
        member = dict(owner=host, class_id=4, class_sha256=origin['sha256'],
                      loader=origin['loader'], source_id=origin['source_id'])
        init = dict(member, method=12, name='<clinit>', descriptor='()V', access=8, code_sha256='original')
        p['source_instruction'].update(name='<clinit>', descriptor='()V')
        p.update(host_initializer=init, host=dict(name=host, class_id=4, origin=origin),
                 rule=self.source.RULE, interface=dict(name=host, class_id=4, source_sha256=origin['sha256']),
                 factory_descriptor='()L' + host + ';', generated_name=host + '$Fn', sam_name='emit',
                 ordinary_target=dict(CallerSensitive=False, signature_polymorphic=False),
                 implementation=dict(name='draw', owner=host, reference_kind=6, interface=True),
                 implementation_member=dict(member, name='draw', access=10, method=13),
                 primitive_type_adaptation='exact_descriptor_identity_only')
        self.rec['methods'][1]['descriptor'] = p['factory_descriptor']
        self.signature(['Lexample/Scene;', 'Lexample/Pos;', OBJ, 'Z'])
        self.normal['per_record']['20']['interface_type_id'] = 4
        self.bindings = {host: 4, p['generated_name']: 20, 'java/lang/Object': 2}

    def signature(self, args, result='V'):
        p = self.plan
        descriptor = '(' + ''.join(args) + ')' + result
        for key in ('sam', 'instantiated', 'implementation'):
            p[key + '_arguments'] = args.copy()
            p[key + '_result'] = result
        p['sam_descriptor'] = p['instantiated_descriptor'] = descriptor
        p['implementation']['descriptor'] = p['implementation_member']['descriptor'] = descriptor
        self.rec['methods'][2].update(name='emit', descriptor=descriptor)

    def test_exact_void_action_has_interface_method_ref_and_typed_locals(self):
        for args in (self.plan['sam_arguments'], ['I'], ['Z', OBJ, 'I'], ['I'] * 15):
            with self.subTest(args=args):
                self.signature(args)
                self.assertTrue(self.cohort.domain(self.plan))
                self.assertTrue(self.api.primitive_sam_domain(self.plan))
                self.assertEqual(S.check_tail([self.rec], self.old, self.new), [20])
                self.assertEqual(S.check_bindings(self.rec, self.bindings, self.normal), self.bindings)
                blob = self.api.generated_class(self.plan)
                proof = S.M.STATIC.ASM.B.VERIFY.semantics(blob, self.plan)
                self.assertEqual(proof['SAM_result'], 'V')
                self.assertEqual(proof['invocation_opcode'], 184)
                self.assertEqual(proof['constructor_factory_SAM_max_locals'][-1], len(args) + 1)
                self.assertEqual(proof['primitive_SAM_arguments'], [t for t in args if t in ('I', 'Z')])

    def test_initializer_predicate_keeps_typed_locals_interface_handle_and_boolean_return(self):
        for args in (['Z', 'Z'], ['I'], ['I', 'Z', 'I'], ['Z'] * 15):
            with self.subTest(args=args):
                self.signature(args, 'Z')
                self.assertTrue(self.cohort.domain(self.plan))
                self.assertFalse(self.cohort.interface_initializer_action(self.plan))
                self.assertTrue(self.api.exact_predicate(self.plan))
                self.assertTrue(self.api.primitive_sam_domain(self.plan))
                self.assertEqual(S.check_tail([self.rec], self.old, self.new), [20])
                self.assertEqual(S.check_bindings(self.rec, self.bindings, self.normal), self.bindings)
                blob = self.api.generated_class(self.plan)
                proof = S.M.STATIC.ASM.B.VERIFY.semantics(blob, self.plan)
                self.assertEqual(proof['SAM_result'], 'Z')
                self.assertEqual(proof['primitive_SAM_arguments'], args)
                self.assertEqual(proof['constructor_factory_SAM_max_locals'][-1], len(args) + 1)
                raw = self.api.C.I.Source(blob)
                ops = list(self.api.C.I.stream(raw.code(raw.methods[2])['bytes']))
                self.assertEqual([op['opcode'] for op in ops], [21] * len(args) + [184, 172])
                member = raw.member(ops[-2]['operand']['Constant'])
                self.assertTrue(member['interface'])
                self.assertEqual((member['owner'], member['name'], member['descriptor']),
                                 ('example/Effect', 'draw', self.plan['sam_descriptor']))

    def test_initializer_predicate_rejects_boxing_widening_and_illegal_arity(self):
        for args, result in (([], 'Z'), ([OBJ, 'Z'], 'Z'), (['B'], 'Z'), (['Z'] * 16, 'Z'),
                             (['I'], 'I'), (['Z', 'Z'], 'Ljava/lang/Boolean;')):
            with self.subTest(args=args, result=result):
                self.signature(args, result)
                self.assertFalse(self.api.exact_predicate(self.plan))
                self.assertFalse(self.api.primitive_sam_domain(self.plan))
                self.assertFalse(S._supported(self.plan))

    def test_linked_predicate_requires_the_original_member_and_generated_bridge(self):
        self.signature(['I', 'Z'], 'Z')
        spec = load('original-callback-linked')._initializer_predicate
        bridge = self.rec['methods'][2]
        bridge['code_length'] = 8
        self.assertEqual(spec(self.rec), dict(method=42, owner=4, target=13, arguments=['I', 'Z']))
        for key, value in [('code_length', 7), ('class_id', 4), ('descriptor', '(ZZ)Z'), ('id', 13)]:
            with self.subTest(key=key), patch.dict(bridge, {key: value}), self.assertRaises(ValueError):
                spec(self.rec)
        for key, value in [('host_initializer', None), ('sam_result', 'V'), ('captures', ['Z'])]:
            with self.subTest(key=key), patch.dict(self.plan, {key: value}), self.assertRaises(ValueError):
                spec(self.rec)

    def test_initializer_predicate_requires_the_same_host_and_original_code(self):
        self.signature(['Z', 'Z'], 'Z')
        for key, name, value in [('host_initializer', 'method', 99), ('host_initializer', 'class_id', 3),
                                 ('host_initializer', 'code_sha256', 'other'), ('source_instruction', 'name', 'make'),
                                 ('implementation_member', 'access', 0x108), ('implementation', 'interface', False),
                                 ('implementation', 'owner', 'other/Host'), ('implementation', 'reference_kind', 9),
                                 (None, 'captures', ['Z']), (None, 'sam_result', 'V'),
                                 (None, 'instantiated_result', 'I'), ('implementation', 'descriptor', '(ZZ)V'),
                                 (None, 'implementation_arguments', ['I', 'Z'])]:
            with self.subTest(key=key, name=name):
                candidate = deepcopy(self.plan)
                (candidate[key] if key else candidate)[name] = value
                self.assertFalse(self.api.exact_predicate(candidate))
                self.assertFalse(self.api.primitive_sam_domain(candidate))
                self.assertFalse(S._supported(candidate))

    def _predicate_site(self, method):
        self.signature(['Z', 'Z'], 'Z')
        factory = dict(descriptor=self.plan['factory_descriptor'])
        raw = SimpleNamespace(cp=[None, (18, (0, 0)), (16, 0), (15, 0), (16, 0)],
                              methods=[dict(name=method)], bootstraps=[(0, [2, 3, 4])],
                              symbol=lambda _: {'InvokeDynamic': factory})
        host = dict(name=self.plan['host']['name'], access=0x601)
        return SimpleNamespace(raw=lambda _: raw), host

    def test_self_returning_interface_without_initializer_keeps_static_class_predicate(self):
        sources, host = self._predicate_site('make')
        p = self.plan
        del p['host_initializer']
        p['source_instruction'].update(name='make', descriptor=p['factory_descriptor'])
        p['implementation'].update(owner='example/Helpers', interface=False)
        p['implementation_member'].update(owner='example/Helpers', access=9, class_id=5,
                                          class_sha256='helper-class', code_sha256='helper-code')
        p['ordinary_target']['class_sha256'] = 'helper-class'
        p['capture_layout'] = self.api.E.capture_layout([])
        with patch.object(self.api.C, 'method_type', return_value='(ZZ)Z'), \
                patch.object(self.api.E, 'primitive_site', return_value=p) as ordinary, \
                patch.object(self.api.OLD, 'site') as initializer:
            self.assertEqual(self.api.site(sources, host, 1), p)
            ordinary.assert_called_once_with(sources, host, 1)
            initializer.assert_not_called()

    def test_initializer_predicate_site_requires_verified_interface_contract(self):
        sources, host = self._predicate_site('<clinit>')
        with patch.object(self.api.C, 'method_type', return_value='(ZZ)Z'), \
                patch.object(self.api.OLD, 'site', return_value=self.plan) as validated:
            self.assertEqual(self.api.site(sources, host, 1), self.plan)
            validated.assert_called_once_with(sources, host, 1)
            del self.plan['host_initializer']
            self.assertRaises(ValueError, self.api.site, sources, host, 1)

    def test_unqualified_argument_shapes(self):
        for args in ([], [OBJ], ['F'], ['I', 'J'], ['Z', 'B'], ['I'] * 16):
            with self.subTest(args=args):
                self.signature(args)
                self.assertFalse(self.cohort.domain(self.plan))
                self.assertFalse(S._supported(self.plan))

    def test_one_changed_initializer_or_handle_fact_rejects_the_site(self):
        cases = [('host_initializer', 'access', 0), ('host_initializer', 'loader', 'other'),
                 ('host_initializer', 'source_id', 7), ('host_initializer', 'method', 13),
                 ('interface', 'source_sha256', 'changed'), ('interface', 'class_id', 6),
                 ('source_instruction', 'code_sha256', 'changed'), ('source_instruction', 'name', 'create'),
                 ('implementation_member', 'class_id', 3), ('implementation_member', 'method', 12),
                 ('implementation_member', 'access', 0x108), ('implementation', 'name', 'other'),
                 ('implementation', 'reference_kind', 5), ('implementation', 'interface', False),
                 ('ordinary_target', 'CallerSensitive', True), ('ordinary_target', 'signature_polymorphic', True),
                 (None, 'captures', [OBJ]), (None, 'implementation_result', OBJ), (None, 'sam_result', 'Z'),
                 (None, 'instantiated_arguments', ['I']), (None, 'instantiated_descriptor', '(I)V'),
                 (None, 'primitive_type_adaptation', 'boxing'), (None, 'factory_descriptor', FACTORY)]
        for part, key, value in cases:
            with self.subTest(part=part, key=key):
                p = deepcopy(self.plan)
                (p[part] if part else p)[key] = value
                self.assertFalse(self.api.primitive_sam_domain(p))
                self.assertFalse(self.cohort.domain(p))
                self.assertFalse(S._supported(p))

    def _reference_factory(self):
        self.signature([OBJ, 'Lexample/Scene;', 'Lexample/Pos;', OBJ, OBJ, OBJ], 'Lexample/Result;')
        p = self.plan
        p['implementation_member']['code_sha256'] = 'implementation'
        p['host_factory'] = dict(p['host_initializer'], method=14, name='create', descriptor='(' + OBJ + ')' + OBJ,
                                 access=9, code_sha256='static-helper')
        p['source_instruction'].update({k: p['host_factory'][k] for k in ('method', 'name', 'descriptor', 'code_sha256')})
        return p

    def test_reference_factory_retains_interface_handle_and_object_return(self):
        p = self._reference_factory()
        self.assertTrue(self.cohort.domain(p))
        self.assertTrue(self.api.primitive_sam_domain(p))
        self.assertEqual(S.check_tail([self.rec], self.old, self.new), [20])
        blob = self.api.generated_class(p)
        proof = S.M.STATIC.ASM.B.VERIFY.semantics(blob, p)
        self.assertEqual(proof['SAM_result'], 'Lexample/Result;')
        self.assertEqual(proof['constructor_factory_SAM_max_locals'][-1], 7)
        raw = self.api.C.I.Source(blob)
        ops = list(self.api.C.I.stream(raw.code(raw.methods[2])['bytes']))
        self.assertEqual([op['opcode'] for op in ops], [25] * 6 + [184, 176])
        member = raw.member(ops[-2]['operand']['Constant'])
        self.assertTrue(member['interface'])
        self.assertEqual((member['owner'], member['name'], member['descriptor']),
                         ('example/Effect', 'draw', p['sam_descriptor']))

    def test_reference_factory_distinguishes_direct_initializer(self):
        p = self._reference_factory()
        del p['host_factory']
        self.assertFalse(self.cohort.domain(p))
        p['source_instruction'].update({k: p['host_initializer'][k]
                                        for k in ('method', 'name', 'descriptor', 'code_sha256')})
        self.assertTrue(self.cohort.domain(p))
        self.assertNotEqual(p['host_initializer']['method'], p['implementation_member']['method'])

    def test_reference_factory_requires_static_code_in_the_same_loader(self):
        p = self._reference_factory()
        for k, value in [('access', 1), ('access', 0x108), ('access', 0x408), ('owner', 'Elsewhere'),
                         ('class_id', 2), ('loader', 'bootstrap'), ('source_id', 9), ('class_sha256', 'other'),
                         ('method', 12), ('method', 13), ('name', '<init>'), ('name', '<clinit>'),
                         ('descriptor', '()V'), ('code_sha256', 'other')]:
            with self.subTest(k=k, value=value):
                changed = dict(p, host_factory=dict(p['host_factory'], **{k: value}))
                self.assertFalse(self.cohort.domain(changed))
        for k in ('host_initializer', 'host_factory'):
            changed = dict(p)
            del changed[k]
            self.assertFalse(self.cohort.domain(changed))

    def test_reference_factory_disallows_captures_and_adaptations(self):
        p = self._reference_factory()
        for mutation in [dict(captures=[OBJ]), dict(instantiated_result=OBJ),
                         dict(implementation_arguments=[OBJ] * 6), dict(sam_descriptor='()V'),
                         dict(implementation=dict(p['implementation'], interface=False))]:
            self.assertFalse(self.cohort.domain(dict(p, **mutation)))
        for args, result in [([], OBJ), ([OBJ] * 16, OBJ), ([OBJ, 'I'], OBJ), (['I'], 'Z'), ([OBJ], 'V')]:
            self.signature(args, result)
            self.assertFalse(self.cohort.domain(p))

    def test_reference_factory_checks_the_static_method_code(self):
        p = self._reference_factory()
        host = dict(id=4, access=0x601)
        sources = SimpleNamespace(classes={4: host}, types={4: dict(ancestors=[])},
                                  raw=lambda cls: SimpleNamespace(methods=[]))
        site, factory = p['source_instruction'], p['host_factory']
        check = self.source._host_initializer
        with patch.object(self.source, 'source_member', return_value=p['host_initializer']):
            self.assertEqual(check(sources, host, host, [4], site, factory=factory), p['host_initializer'])
            for changed in (dict(factory, access=0), dict(factory, code_sha256='changed'), dict(factory, method=22)):
                self.assertRaises(ValueError, check, sources, host, host, [4], site, factory=changed)
            self.assertRaises(ValueError, check, sources, host, host, [4, 6], site, factory=factory)
            sources.raw = lambda cls: SimpleNamespace(methods=[dict(name='default', access=1)])
            self.assertRaises(ValueError, check, sources, host, host, [4], site, factory=factory)

    def test_default_methods_and_other_interface_initializers_are_deferred(self):
        host, parent = (dict(id=i, access=0x601) for i in (4, 3))
        raw = {4: SimpleNamespace(methods=[dict(name='emit', access=0x401), dict(name='draw', access=10)]),
               3: SimpleNamespace(methods=[dict(name='helper', access=2)])}
        sources = SimpleNamespace(classes={4: host, 3: parent}, types={4: dict(ancestors=[3])},
                                  raw=lambda cls: raw[cls['id']])
        check = self.source._host_initializer
        init, site = self.plan['host_initializer'], self.plan['source_instruction']
        with patch.object(self.source, 'source_member', return_value=init):
            self.assertEqual(check(sources, host, host, [4], site), init)
            for interface, ids, occurrence in ((parent, [4], site), (host, [4, 3], site),
                                              (host, [4], dict(site, code_sha256='different'))):
                self.assertRaises(ValueError, check, sources, host, interface, ids, occurrence)
            raw[3].methods.append(dict(name='inherited', access=1))
            self.assertRaises(ValueError, check, sources, host, host, [4], site)


class ConsumerMetadata(unittest.TestCase):
    def setUp(self):
        self.rec, self.normal = sample()
        self.old = dict(type_capacity=20, method_capacity=40, field_capacity=10)
        self.new = dict(type_capacity=21, method_capacity=43, field_capacity=10, new_capture_fields=0,
                        new_reference_fields=0, new_scalar_fields=0, **{'old_' + k: v for k, v in self.old.items()})
        p = self.rec['contract']
        self.argument = 'Lexample/Group;'
        descriptor = f'({self.argument})V'
        p.update(factory_descriptor=f'()L{L.CONSUMER};', sam_name='accept', sam_descriptor=L.ACCEPT[1],
                 instantiated_arguments=[self.argument], implementation_arguments=[self.argument],
                 instantiated_descriptor=descriptor, sam_result='V', instantiated_result='V',
                 implementation_result='V')
        p['interface']['name'] = L.CONSUMER
        for k in ('implementation', 'implementation_member'):
            p[k].update(name='consume', descriptor=descriptor)
        self.rec['methods'][1]['descriptor'] = p['factory_descriptor']
        self.rec['methods'][2].update(name='accept', descriptor=p['sam_descriptor'])
        self.normal['per_record']['20']['type_ids'][self.argument] = 9
        self.bindings = {p['generated_name']: 20, 'example/Host': 4, 'java/lang/Object': 2,
                         L.CONSUMER: 3, 'example/Group': 9}

    def test_void_callback_uses_static_path_and_checks_cast_identity(self):
        self.assertEqual(S.check_tail([self.rec], self.old, self.new), [20])
        self.assertEqual(S.check_bindings(self.rec, self.bindings, self.normal), self.bindings)
        self.assertRaises(ValueError, S.check_reference_tail, [self.rec], self.old, self.new)
        for kind in (None, 8, 2):
            bindings = self.bindings.copy()
            if kind is None:
                del bindings['example/Group']
            else:
                bindings['example/Group'] = kind
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                S.check_bindings(self.rec, bindings, self.normal)

    def test_consumer_array_argument_needs_original_array(self):
        p = self.rec['contract']
        descriptor = f'({ARRAY})V'
        p.update(instantiated_arguments=[ARRAY], implementation_arguments=[ARRAY],
                 instantiated_descriptor=descriptor)
        for k in ('implementation', 'implementation_member'):
            p[k]['descriptor'] = descriptor
        del self.bindings['example/Group']
        self.bindings[ARRAY] = 8
        self.assertEqual(S.check_bindings(self.rec, self.bindings, self.normal), self.bindings)
        self.normal['original_array_types'].clear()
        self.assertRaises(ValueError, S.check_bindings, self.rec, self.bindings, self.normal)

    def test_consumer_requires_a_void_signature_at_every_stage(self):
        for field, value in [('sam_result', OBJ), ('implementation_result', OBJ),
                             ('instantiated_result', OBJ), ('instantiated_descriptor', '(I)V'),
                             ('sam_name', 'apply'), ('sam_descriptor', L.APPLY[1]),
                             ('instantiated_arguments', ['I']), ('captures', [OBJ])]:
            record = deepcopy(self.rec)
            record['contract'][field] = value
            with self.subTest(field=field):
                self.assertRaises(ValueError, S.check_tail, [record], self.old, self.new)
                self.assertRaises(ValueError, S.check_bindings, record, self.bindings, self.normal)

    def test_consumer_rejects_different_or_nonstatic_member(self):
        for field, value in [('name', 'other'), ('owner', 'example/Other'), ('descriptor', '(I)V'),
                             ('access', 2), ('access', 0x108), ('access', 0x408)]:
            record = deepcopy(self.rec)
            record['contract']['implementation_member'][field] = value
            with self.subTest(field=field, value=value):
                self.assertRaises(ValueError, S.check_tail, [record], self.old, self.new)
                self.assertRaises(ValueError, S.check_bindings, record, self.bindings, self.normal)


class ReferenceMetadata(unittest.TestCase):
    def setUp(self):
        self.rec, self.normal = sample()
        plan = self.rec['contract']
        capture = 'Lexample/Host;'
        plan.update(captures=[capture], factory_descriptor=f'({capture})L{FUNCTION};',
                    implementation_arguments=[capture, ARRAY])
        for key in ('implementation', 'implementation_member'):
            plan[key].update(name='convert', descriptor=f'({capture}{ARRAY}){OBJ}')
        self.rec['methods'][0]['descriptor'] = f'({capture})V'
        self.rec['methods'][1]['descriptor'] = plan['factory_descriptor']
        self.rec['layout'] = S.M.capture_layout(plan)
        self.rec['layout']['fields'][0]['id'] = 10
        self.old = dict(type_capacity=20, method_capacity=40, field_capacity=10)
        self.new = dict(type_capacity=21, method_capacity=43, field_capacity=11, new_capture_fields=1,
                        new_reference_fields=1, new_scalar_fields=0, **{'old_' + k: v for k, v in self.old.items()})
        self.types = self.normal['per_record']['20']['type_ids']
        self.types[capture] = 4
        self.bindings = {'example/Host$Fn': 20, 'example/Host': 4, 'java/lang/Object': 2, FUNCTION: 3, ARRAY: 8}

    def test_static_capture_precedes_dynamic_argument(self):
        self.assertEqual(S.check_reference_tail([self.rec], self.old, self.new), [20])
        self.assertEqual(S.check_reference_bindings(self.rec, self.bindings, self.normal), self.bindings)
        self.assertRaises(ValueError, S.check_bound_tail, [self.rec], self.old, self.new)
        self.assertRaises(ValueError, S.check_tail, [self.rec], self.old, self.new)

    def test_no_implicit_reordering(self):
        self.rec['contract']['implementation_arguments'].reverse()
        self.assertRaises(ValueError, S.check_reference_tail, [self.rec], self.old, self.new)

    def test_concrete_static_member_required(self):
        for access in (2, 0x108, 0x408):
            self.rec['contract']['implementation_member']['access'] = access
            self.assertRaises(ValueError, S.check_reference_bindings, self.rec, self.bindings, self.normal)

    def test_missing_or_wrong_capture_type(self):
        del self.types['Lexample/Host;']
        self.assertRaises(ValueError, S.check_reference_bindings, self.rec, self.bindings, self.normal)
        self.types['Lexample/Host;'] = 7
        self.assertRaises(ValueError, S.check_reference_bindings, self.rec, self.bindings, self.normal)


class BoundMetadata(unittest.TestCase):
    def setUp(self):
        from normal_lambda_mixed_after_named_runtime_source import contract
        p = contract(private=True, constant=9)
        p.update(interface=dict(class_id=3, name=FUNCTION), sam_name='apply',
                 sam_descriptor=L.APPLY[1], sam_arguments=[OBJ], instantiated_arguments=[ARRAY],
                 implementation_arguments=['Lp/Host;', ARRAY], factory_descriptor=f'(Lp/Host;)L{FUNCTION};',
                 binding_label='boom_batch_call_0_9_186')
        p['invocation']['receiver_source'] = 'capture0'
        for name in ('implementation', 'implementation_member'):
            p[name]['descriptor'] = f'({ARRAY}){OBJ}'
        self.rec, self.normal = sample()
        self.rec['contract'] = p
        self.rec['methods'][0]['descriptor'] = '(Lp/Host;)V'
        self.rec['methods'][1]['descriptor'] = p['factory_descriptor']
        layout = S.M.capture_layout(p)
        layout['fields'][0]['id'] = 10
        self.rec['layout'] = layout
        facts = self.normal['per_record']['20']
        facts['host_type_id'] = 0
        facts['type_ids']['Lp/Host;'] = 0
        self.bindings = {p['generated_name']: 20, 'p/Host': 0, 'java/lang/Object': 2, FUNCTION: 3, ARRAY: 8}
        self.old = dict(type_capacity=20, method_capacity=40, field_capacity=10)
        self.new = dict(type_capacity=21, method_capacity=43, field_capacity=11, new_capture_fields=1,
                        new_reference_fields=1, new_scalar_fields=0, **{'old_' + k: v for k, v in self.old.items()})

    def test_private_virtual_keeps_its_own_access_rules(self):
        self.assertEqual(S.check_bound_tail([self.rec], self.old, self.new), [20])
        self.assertEqual(S.check_bound_bindings(self.rec, self.bindings, self.normal), self.bindings)
        self.assertRaises(ValueError, S.check_tail, [self.rec], self.old, self.new)
        self.assertRaises(ValueError, S.check_bindings, self.rec, self.bindings, self.normal)
        record, _ = sample()
        self.assertRaises(ValueError, S.check_bound_bindings, record, {}, self.normal)

    def test_bound_and_static_providers_share_reference_checks(self):
        self.assertEqual(S.check_reference_tail([self.rec], self.old, self.new), [20])
        self.assertEqual(S.check_reference_bindings(self.rec, self.bindings, self.normal), self.bindings)

    def test_mismatched_receiver_or_target_is_rejected(self):
        for key, change in [('private_access', dict(hidden_nestmate=False)),
                            ('invocation', dict(receiver_source='argument0')),
                            ('implementation_member', dict(access=1)),
                            ('implementation', dict(reference_kind=7))]:
            record = deepcopy(self.rec)
            record['contract'][key].update(change)
            with self.subTest(key=key):
                self.assertRaises(ValueError, S.check_bound_tail, [record], self.old, self.new)
                self.assertRaises(ValueError, S.check_bound_bindings, record, self.bindings, self.normal)

    def test_receiver_is_a_contiguous_reference_field(self):
        for key, value in [('id', 11), ('reference', False), ('descriptor', OBJ)]:
            record = deepcopy(self.rec)
            record['layout']['fields'][0][key] = value
            with self.subTest(key=key):
                self.assertRaises(ValueError, S.check_bound_tail, [record], self.old, self.new)

    def test_cast_and_receiver_have_independent_evidence(self):
        for key in self.bindings:
            with self.subTest(key=key):
                self.assertRaises(ValueError, S.check_bound_bindings, self.rec,
                                  {**self.bindings, key: 999}, self.normal)
        self.normal['per_record']['20']['type_ids']['Lp/Host;'] = 999
        self.assertRaises(ValueError, S.check_bound_bindings, self.rec, self.bindings, self.normal)


def dispatch(tid, rows):
    return (f'\nboom_batch_vtable{tid} DWORD 056445350h,1,{len(rows)},0\n'
            f' QWORD OFFSET boom_batch_vrows{tid},0\n QWORD 0\nboom_batch_vrows{tid} LABEL BYTE\n'
            + ''.join(f' DWORD {i},0\n QWORD OFFSET boom_m{uid}\n' for i, uid in rows))


def batch():
    record, normal = sample()
    selection = dict(selected_methods={'12': dict(class_id=4, code_sha256='original')}, selected_dispatch_tables={})
    changes, inherited, before, after = [], [], '', ''
    for tid, method in enumerate((16, 9, 9, 17), 1):
        selection['selected_dispatch_tables'][str(tid)] = dict(id=tid, resolved_method=method, interface=tid != 2)
        changes.append(dict(id=tid, resolved_method=method, old_rows=1, new_rows=2, appended_receiver_types=[20]))
        before += dispatch(tid, [(5, 19)])
        after += dispatch(tid, [(5, 19), (20, 42 if tid == 1 else method)])
        if tid != 1:
            kind = 'original-maximally-specific-interface' if tid == 4 else 'original-Object-superclass'
            inherited.append(dict(type_id=20, host=4, CP=9, resolved_UID=method, entry=f'boom_m{method}',
                                  normal_entry_not_body=True, selected_target=dict(UID=method, holder=3 if tid == 4 else 2,
                                                                                 access=1),
                                  selection=dict(kind=kind, maximal=[method], candidates=[method])))
    return [[record], normal, changes, inherited, selection, before, after]


class Projection(unittest.TestCase):
    def test_inherited_object_bridge_and_default(self):
        p = L.project(*batch())
        self.assertEqual([t['appended'][0]['target'] for t in p['tables']], [42, 9, 9, 17])
        self.assertEqual(p['edges'], [(40, 7), (41, 40), (42, 13)])

    def test_inherited_rows_require_multiplicity_and_owner(self):
        for mutation in ('missing', 'wrong owner', 'ambiguous'):
            data = batch()
            inherited = data[3]
            if mutation == 'missing':
                inherited.pop(0)
            elif mutation == 'wrong owner':
                inherited[-1]['selected_target']['holder'] = 2
            else:
                inherited[-1]['selection']['maximal'].append(7)
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                L.project(*data)

    def test_old_and_new_rows_are_exact(self):
        for symbol in ('boom_m19', 'boom_m42', 'boom_m17'):
            data = batch()
            data[-1] = data[-1].replace(symbol, 'boom_m77', 1)
            with self.subTest(symbol=symbol), self.assertRaises(ValueError):
                L.project(*data)

    def test_wrong_code_or_missing_apply(self):
        data = batch()
        data[4]['selected_methods']['12']['code_sha256'] = 'changed'
        with self.assertRaises(ValueError):
            L.project(*data)
        data = batch()
        data[2].pop(0)
        with self.assertRaises(ValueError):
            L.project(*data)


class Image:
    base = 0x140000000

    def __init__(self):
        self.data = bytearray(1024)
        self.frames = [(32, 64, 0)]
        self.symbols = {'boom_m12_body': 32, LABEL: 80, 'boom_class20': 512,
                        'boom_lambda_failure_root20': 576, 'boom_m7': 350, 'boom_m13': 360,
                        'boom_m9': 370, 'boom_m17': 380}
        marker = b'\xc7\x44\x24\x18'
        struct.pack_into('<4sIBi4sI', self.data, 32, marker, 5, 232, 80 - 45, marker, 10)
        struct.pack_into('<Bi', self.data, 80, 233, 160 - 85)
        struct.pack_into('<4IQ2I4Q', self.data, 512, 0x434c4153, 2, 0, 0, self.base + 96, 20, 0,
                         0, 0, 0, self.base + 576)
        self.plan = L.project(*batch())
        self.materialized = dict(runtime_functions=[(96, 111, 0)])
        for i, (uid, target) in enumerate(self.plan['edges']):
            at = 120 + 40 * i
            self.symbols[f'boom_m{uid}'] = at
            self.symbols[f'boom_m{uid}_body'] = at + 4
            struct.pack_into('<BB', self.data, at, 235, 2)
            struct.pack_into('<Bi', self.data, at + 4, 232, self.symbols[f'boom_m{target}'] - at - 9)
            self.materialized['runtime_functions'].append((at + 4, at + 16, 0))
        for i, table in enumerate(self.plan['tables']):
            at = 640 + 80 * i
            self.symbols[f"boom_batch_vtable{table['id']}"] = at
            target = self.symbols[f"boom_m{table['appended'][0]['target']}"]
            struct.pack_into('<4IQ', self.data, at, 0x56445350, 1, 2, 0, self.base + at + 40)
            struct.pack_into('<IIQ', self.data, at + 56, 20, 0, self.base + target)

    def at(self, offset, length):
        return bytes(self.data[offset:offset + length])

    def virtual_section(self, start, size):
        return dict(flags=0x20000000 if 0 < start < 400 else 0)

    def check(self):
        return L.verify(self, self.symbols, self.plan, self.materialized)


class Linked(unittest.TestCase):
    def test_calls_and_private_initializer(self):
        result = Image().check()
        self.assertEqual(result['initializer_RVAs'], [96])
        self.assertEqual(result['calls'][0]['call_RVA'], 40)
        self.assertEqual([e['callee'] for e in result['edges']], [7, 40, 13])
        self.assertEqual(len(result['receiver_rows']), 4)
        self.assertFalse(result['execution_inferred'])

    def test_initializer_call_at_pc_zero_uses_the_complete_source_trace(self):
        image = Image()
        image.frames = [(20, 64, 0)]
        image.symbols['boom_m12_body'] = 20
        # The prologue clears another slot before the real PC 0 marker at byte 32.
        struct.pack_into('<4sI', image.data, 20, b'\xc7\x44\x24\x20', 0)
        struct.pack_into('<I', image.data, 36, 0)
        site, = image.plan['sites']
        site.update(PC=0, end_PC=5)
        struct.pack_into('<I', image.data, 49, 5)
        self.assertRaises(ValueError, image.check)
        source = ''.join(f'boom_m12_body_L{pc}:\n mov DWORD PTR [rsp+24], {pc}\n' for pc in (0, 5))
        image.plan['caller_trace'] = dict(method=dict(UID=12, emitted_PCs=[0, 5]), assembly=source)
        self.assertEqual(image.check()['calls'][0]['call_RVA'], 40)
        for slot in (32, 28):
            image.plan['caller_trace']['assembly'] = source.replace('rsp+24', f'rsp+{slot}')
            self.assertRaises(ValueError, image.check)
        image.plan['caller_trace']['assembly'] = source
        image.plan['caller_trace']['method']['emitted_PCs'] = [0, 2, 5]
        self.assertRaises(ValueError, image.check)
        image.plan['caller_trace']['method']['emitted_PCs'] = [0, 5]
        image.data[23] = 24
        self.assertRaises(ValueError, image.check)

    def test_changed_source_and_target_edges(self):
        for offset in [36, 41, 81, 121, 125, 165, 205, 528, 568, 696, 704]:
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                image = Image()
                image.data[offset] ^= 1
                image.check()

    def test_extra_or_missing_frames(self):
        for frame in [None, (310, 315, 0)]:
            with self.subTest(frame=frame), self.assertRaises(ValueError):
                image = Image()
                frames = image.materialized['runtime_functions']
                if frame is None:
                    frames.pop(0)
                else:
                    frames.append(frame)
                image.check()


if __name__ == '__main__':
    unittest.main()
