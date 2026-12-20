"""Select and lower nested Java callbacks with captured interface receivers.

Static and private handles select their concrete implementation Code. Interface
handles retain the complete original invocation table, including error rows.
"""
import importlib.util
from collections import Counter
from pathlib import Path
from types import SimpleNamespace


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


BASE = _load('original-bound-lambda-batch')
M = BASE.F.MIXED
I = _load('normal-lambda-instance-cohort-runtime-source')
PUBLIC = I.ASM.OLD
require = M.require
PROTOCOL = BASE.PROTOCOL


def interface(plan):
    """Recognize the public, receiver-bound REF_invokeInterface rule only."""
    try:
        impl, member = plan['implementation'], plan['implementation_member']
        invocation = plan['invocation']
        return (PUBLIC.domain(plan) and impl['reference_kind'] == 9 and impl['interface'] is True
                and invocation['reference_kind'] == 9 and invocation['opcode'] == 185
                and bool(plan['captures']) and invocation['receiver_source'] == 'capture0'
                and invocation['direct_declared_Java_body_required'] is False
                and invocation['declaring_owner_initialization_requested'] is False
                and 'private_access' not in plan and 'normalized_invocation_kind' not in plan
                and member['access'] & 0xb == 1
                and all(member[k] == impl[k] for k in ('owner', 'name', 'descriptor'))
                and plan['ordinary_target']['class_sha256'] == member['class_sha256']
                and plan['ordinary_target']['CallerSensitive'] is False
                and plan['ordinary_target']['signature_polymorphic'] is False)
    except (AttributeError, KeyError, IndexError, TypeError):
        return False


def domain(plan):
    return interface(plan) or M.domain(plan)


def _record_semantics(record, blob):
    require(interface(record['contract']) and record['origin']['generated']['generator'] == record['contract']['rule'],
            'Different interface factory provenance')
    return I.V.semantics(blob, record['contract'], record)


INSTANCE = SimpleNamespace(F=I.F, record=I.record, normal_record=I.normal_record,
                           semantics=I.V.semantics, record_semantics=_record_semantics)


def _runtime(plan):
    return INSTANCE if interface(plan) else M._runtime(plan)


def site(sources, host, constant):
    raw = sources.raw(host)
    require(type(constant) is int and 0 < constant < len(raw.cp) and raw.cp[constant]
            and raw.cp[constant][0] == 18, 'Original invokedynamic constant required')
    index, _ = raw.cp[constant][1]
    require(0 <= index < len(raw.bootstraps), 'Missing original bootstrap')
    _, args = raw.bootstraps[index]
    require(len(args) == 3 and all(0 < i < len(raw.cp) and raw.cp[i] for i in args)
            and tuple(raw.cp[i][0] for i in args) == (16, 15, 16), 'Expected metafactory arguments')
    # Route by the original implementation handle before applying either access policy.
    kind = M.C.handle(raw, args[1])['reference_kind']
    if kind == 9:
        plan = I.F.site(sources, host, constant)
        require(interface(plan), 'Expected a public captured interface receiver')
        return plan
    return M.site(sources, host, constant)


def route(sources, plan, selection, available):
    """Replay the original site and all receivers before emitting a generated SAM."""
    require(interface(plan) and selection['dispatch_rows_pruned'] is False,
            'Expected complete interface dispatch')
    binding = PUBLIC.binding(sources, plan, selection, available)
    require(binding['kind'] == 'ordinary-original-dispatch' and binding['label'] in available
            and binding['source_table_and_constraints_replayed'] and binding['receiver_checked_by_original_dispatch']
            and not binding['direct_declaration_body'] and not binding['declaring_owner_initialized'],
            'Original interface dispatch required')
    return binding


def _target(sources, plan, selection, available=None):
    if not interface(plan):
        return M.selected_member(plan['implementation_member'], selection, available)
    if available is None:
        available = set(selection['selected_function_sha256'])
    binding = route(sources, plan, selection, available)
    return dict(original_member=plan['implementation_member'], dispatch=binding,
                direct_declaration_body=False, actual_graph_admitted=False)


def _body(record, sources, selection, available):
    binding = route(sources, record['contract'], selection, available)
    return PUBLIC.body(record, sources, binding, selection=selection, available_symbols=available)


def _counts(records):
    counts = Counter()
    for record in records:
        runtime = _runtime(record['contract'])
        counts['bound_interface_REF9' if runtime is INSTANCE else
               'own_private_REF5' if runtime is M.PRIVATE else 'typed_static'] += 1
    return dict(counts)


def _profile():
    """Extend the existing producer in a private scope, retaining its source checks."""
    api = M.private_module(M, site=site, domain=domain, _runtime=_runtime, rule_counts=_counts)
    project = M.STATIC.F.H.project
    api.preflight, api.preflight_inverse = project(api.preflight, [
        ("selected_member(plan['implementation_member'], selection)", "_target(sources, plan, selection)")
    ], dict(_target=_target))
    api.render, api.render_inverse = project(api.render, [
        ("selected_member(plan['implementation_member'], selection, available_symbols)",
         "_target(sources, plan, selection, available_symbols)"),
        ("if _runtime(g['contract']) is PRIVATE:",
         "if _runtime(g['contract']) is INSTANCE:\n"
         "            return _body(g, inputs, selection, available_symbols)\n"
         "        if _runtime(g['contract']) is PRIVATE:")
    ], dict(INSTANCE=INSTANCE, _target=_target, _body=_body))
    api._members = M.clone(M.STATIC._members, PROFILE=SimpleNamespace(domain=domain),
                           member_layout=api.member_layout,
                           V=SimpleNamespace(C=M.C, I=M.C.I, semantics=api.semantics))
    return api


PROFILE = _profile()
propose = PROFILE.propose
render = PROFILE.render
namespace = PROFILE.namespace
members = PROFILE.members
project_units = M.clone(BASE.F.RETAINED._producer, MIXED=PROFILE)()


def replay_factory(sources, selection, record, blob, unit):
    """Match the generated Class, implementation and assembled callback to its caller."""
    plan = record['contract']
    callers = PROFILE.selected_callers(sources, plan, selection)
    require(blob == PROFILE.generated_class(plan), 'Different generated callback class')
    PROFILE.record_semantics(record, blob)
    available = set(selection['selected_function_sha256'])
    target = _target(sources, plan, selection, available)
    if interface(plan):
        binding = target['dispatch']
        label = binding['label']
        body, _ = PUBLIC.body(record, sources, binding, selection=selection, available_symbols=available)
    else:
        label = 'boom_m' + str(plan['implementation_member']['method'])
        if _runtime(plan) is M.PRIVATE:
            body, _ = M.PRIVATE_ASM.body(record, sources, selection=selection, available_symbols=available)
        else:
            body, _ = M.STATIC.ASM.body(record, sources)
    # The batch writer moves just the failure cell into the shared root bank.
    cell = 'boom_lambda_failure_root' + str(record['type_id'])
    declaration = f'PUBLIC {cell}\n{cell} QWORD ?\n'
    require(body.count(declaration) == 1 and {label, cell} <= set(unit['imports']),
            'Missing original callback import or failure root')
    expected = body.replace(declaration, '', 1)
    require(unit['complete_COFF_equal'] and unit['assembly']['digest'] == unit['canonical_assembly']['digest']
            and M.A.checked(unit['assembly']).read_text('utf8').count(expected) == 1,
            'Different assembly for the selected callback')
    return callers


class Expansion(BASE.Expansion):
    """Follow concrete Java targets. Keep interface declarations for dispatch replay."""

    @staticmethod
    def qualify(sources, row, methods):
        return BASE.qualify(sources, row, methods, profile=PROFILE)

    def _targets(self):
        targets = {}
        for factory in self.factories.values():
            plan = factory['contract']
            if interface(plan):
                continue
            uid = plan['implementation_member']['method']
            require(M.domain(plan) and targets.setdefault(uid, factory['target']) == factory['target'],
                    'Conflicting original callback targets')
        return targets

    def proposal(self):
        result = super().proposal()
        result['interface_declarations'] = {
            label: factory['contract']['implementation_member']['method']
            for label, factory in self.factories.items() if interface(factory['contract'])}
        return result
