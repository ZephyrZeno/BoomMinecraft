"""Produce Win64 factories for shared Guava Function interface references.

The implementation handle names an interface declaration. Its implementation
depends on the receiver at execution time. Keep the selected dispatch adapter,
its constraints and its complete table in the invocation recipe. Allocation of
new Class and method IDs is provisional until the metadata and code are linked.
"""
import importlib.util
from pathlib import Path
from types import SimpleNamespace


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SOURCE = _load('normal-lambda-function-instance-source')
ENTRY = _load('normal-lambda-entry-target-runtime')
M, C, clone, require = ENTRY.M, SOURCE.BASE.C, ENTRY.clone, SOURCE.require
site = SOURCE.site
generated_class = SOURCE.generated_class


def domain(plan):
    try:
        SOURCE._check(plan)
        return True
    except (TypeError, AttributeError, KeyError, ValueError):
        return False


def instructions(plan):
    """Keep every use of the shared factory, including unselected callers."""
    rows = plan['source_instructions']
    require(domain(plan) and rows and rows[0] == plan['source_instruction']
            and len({(r['method'], r['pc']) for r in rows}) == len(rows),
            'Missing or duplicate original Function occurrence')
    return rows


def verify_contract(sources, plan):
    instructions(plan)
    host = sources.classes[plan['host']['class_id']]
    require(site(sources, host, plan['constant']) == plan, 'Original Function contract changed')
    return True


def selected_callers(sources, plan, selection):
    verify_contract(sources, plan)
    host = sources.classes[plan['host']['class_id']]
    result = []
    for row in instructions(plan):
        member = C.source_member(sources, host, row['name'], row['descriptor'])
        uid = row['method']
        require(member['method'] == uid and member['code_sha256'] == row['code_sha256'],
                'Function occurrence no longer matches original Code')
        present = str(uid) in selection['selected_methods']
        if not present:
            require(not {f'boom_m{uid}', f'boom_m{uid}_body'}.intersection(selection['selected_function_sha256']),
                    'Unselected Function caller owns a method symbol')
        result.append(dict(source_instruction=row, original_method_selected=present,
                           selected_original=M.selected_member(member, selection) if present else None))
    require(any(r['original_method_selected'] for r in result), 'No selected Function caller')
    return result


def capture_layout(plan):
    require(domain(plan), 'Expected zero-capture Function')
    return dict(abi=2, payload_bytes=0, reference_prefix=0, fields=[])


def semantics(blob, plan, record=None):
    require(blob == generated_class(plan), 'Generated Function class changed')
    return ENTRY.PUBLIC.V.semantics(blob, plan, record)


# Reuse the normal Class writer, host mirror authority and independent bytecode
# reader. These bindings are private to this profile, including the PC mapper.
F = SimpleNamespace(C=C, RULE=SOURCE.RULE, domain=domain, instructions=instructions,
                    instruction_origin=clone(SOURCE.SHARED.instruction_origin, instructions=instructions),
                    capture_layout=capture_layout, verify_contract=verify_contract,
                    generated_class=generated_class, semantics=semantics)
EXTRA = clone(ENTRY._extension, F=F)()
ASM = M.private_module(ENTRY.PUBLIC, F=F, domain=domain)


def _runtime(plan):
    require(domain(plan), 'Expected an unbound Function interface reference')
    return EXTRA


def binding(sources, plan, selection, available_symbols):
    recipe = ASM.binding(sources, plan, selection, available_symbols)
    require(recipe['kind'] == 'ordinary-original-dispatch'
            and recipe['direct_declaration_body'] is False
            and recipe['receiver_checked_by_original_dispatch'] is True
            and recipe['ordinary_dispatch']['site']['opcode'] == 185
            and recipe['ordinary_dispatch']['abstract_declaration_called_directly'] is False,
            'Function requires an original interface adapter')
    return recipe


def rule_counts(records):
    require(all(domain(g['contract']) for g in records), 'Mixed factory rules in Function batch')
    return dict(interface_function=len(records))


PROFILE = M.private_module(M, rule_counts=rule_counts, _runtime=_runtime, site=site, domain=domain, verify_contract=verify_contract,
                           capture_layout=capture_layout, selected_callers=selected_callers, binding=binding)
# Preserve the ordinary constructor and bootstrap checks. The second dependency
# uses the original interface dispatch.
PROFILE.preflight, PREFLIGHT_INVERSE = ENTRY.H.project(M.preflight, [
    ("selected_member(plan['implementation_member'], selection)",
     "binding(sources, plan, selection, set(selection['selected_function_sha256']))")
], vars(PROFILE))
PROFILE._members = clone(M.STATIC._members, PROFILE=PROFILE, member_layout=PROFILE.member_layout,
                         V=SimpleNamespace(C=C, I=C.I, semantics=semantics))
propose = PROFILE.propose
namespace = PROFILE.namespace
members = PROFILE.members
failure_storage = PROFILE.failure_storage


def render(records, sources, failure_symbol, selection, available_symbols, *, prefix, prior):
    """Recheck the selected callers and bind every factory to an available code symbol."""
    PROFILE._source_domain(sources, prefix, prior)
    PROFILE._validate_records(sources, records, prior)
    routes = {}
    for record in records:
        plan = record['contract']
        selected_callers(sources, plan, selection)
        M.selected_member(record['object_constructor'], selection, available_symbols)
        label = plan['binding_label']
        require(label not in routes, 'Duplicate Function factory')
        routes[label] = binding(sources, plan, selection, available_symbols)

    def body(record, inputs):
        route = routes[record['contract']['binding_label']]
        return ASM.body(record, inputs, route, selection=selection, available_symbols=available_symbols)

    writer, inverse = ENTRY.H.project(ENTRY.F.PUBLIC.S.render, [
        ("require(record['contract']['rule'] == C.RULE, 'Only original static reference rule')",
         "require(verify_contract(sources, record['contract']), 'Original Function contract required')")
    ], dict(verify_contract=verify_contract, ASM=SimpleNamespace(body=body)))
    return dict(writer(records, sources, failure_symbol), instance_bindings=routes,
                renderer_source_inverse=inverse, mixed_rule_counts=rule_counts(records),
                actual_runtime_or_machine_admission=False)


CONSUMERS = _load('original-static-lambda-consumers')
_tail = clone(CONSUMERS._tail, M=PROFILE)
_archive_tail = clone(CONSUMERS._archive_tail, M=PROFILE)


def check_tail(records, old, new):
    return _tail(records, old, new, domain)


def check_archive_tail(sources, prefix, old, new):
    return _archive_tail(sources, prefix, old, new, check_tail)


def check_bindings(record, bindings, normal):
    """Verify owner, receiver cast and return type in their original loader domains."""
    plan = record['contract']
    require(domain(plan), 'Expected unbound Function bindings')
    PROFILE.member_layout(record)
    SOURCE.FUNCTION.check_object(require, plan, record['object_constructor'])
    ids = normal['per_record'][str(record['type_id'])]['type_ids']
    original = {('L' + r['name'] + ';', r['type_id']) for r in normal['original_classes']}
    original.update((r['name'], r['id']) for r in normal['original_array_types'])
    receiver, = plan['implementation_arguments']
    require(ids.get(receiver) == plan['implementation_member']['class_id'],
            'Function receiver differs from the declaring interface')
    constraints = plan['reference_loader_constraints']
    require(len(constraints) == 2, 'Expected loader constraints for receiver and result')
    for desc, row in zip((receiver, plan['implementation_result']), constraints, strict=True):
        ident = ids.get(desc)
        require(type(ident) is int and ident >= 0 and (desc, ident) in original
                and row == dict(descriptor=desc, host_type_id=ident, declaring_loader_type_id=ident),
                'Function interface reference violates a loader constraint')
    for desc in (*plan['instantiated_arguments'], plan['instantiated_result']):
        require((desc, ids.get(desc)) in original, 'Missing original Function cast type')
    return CONSUMERS._bindings(record, bindings, normal)


RETAINED = _load('original-private-scalar-runtime')


def checked_layout(record, declarations):
    # Field metadata is rebuilt for the complete retained class namespace.
    # Only this rule guarantees a class without capture fields.
    if record['contract']['rule'] != SOURCE.RULE:
        return RETAINED.checked_layout(record, declarations)
    blob = M.A.checked(record['class_file']).read_bytes()
    semantics(blob, record['contract'], record)
    PROFILE.member_layout(record)
    require(C.I.Source(blob).fields == declarations == [], 'Unbound Function must have no capture fields')
    return []


_producer = clone(ENTRY._producer, PROFILE=PROFILE, checked_layout=checked_layout)
project_units = clone(ENTRY.B.RETAINED.project_units, _producer=_producer)
