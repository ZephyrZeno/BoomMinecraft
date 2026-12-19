"""Combine final receiver calls, static int predicates and existing entry factories.

All ordinary Java calls require selected original entries. The single-factory
identity is keyed by host and CP index, never by the first selected method.
"""
from pathlib import Path
from types import SimpleNamespace
import importlib.util


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


F = _load('normal-lambda-entry-target-source')
B, C, require = F.BOUND, F.C, F.require
M, META, clone = B.MIXED, B.META, B.clone
H = B.F.H
P = F.PRIMITIVE
PUBLIC = F.PUBLIC.ASM
STATIC_COHORT = M.STATIC.F.OLD.F


def _extension():
    layout = clone(META.BASE.record_layout, F=F)
    writer = clone(META.BASE.record, F=F, record_layout=layout,
                   verify_contract=F.verify_contract, generated_class=F.generated_class,
                   instruction_origin=F.instruction_origin)
    create = clone(META.MIRROR.record, S=SimpleNamespace(record=writer))
    decode = clone(META.BASE.record_semantics, semantics=F.semantics)
    validator = clone(META._normal_record, F=F, record_semantics=decode,
                      validate_fields=clone(META.validate_fields, F=F))

    def check(g, blob, cid, uid, fid, *, mirror_authority):
        return clone(validator, mirror_authority=mirror_authority)(g, blob, cid, uid, fid)

    return SimpleNamespace(F=F, record=create, normal_record=check, semantics=F.semantics, record_semantics=decode)


EXTRA = _extension()


def _runtime(plan):
    if F.domain(plan):
        return EXTRA
    if M._private_domain(plan):
        return M.PRIVATE
    return B.PROFILE._runtime(plan)


def domain(plan):
    return F.domain(plan) or M.domain(plan) or B.PROFILE.domain(plan)


def site(sources, host, constant):
    raw = sources.raw(host)
    require(type(constant) is int and 0 < constant < len(raw.cp) and raw.cp[constant]
            and raw.cp[constant][0] == 18, 'Original dynamic factory required')
    index, _ = raw.cp[constant][1]
    require(0 <= index < len(raw.bootstraps), 'Unknown lambda bootstrap')
    _, args = raw.bootstraps[index]
    require(len(args) == 3 and all(0 < i < len(raw.cp) and raw.cp[i] for i in args)
            and [raw.cp[i][0] for i in args] == [16, 15, 16], 'Standard metafactory arguments required')
    handle = C.handle(raw, args[1])
    kind = handle['reference_kind']
    if kind == 5 and handle['owner'] == host['name']:
        member = C.source_member(sources, host, handle['name'], handle['descriptor'])
        if member['access'] & 7 == 2:
            return M.site(sources, host, constant)
    params, result = C.P.signature(C.method_type(raw, args[0]))
    if kind == 5 or (kind == 6 and result == 'Z' and params and all(t == 'I' for t in params)):
        return F.site(sources, host, constant)
    return B.site(sources, host, constant)


def capture_layout(plan):
    rt = _runtime(plan)
    if rt is M.PRIVATE:
        return M.capture_layout(plan)
    return rt.F.capture_layout(plan)


def selected_callers(sources, plan, selection):
    # The same constant can occur in several methods. Recheck the complete
    # source list, including methods that have no entry in this build.
    if plan['rule'] == STATIC_COHORT.SHARED_RULE:
        PROFILE.verify_contract(sources, plan)
        rows = STATIC_COHORT.instructions(plan)
    elif plan['rule'] == F.SHARED.RULE:
        F.verify_contract(sources, plan)
        rows = F.instructions(plan)
    else:
        return _all_callers(sources, plan, selection)
    host = sources.classes[plan['host']['class_id']]
    result = []
    for row in rows:
        member = C.source_member(sources, host, row['name'], row['descriptor'])
        uid = member['method']
        require(uid == row['method'] and member['code_sha256'] == row['code_sha256'],
                'Shared occurrence differs from its original declaring method')
        present = str(uid) in selection['selected_methods']
        if not present:
            require(all(k not in selection['selected_function_sha256']
                        for k in (f'boom_m{uid}', f'boom_m{uid}_body')), 'Orphaned shared caller symbols')
        result.append(dict(source_instruction=row, selected_original=M.selected_member(member, selection)
                           if present else None, original_method_selected=present))
    require(any(r['original_method_selected'] for r in result), 'Shared factory needs an active caller')
    return result


def _predicate_body(record, sources):
    # Reuse the typed argv emitter and its inverse. Map ireturn from the actual
    # generated method instead of assuming the reference return opcode.
    guard = SimpleNamespace(primitive_sam_domain=F.predicate, verify_contract=F.verify_contract,
                            C=C, E=F.EXACT, OLD=P.F.OLD)
    adapter = SimpleNamespace(**dict(vars(P.ASM.B), _all_method_PCs=PUBLIC._all_method_PCs))
    text, proof = clone(P.ASM.body, F=guard, B=adapter)(record, sources)
    plan = record['contract']
    mid = record['methods'][2]['id']
    sam = text.split(f'boom_m{mid}_body PROC FRAME\n')[1].split(f'boom_m{mid}_body ENDP')[0]
    label = 'boom_m' + str(plan['implementation_member']['method'])
    require(sam.count(' call ' + label + '\n') == 1 and
            sam.count(' and eax,1\n mov QWORD PTR [rsp+320],rax\n') == 1,
            'One normal static entry and a low-bit boolean return required')
    require([item['argv_offset'] for item in proof['actual_argument_loads']] ==
            [8 * (i + 1) for i in range(len(plan['sam_arguments']))], 'Wrong int argument slots')
    return text, dict(proof, capability='static-int-arguments-boolean-result-v1',
                      result_low_bit=True, actual_PC_mapper_source_inverse=PUBLIC.PC_INVERSE)


def body(record, sources, *, selection, available_symbols):
    plan = record['contract']
    rt = _runtime(plan)
    if rt is M.PRIVATE:
        return M.PRIVATE_ASM.body(record, sources, selection=selection, available_symbols=available_symbols)
    if rt is B.PROFILE.PRIVATE:
        return B.body(record, sources, selection=selection, available_symbols=available_symbols)
    require(rt is EXTRA, 'Additional entry contract required')
    F.verify_contract(sources, plan)
    M.selected_member(plan['implementation_member'], selection, available_symbols)
    if F.predicate(plan):
        return _predicate_body(record, sources)
    route = PUBLIC.binding(sources, plan, selection, available_symbols)
    require(route['kind'] == 'source-final-normal-entry', 'Expected the original final entry')
    return PUBLIC.body(record, sources, route, selection=selection, available_symbols=available_symbols)


def counts(records):
    result = dict(static=0, bound_private=0, private_virtual=0, final_getter=0, int_predicate=0)
    for g in records:
        p = g['contract']
        rt = _runtime(p)
        if rt is EXTRA:
            key = 'final_getter' if F.getter(p) else 'int_predicate'
        elif rt is M.PRIVATE:
            key = 'private_virtual'
        else:
            key = 'bound_private' if rt is B.PROFILE.PRIVATE else 'static'
        result[key] += 1
    return result


PROFILE = M.private_module(M, _runtime=_runtime, site=site, domain=domain, rule_counts=counts,
                           capture_layout=capture_layout, selected_callers=selected_callers,
                           PRIVATE_ASM=SimpleNamespace(body=body))
_all_callers = clone(M.selected_callers, verify_contract=PROFILE.verify_contract, instructions=PROFILE.instructions)
PROFILE._members = clone(M.STATIC._members, PROFILE=PROFILE, member_layout=PROFILE.member_layout,
                         V=SimpleNamespace(C=C, I=C.I, semantics=PROFILE.semantics))
render, RENDER_INVERSE = H.project(M.render, [
    ("if _runtime(g['contract']) is PRIVATE:", "if _runtime(g['contract']) is not STATIC:"),
], vars(PROFILE))
instructions = PROFILE.instructions
semantics = PROFILE.semantics
generated_class = PROFILE.generated_class
propose = PROFILE.propose
namespace = PROFILE.namespace
members = PROFILE.members
failure_storage = PROFILE.failure_storage


def checked_layout(record, declarations):
    plan = record['contract']
    if not F.domain(plan):
        return B.checked_layout(record, declarations)
    blob = M.A.checked(record['class_file']).read_bytes()
    EXTRA.record_semantics(record, blob)
    PROFILE.member_layout(record)
    require(C.I.Source(blob).fields == declarations, 'Capture declaration differs from Class bytes')
    return [B.SHAPES.field_shape(t) for t in plan['captures']]


def _producer():
    prior = B.RETAINED.RETAINED
    return clone(B.RETAINED._producer, MIXED=PROFILE, RETAINED=SimpleNamespace(
        named_fields=prior.named_fields, checked_layout=checked_layout))()


project_units = clone(B.RETAINED.project_units, _producer=_producer)
