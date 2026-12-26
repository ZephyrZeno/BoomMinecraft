"""Build-time Function<Integer,T> and Function<T,Integer> adapters.

The only conversion is between java.base Integer and int. Re-read the
metafactory and both original callees before accepting any generated class.
"""
import hashlib
import importlib.util
from pathlib import Path
from types import SimpleNamespace


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


R = _load('normal-lambda-reference-constructor-runtime-source')
H, C, require, clone = R.F.BASE, R.C, R.require, R.clone
RULE = 'original-integer-function-v1'
INTEGER = 'Ljava/lang/Integer;'
OBJECT = 'Ljava/lang/Object;'
FUNCTION = 'java/util/function/Function'
FACTORY = '()L' + FUNCTION + ';'
SAM = '(' + OBJECT + ')' + OBJECT


def candidate(raw, host, constant, handle):
    """Route only exact, unbound, same-owner adapters to this reader."""
    owner = 'L' + host['name'] + ';'
    if handle['interface'] or handle['owner'] != host['name'] or (
            handle['reference_kind'], handle['descriptor']) not in ((6, '(I)' + owner), (5, '()I')):
        return False
    _, nt = raw.cp[constant][1]
    return raw.cp[nt][0] == 12 and raw.text(raw.cp[nt][1][1]) == FACTORY


# Retain both original readers' occurrence, accessibility, loader, bootstrap
# and SAM checks. Each exception to reference adaptation is local and exact.
_occurrences = [
    ("require(len(occurrences)==1,'shared_constant_pool_entry_multiple_instructions_deferred')",
     "require(occurrences,'Missing original Integer Function instruction')"),
    ("source_instruction=occurrences[0],binding_label=",
     "source_instruction=occurrences[0],source_instructions=occurrences,binding_label="),
]
_unbox, UNBOX_SOURCE = H.project(C.site, [
    *_occurrences,
    ("require(all(reference(v) for v in captures+sam_args+dynamic_args+target_args),'reference_parameters_only')",
     "require(not captures and target_args==['I'] and dynamic_args==[INTEGER], 'Exact unboxing required')"),
    ("require(all(sources.assignable(loader,t,a) for t,a in zip(dynamic_args,target_args[len(captures):])),\n"
     "        'instantiated_argument_must_widen_to_implementation')",
     "require(target_result==dynamic_result=='L'+cls['name']+';', 'Exact original factory result required')"),
], dict(RULE=RULE, INTEGER=INTEGER))
_box, BOX_SOURCE = H.project(H.PUBLIC.instance_site, [
    *_occurrences,
    ("require(reference(target_result),'boxing_result_deferred')",
     "require(target_result=='I' and dynamic_result==INTEGER, 'Exact result boxing required')"),
], dict(RULE=RULE, INTEGER=INTEGER))


def _ordinary(sources, cls, member, static):
    require(member['access'] & 0x50f == (9 if static else 1)
            and member['class_id'] == cls['id'] and member['class_sha256'] == cls['origin']['sha256'],
            'Public concrete original Java method required')
    return R.F._with_code(sources, cls, member, H.PUBLIC.ordinary_instance_target(sources, cls, member))


def site(sources, host, constant):
    raw = sources.raw(host)
    require(type(constant) is int and 0 < constant < len(raw.cp) and raw.cp[constant]
            and raw.cp[constant][0] == 18, 'Original InvokeDynamic required')
    index, _ = raw.cp[constant][1]
    _, args = raw.bootstraps[index]
    require(len(args) == 3 and tuple(raw.cp[i][0] for i in args) == (16, 15, 16),
            'Expected MethodType, MethodHandle and MethodType')
    handle = C.handle(raw, args[1])
    require(candidate(raw, host, constant, handle) and host['access'] == raw.access
            and host['access'] & 0x601 == 1, 'Expected a public concrete lookup class')
    static = handle['reference_kind'] == 6
    plan = (_unbox if static else _box)(sources, host, constant)
    rows = plan['source_instructions']
    require(rows == R.F.SHARED.occurrences(sources, host, constant) and rows[0] == plan['source_instruction'],
            'Different original Integer Function instructions')
    if len(rows) == 1:
        # Keep the original single-site contract and generated origin byte-exact.
        del plan['source_instructions']
    loader = host['origin']['loader']
    wrapper = sources.lookup(loader, 'java/lang/Integer')
    interface = sources.lookup(loader, FUNCTION)
    for cls in (wrapper, interface):
        require(cls is not None and cls['origin']['source_id'] == 'jdk:java.base'
                and cls['origin']['loader'] == 'bootstrap' and not cls['origin'].get('generated')
                and cls['access'] == sources.raw(cls).access and cls['access'] & 1,
                'Original public bootstrap class required')
    require(wrapper['access'] & 16 and interface['id'] == plan['interface']['class_id'],
            'Final Integer and original Function required')
    member = plan['implementation_member']
    plan['ordinary_target'] = _ordinary(sources, host, member, static)
    if static:
        plan['reference_loader_constraints'] = H.PUBLIC.reference_loader_constraints(
            sources, host, host, [], plan['implementation_result'])
        conversion = C.source_member(sources, wrapper, 'intValue', '()I')
    else:
        conversion = C.source_member(sources, wrapper, 'valueOf', '(I)' + INTEGER)
        plan['invocation']['virtual_override_selection_required'] = True
    plan['integer_adapter'] = dict(
        member=conversion, annotations=_ordinary(sources, wrapper, conversion, not static),
        final_wrapper=True, module_access=H.PUBLIC.public_module_access(sources, host, wrapper),
        loader_constraints=H.PUBLIC.reference_loader_constraints(sources, host, wrapper, [INTEGER], 'V'))
    require(domain(plan), 'Inconsistent Integer Function contract')
    return plan


def domain(plan):
    if plan.get('rule') != RULE:
        return False
    try:
        impl, member = plan['implementation'], plan['implementation_member']
        host, adapter = plan['host'], plan['integer_adapter']
        owner = 'L' + host['name'] + ';'
        static = impl['reference_kind'] == 6
        if not static:
            call = plan['invocation']
            if not (impl['reference_kind'] == call['reference_kind'] == 5 and call['opcode'] == 182
                    and call['receiver_source'] == 'SAM0' and call['declared_arguments'] == []
                    and call['effective_arguments'] == [owner] and call['virtual_override_selection_required'] is True
                    and call['declaring_owner_initialization_requested'] is False
                    and call['direct_declared_Java_body_required'] is False):
                return False
        arg, result = (INTEGER, owner) if static else (owner, INTEGER)
        wrapper = adapter['member']
        for decl, proof in ((wrapper, adapter['annotations']), (member, plan['ordinary_target'])):
            if not (decl['code_sha256'] and decl['class_sha256'] == proof['class_sha256']
                    and proof['CallerSensitive'] is False and proof['signature_polymorphic'] is False):
                return False
        return (plan['captures'] == [] and plan['factory_descriptor'] == FACTORY
                and plan['interface']['name'] == FUNCTION and plan['sam_name'] == 'apply'
                and plan['sam_descriptor'] == SAM and plan['sam_arguments'] == [OBJECT]
                and plan['sam_result'] == OBJECT and plan['instantiated_arguments'] == [arg]
                and plan['instantiated_result'] == result and plan['instantiated_descriptor'] == '(' + arg + ')' + result
                and impl['interface'] is False and impl['owner'] == host['name']
                and all(member[k] == impl[k] for k in ('name', 'owner', 'descriptor'))
                and member['class_id'] == host['class_id'] and member['class_sha256'] == host['origin']['sha256']
                and member['access'] & 0x50f == (9 if static else 1)
                and impl['descriptor'] == ('(I)' + owner if static else '()I')
                and plan['implementation_arguments'] == (['I'] if static else [owner])
                and plan['implementation_result'] == (owner if static else 'I')
                and adapter['final_wrapper'] is True and wrapper['owner'] == 'java/lang/Integer'
                and (wrapper['name'], wrapper['descriptor'], wrapper['access'] & 0x50f) ==
                (('intValue', '()I', 1) if static else ('valueOf', '(I)' + INTEGER, 9))
                and adapter['loader_constraints'] == [dict(descriptor=INTEGER, host_type_id=wrapper['class_id'],
                                                          declaring_loader_type_id=wrapper['class_id'])])
    except (KeyError, IndexError, TypeError):
        return False


_shared_instructions = clone(R.F.SHARED.instructions, RULE=RULE)


def instructions(plan):
    require(plan['rule'] == RULE, 'Different Integer Function rule')
    if 'source_instructions' not in plan:
        return [plan['source_instruction']]
    return _shared_instructions(plan)


instruction_origin = clone(R.F.SHARED.instruction_origin, instructions=instructions)


def verify_contract(sources, plan):
    require(domain(plan) and site(sources, sources.classes[plan['host']['class_id']], plan['constant']) == plan,
            'Original Integer Function changed')
    return instructions(plan)


_writer, WRITER_SOURCE = H.project(H.generated_class, [
    ("adapter=plan['scalar_adapter'];invoke(sam,182,adapter['unbox']);invoke(sam,184,impl)\n"
     "        if adapter['box']is not None:invoke(sam,184,adapter['box'])",
     "wrapper=plan['integer_adapter']['member']\n"
     "        receiver,callee=(wrapper,impl) if impl['reference_kind']==6 else (impl,wrapper)\n"
     "        invoke(sam,182,receiver);invoke(sam,184,callee)"),
], dict(SCALAR_RULE=RULE))


def generated_class(plan):
    require(domain(plan), 'Expected original integer Function')
    return _writer(plan)


def semantics(blob, plan, record=None):
    """Decode the generated constant pool and the instructions independently."""
    require(domain(plan), 'Expected a validated integer Function')
    raw = C.I.Source(blob)
    require(raw.name == plan['generated_name'] and raw.parent == 'java/lang/Object'
            and raw.access == 0x1030 and raw.interfaces == [FUNCTION] and not raw.fields and not raw.attrs
            and [(m['name'], m['descriptor'], m['access']) for m in raw.methods] == [
                ('<init>', '()V', 0x1002), ('$capture', FACTORY, 0x1009), ('apply', SAM, 0x1011)],
            'Expected a zero-capture Function class')
    ctor = [('load', 0), (183, 'java/lang/Object', '<init>', '()V', False, None), (177,)]
    factory = [(187, raw.name), (89,), (183, raw.name, '<init>', '()V', False, None), (176,)]
    impl = plan['implementation']
    owner, name, desc = impl['owner'], impl['name'], impl['descriptor']
    if impl['reference_kind'] == 6:
        sam = [('load', 1), (192, 'java/lang/Integer'), (182, 'java/lang/Integer', 'intValue', '()I', False, None),
               (184, owner, name, desc, False, None), (176,)]
    else:
        sam = [('load', 1), (192, owner), (182, owner, name, desc, False, None),
               (184, 'java/lang/Integer', 'valueOf', '(I)' + INTEGER, False, None), (176,)]
    require([R.V.steps(raw, m) for m in raw.methods] == [ctor, factory, sam],
            'Incorrect Integer conversion, invocation order or reference return')
    if record is not None:
        for row, method in zip(record['methods'], raw.methods, strict=True):
            code = raw.code(method)['bytes']
            require(row['code_length'] == len(code) and row['code_sha256'] == hashlib.sha256(code).hexdigest(),
                    'Generated Integer Function Code differs')
    return dict(verified=True, independent_generated_Class_semantics=True, methods=3,
                original_Java_callees_executed=False, full_game_ready=False)


def record_semantics(record, blob):
    require(record['origin']['generated']['generator'] == RULE, 'Different Integer Function generator')
    return semantics(blob, record['contract'], record)


F = SimpleNamespace(instructions=instructions, instruction_origin=instruction_origin, C=C,
                    verify_contract=verify_contract, generated_class=generated_class)
F.record = clone(R.F.SHARED.record, verify_contract=verify_contract, generated_class=generated_class,
                 instruction_origin=instruction_origin)
record = clone(R.MIRROR.record, S=F)


def normal_record(g, blob, cid, uid, fid, *, mirror_authority):
    validate = clone(R._normal_record, F=F, record_semantics=record_semantics, mirror_authority=mirror_authority)
    return validate(g, blob, cid, uid, fid)
