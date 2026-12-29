"""Original public and lookup-class REF8 constructors with complete shared-CP provenance.

This build-time profile accepts zero captures and up to fifteen arguments.
Primitive parameters require an exact supported SAM and wrapper conversion.
It preserves original access, module, loader, Class and Code checks.
No identities are allocated and no game graph is admitted here.
"""
import copy
import hashlib
import importlib.util
from pathlib import Path
import re
import types

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / filename)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


BASE = load('reference_constructor_original_rules', 'normal-lambda-initializer-source.py')
SHARED = load('reference_constructor_original_occurrences', 'normal-lambda-shared-cp-source.py')
CALLERS = load('reference_constructor_original_callers', 'normal-lambda-instance-cohort-source.py')
C = BASE.C
require = C.require
RULE = 'normal-lambda-public-reference-constructor-cohort-v1'
PRIVATE_RULE = 'normal-lambda-own-private-reference-constructor-v1'
LOOKUP_RULE = 'normal-lambda-own-package-or-protected-reference-constructor-v1'
LOOKUP_REF_INT_REF_RULE = 'normal-lambda-own-reference-integer-reference-constructor-v1'
LOOKUP_INT_REF_REF_RULE = 'normal-lambda-own-integer-reference-reference-constructor-v1'
LOOKUP_UNBOX_RULES = (LOOKUP_REF_INT_REF_RULE, LOOKUP_INT_REF_REF_RULE)
LOOKUP_RULES = (LOOKUP_RULE, *LOOKUP_UNBOX_RULES)
FUNCTION3 = 'com/mojang/datafixers/util/Function3'
PRIVATE_INT_RULE = 'normal-lambda-own-private-integer-constructor-v1'
PUBLIC_BOOLEAN_FUNCTION_RULE = 'normal-lambda-public-boolean-function-constructor-v1'
PUBLIC_BOOLEAN_RULE = 'normal-lambda-public-boolean-reference-constructor-v1'
PUBLIC_REF_INT_RULE = 'normal-lambda-public-reference-integer-constructor-v1'
PUBLIC_BOOLEAN_INT_RULE = 'normal-lambda-public-boolean-integer-reference-constructor-v1'
PUBLIC_FLOAT_PAIR_RULE = 'normal-lambda-public-float-float-reference-constructor-v1'
PUBLIC_INT_FUNCTION_RULE = 'normal-lambda-public-int-function-constructor-v1'
PUBLIC_UNBOX_RULES = (PUBLIC_BOOLEAN_FUNCTION_RULE, PUBLIC_BOOLEAN_RULE, PUBLIC_REF_INT_RULE, PUBLIC_BOOLEAN_INT_RULE, PUBLIC_FLOAT_PAIR_RULE)
UNBOX_RULES = (PRIVATE_INT_RULE, *LOOKUP_UNBOX_RULES, *PUBLIC_UNBOX_RULES)
RULES = (RULE, PRIVATE_RULE, LOOKUP_RULE, PUBLIC_INT_FUNCTION_RULE, *UNBOX_RULES)
PRIVATE_RULES = (PRIVATE_RULE, PRIVATE_INT_RULE)
INTEGER = 'Ljava/lang/Integer;'
BOOLEAN = 'Ljava/lang/Boolean;'
FLOAT = 'Ljava/lang/Float;'
OBJECT = 'Ljava/lang/Object;'
WRAPPERS = {'Z': ('java/lang/Boolean', 'booleanValue', '()Z'),
            'F': ('java/lang/Float', 'floatValue', '()F'),
            'I': ('java/lang/Integer', 'intValue', '()I')}
LOOKUP_ACCESS = 'same_original_lookup_class_package_or_protected_constructor'
PUBLIC_ACCESS = 'public_original_constructor_with_original_module_and_loader_identity'
PRIVATE_ACCESS = 'same_original_lookup_class_hidden_nestmate_private_constructor'


def ordinary_constructor(sources, cls, member):
    return _with_code(sources, cls, member, BASE.ordinary_constructor(sources, cls, member))


def _with_code(sources, cls, member, proof):
    raw = sources.raw(cls)
    method, = [m for m in raw.methods
               if (m['name'], m['descriptor']) == (member['name'], member['descriptor'])]
    code = raw.code(method)
    require(code is not None and hashlib.sha256(code['bytes']).hexdigest() == member['code_sha256'],
            'Exact original constructor Code digest required')
    return proof


def _own_constructor(sources, host, cls, member):
    origin = host['origin']
    require(host['id'] == cls['id'] and host['name'] == cls['name'] and origin == cls['origin']
            and not origin.get('generated') and member['class_id'] == host['id']
            and member['owner'] == host['name'] and member['class_sha256'] == origin['sha256']
            and member['loader'] == origin['loader'] and member['source_id'] == origin['source_id'],
            'Constructor must belong to the original lookup class')
    return _with_code(sources, cls, member, BASE.constructor_declaration(sources, cls, member))


def private_constructor(sources, host, cls, member):
    require(member['access'] & 7 == 2, 'Expected a private constructor')
    return _own_constructor(sources, host, cls, member)


def lookup_constructor(sources, host, cls, member):
    require(member['access'] & 7 in (0, 4), 'Expected a package-private or protected constructor')
    return _own_constructor(sources, host, cls, member)


_edits = [(e['before'], e['after']) for e in BASE.CTOR_SOURCE_INVERSE['edits']]
_edits += [
    ("require(not captures and len(declared_args)>0,'Public reference-argument constructor required')",
     "require(not captures and len(declared_args)<=15,'Public reference constructor must fit receiver plus15 arguments')"),
    ("require(len(occurrences)==1,'shared_constant_pool_entry_multiple_instructions_deferred')",
     "require(occurrences,'All original constructor factory occurrences required')"),
    ('source_instruction=occurrences[0],binding_label=',
     'source_instruction=occurrences[0],source_instructions=occurrences,binding_label='),
]
_site, SOURCE_INVERSE = BASE.project(BASE.PUBLIC.instance_site, _edits,
                                    dict(RULE=RULE, ordinary_constructor=ordinary_constructor))


# IntFunction.apply receives the primitive itself. Only its return type
# participates in the constructor's reference loader constraints.
_int_function_site, INT_FUNCTION_INVERSE = BASE.project(BASE.PUBLIC.instance_site, _edits + [
    ("require(all(reference(v) for v in captures+sam_args+dynamic_args+target_args),'reference_parameters_only')",
     "require(not captures and sam_args==dynamic_args==target_args==['I'] and sam_result=='Ljava/lang/Object;'"
     " and name=='apply' and interface['name']=='java/util/function/IntFunction'"
     " and interface['origin']['loader']=='bootstrap' and interface['origin']['source_id']=='jdk:java.base',"
     " 'Expected the original IntFunction.apply(int) constructor')"),
    ('loader_constraints=reference_loader_constraints(sources,cls,target_cls,target_args,target_result)',
     'loader_constraints=reference_loader_constraints(sources,cls,target_cls,[],target_result)'),
], dict(RULE=PUBLIC_INT_FUNCTION_RULE, ordinary_constructor=ordinary_constructor))


def _boolean_integer_reference(args):
    return (len(args) == 3 and args.count('I') == args.count('Z') == 1
            and all(t in ('Z', 'I') or C.reference(t) for t in args))


def float_pair_reference(args):
    return len(args) == 3 and args[:2] == ['F', 'F'] and C.reference(args[2])


def _mixed_arguments(rule, erased, actual, declared):
    if rule == PUBLIC_FLOAT_PAIR_RULE:
        return (float_pair_reference(declared) and erased == [OBJECT] * 3
                and actual == [FLOAT, FLOAT, declared[2]])
    if rule == PUBLIC_BOOLEAN_INT_RULE:
        return (_boolean_integer_reference(declared) and erased == [OBJECT] * 3
                and actual == [{'Z': BOOLEAN, 'I': INTEGER}.get(t, t) for t in declared])
    if rule in LOOKUP_UNBOX_RULES:
        index = 0 if rule == LOOKUP_INT_REF_REF_RULE else 1
        return (len(declared) == 3 and erased == [OBJECT] * 3 and declared[index] == 'I'
                and all(C.reference(arg) for i, arg in enumerate(declared) if i != index)
                and actual == [INTEGER if i == index else arg for i, arg in enumerate(declared)])
    if rule == PUBLIC_BOOLEAN_FUNCTION_RULE:
        return declared == ['Z'] and erased == [OBJECT] and actual == [BOOLEAN]
    if len(declared) != 2 or erased != [OBJECT, OBJECT]:
        return False
    first, second = declared
    if rule == PUBLIC_BOOLEAN_RULE:
        return first == 'Z' and C.reference(second) and actual == [BOOLEAN, second]
    return (rule == PUBLIC_REF_INT_RULE and C.reference(first) and second == 'I'
            and actual == [first, INTEGER])


def _mixed_unboxing_edits():
    # Only references participate in loader constraints.
    return [
        ("require(all(reference(v) for v in captures+sam_args+dynamic_args+target_args),'reference_parameters_only')",
         "require(not captures and mixed_arguments(RULE,sam_args,dynamic_args,target_args),"
         " 'Expected exact wrapper and reference arguments')"),
        ("require(all(sources.assignable(loader,t,a) for t,a in zip(dynamic_args,target_args[len(captures):])),\n"
         "        'instantiated_argument_must_widen_to_implementation')",
         "require(all(t==a for t,a in zip(dynamic_args,target_args) if reference(a)), 'Reference argument mismatch')"),
        ('loader_constraints=reference_loader_constraints(sources,cls,target_cls,target_args,target_result)',
         'loader_constraints=reference_loader_constraints(sources,cls,target_cls,'
         '[a for a in target_args if reference(a)],target_result)'),
    ]


def _public_unboxing_site(rule):
    return BASE.project(BASE.PUBLIC.instance_site, _edits + _mixed_unboxing_edits(),
                        dict(RULE=rule, ordinary_constructor=ordinary_constructor, mixed_arguments=_mixed_arguments))


_boolean_function_site, BOOLEAN_FUNCTION_INVERSE = _public_unboxing_site(PUBLIC_BOOLEAN_FUNCTION_RULE)
_boolean_site, BOOLEAN_SOURCE_INVERSE = _public_unboxing_site(PUBLIC_BOOLEAN_RULE)
_ref_int_site, REF_INT_SOURCE_INVERSE = _public_unboxing_site(PUBLIC_REF_INT_RULE)
_boolean_int_site, BOOLEAN_INT_SOURCE_INVERSE = _public_unboxing_site(PUBLIC_BOOLEAN_INT_RULE)
_float_pair_site, FLOAT_PAIR_SOURCE_INVERSE = _public_unboxing_site(PUBLIC_FLOAT_PAIR_RULE)


# Resolve access from the original declaration before selecting the reader.
def _own_site(rule, check):
    extra = _mixed_unboxing_edits() if rule in LOOKUP_UNBOX_RULES else []
    if rule == PRIVATE_INT_RULE:
        # Keep the constructor reader's access, occurrence and loader checks.
        # No reference widening rule may silently accept a primitive.
        extra = [
            ("require(all(reference(v) for v in captures+sam_args+dynamic_args+target_args),'reference_parameters_only')",
             "require(not captures and sam_args==[OBJECT]*len(target_args) and dynamic_args==[INTEGER]*len(target_args),"
             " 'Exact erased Object and instantiated Integer arguments required')"),
            ("require(all(sources.assignable(loader,t,a) for t,a in zip(dynamic_args,target_args[len(captures):])),\n"
             "        'instantiated_argument_must_widen_to_implementation')",
             "require(target_args and all(t=='I' for t in target_args),'Only exact int arguments allowed')"),
            ('loader_constraints=reference_loader_constraints(sources,cls,target_cls,target_args,target_result)',
             'loader_constraints=reference_loader_constraints(sources,cls,target_cls,[],target_result)'),
        ]
    return BASE.project(BASE.PUBLIC.instance_site, _edits + extra + [
        ("require(not target_member['access']&8 and target_member['access']&1 and target_cls['access']&1,\n"
         "        'public_original_declared_instance_target_required')",
         "require(target_cls['id']==cls['id'], 'Constructor lookup class mismatch')"),
        ('ordinary_target=ordinary_constructor(sources,target_cls,target_member)',
         'ordinary_target=own_constructor(sources,cls,target_cls,target_member)'),
    ], dict(RULE=rule, own_constructor=check, INTEGER=INTEGER, OBJECT=OBJECT, mixed_arguments=_mixed_arguments))


_private_site, PRIVATE_SOURCE_INVERSE = _own_site(PRIVATE_RULE, private_constructor)
_lookup_site, LOOKUP_SOURCE_INVERSE = _own_site(LOOKUP_RULE, lookup_constructor)
_lookup_mixed_site, LOOKUP_MIXED_SOURCE_INVERSE = _own_site(LOOKUP_REF_INT_REF_RULE, lookup_constructor)
_lookup_first_int_site, LOOKUP_FIRST_INT_INVERSE = _own_site(LOOKUP_INT_REF_REF_RULE, lookup_constructor)
_int_site, INT_SOURCE_INVERSE = _own_site(PRIVATE_INT_RULE, private_constructor)


def _unbox(sources, host, owner, name, descriptor):
    wrapper = sources.lookup(host['origin']['loader'], owner)
    require(wrapper is not None and wrapper['name'] == owner and wrapper['origin']['loader'] == 'bootstrap'
            and wrapper['origin']['source_id'] == 'jdk:java.base' and not wrapper['origin'].get('generated')
            and wrapper['access'] == sources.raw(wrapper).access and wrapper['access'] & 0x611 == 0x11,
            'Expected the original public final wrapper class')
    member = C.source_member(sources, wrapper, name, descriptor)
    require(member['access'] & 0x50f == 1 and member['owner'] == wrapper['name'],
            'Expected the original public wrapper method')
    ordinary = BASE.PUBLIC.ordinary_instance_target(sources, wrapper, member)
    return dict(member=member, ordinary_target=_with_code(sources, wrapper, member, ordinary),
                module_access=BASE.PUBLIC.public_module_access(sources, host, wrapper),
                final_wrapper=True, primitive_widening=False)


def unbox_arguments(plan):
    """Return one-based SAM argument positions in evaluation order."""
    if plan['rule'] == PUBLIC_FLOAT_PAIR_RULE:
        return (1, 2)
    if plan['rule'] == PUBLIC_BOOLEAN_INT_RULE:
        return tuple(i for i, t in enumerate(plan['implementation_arguments'], 1) if t in WRAPPERS)
    if plan['rule'] == PRIVATE_INT_RULE:
        return tuple(range(1, len(plan['sam_arguments']) + 1))
    if plan['rule'] in (PUBLIC_REF_INT_RULE, LOOKUP_REF_INT_REF_RULE):
        return (2,)
    return (1,) if plan['rule'] in (PUBLIC_BOOLEAN_FUNCTION_RULE, PUBLIC_BOOLEAN_RULE, LOOKUP_INT_REF_REF_RULE) else ()


def unbox_adapters(plan):
    """Return distinct wrapper dependencies, preserving the existing single-wrapper format."""
    if plan.get('rule') == PUBLIC_BOOLEAN_INT_RULE:
        return tuple(plan['constructor_unboxes'])
    return (plan['constructor_unbox'],) if 'constructor_unbox' in plan else ()


def unbox_calls(plan):
    """Map each one-based SAM position to its exact original conversion method."""
    positions = unbox_arguments(plan)
    adapters = unbox_adapters(plan)
    if len(adapters) == 1:
        adapters *= len(positions)
    return {position: adapter['member'] for position, adapter in zip(positions, adapters, strict=True)}


def _valid_wrapper(plan, adapter, expected):
    unbox = adapter['member']
    origin = adapter['ordinary_target']
    return ((unbox['owner'], unbox['name'], unbox['descriptor']) == expected
            and unbox['loader'] == 'bootstrap' and unbox['source_id'] == 'jdk:java.base'
            and unbox['access'] & 0x50f == 1
            and unbox['class_id'] != plan['implementation_member']['class_id']
            and unbox['method'] != plan['implementation_member']['method']
            and unbox['class_sha256'] == origin['class_sha256'] and bool(unbox['code_sha256'])
            and adapter['final_wrapper'] is True and adapter['primitive_widening'] is False
            and origin['CallerSensitive'] is origin['signature_polymorphic'] is False)


def conversion_shape(plan):
    """Recheck cached contracts without accepting a new wrapper or access mode."""
    try:
        dual = plan['rule'] == PUBLIC_BOOLEAN_INT_RULE
        if dual != ('constructor_unboxes' in plan) or (dual and 'constructor_unbox' in plan):
            return False
        if plan['rule'] == PUBLIC_INT_FUNCTION_RULE:
            return (not plan['captures'] and 'constructor_unbox' not in plan
                    and plan['interface']['name'] == 'java/util/function/IntFunction'
                    and plan['sam_name'] == 'apply' and plan['sam_result'] == OBJECT
                    and plan['sam_descriptor'] == '(I)' + OBJECT
                    and plan['sam_arguments'] == plan['instantiated_arguments'] == plan['implementation_arguments'] == ['I']
                    and plan['implementation']['descriptor'] == '(I)V'
                    and plan['implementation_member']['access'] & 7 == 1
                    and C.reference(plan['instantiated_result']))
        if plan['rule'] not in UNBOX_RULES:
            return 'constructor_unbox' not in plan
        args = plan['implementation_arguments']
        if plan['rule'] in PUBLIC_UNBOX_RULES or plan['rule'] in LOOKUP_UNBOX_RULES:
            lookup = plan['rule'] in LOOKUP_UNBOX_RULES
            interface = FUNCTION3 if lookup or dual or plan['rule'] == PUBLIC_FLOAT_PAIR_RULE else 'java/util/function/BiFunction'
            if plan['rule'] == PUBLIC_BOOLEAN_FUNCTION_RULE:
                interface = 'java/util/function/Function'
            if not (_mixed_arguments(plan['rule'], plan['sam_arguments'], plan['instantiated_arguments'], args)
                    and plan['interface']['name'] == interface and not plan['captures']
                    and plan['sam_name'] == 'apply' and plan['sam_result'] == OBJECT
                    and plan['implementation_member']['access'] & 7 in ((0, 4) if lookup else (1,))):
                return False
        if plan['rule'] == PRIVATE_INT_RULE and not (
                1 <= len(args) <= 15 and args == ['I'] * len(args)
                and plan['sam_arguments'] == [OBJECT] * len(args)
                and plan['instantiated_arguments'] == [INTEGER] * len(args)):
            return False
        if not (plan['implementation']['descriptor'] == '(' + ''.join(args) + ')V'
                and plan['instantiated_result'] == plan['implementation_result']):
            return False
        adapters = unbox_adapters(plan)
        # Two Float operands make separate calls to the same original method.
        primitives = list(dict.fromkeys(args[i - 1] for i in unbox_arguments(plan)))
        return (len(adapters) == len(primitives)
                and all(_valid_wrapper(plan, adapter, WRAPPERS[t])
                        for adapter, t in zip(adapters, primitives, strict=True))
                and all(len({a['member'][key] for a in adapters}) == len(adapters)
                        for key in ('class_id', 'method')))
    except (AttributeError, KeyError, TypeError, ValueError):
        return False


def site(sources, host, constant, *, private=False, lookup=False):
    require(type(private) is bool and type(lookup) is bool and not (private and lookup),
            'Expected one original constructor access mode')
    raw = sources.raw(host)
    require(type(constant) is int and 0 < constant < len(raw.cp)
            and raw.cp[constant] is not None and raw.cp[constant][0] == 18,
            'Original InvokeDynamic constant required')
    bootstrap, _ = raw.cp[constant][1]
    handle, args = raw.bootstraps[bootstrap]
    require(raw.cp[handle] is not None and raw.cp[handle][0] == 15,
            'Original bootstrap MethodHandle required')
    bsm = C.handle(raw, handle)
    require((bsm['reference_kind'], bsm['owner'], bsm['name'], bsm['descriptor'], bsm['interface'])
            == (6, C.BOOTSTRAP, 'metafactory', C.DESCRIPTOR, False), 'Exact standard metafactory required')
    require(len(args) == 3 and all(0 < i < len(raw.cp) and raw.cp[i] is not None for i in args)
            and tuple(raw.cp[i][0] for i in args) == (16, 15, 16),
            'Original MethodType/Handle/MethodType constants required')
    reader = _private_site if private else _lookup_site if lookup else _site
    descriptor = C.handle(raw, args[1])['descriptor']
    if private and re.fullmatch(r'\(I{1,15}\)V', descriptor):
        reader = _int_site
    elif lookup:
        declared, _ = C.P.signature(descriptor)
        if len(declared) == 3:
            if declared[0] == 'I':
                reader = _lookup_first_int_site
            elif declared[1] == 'I':
                reader = _lookup_mixed_site
    elif not private and float_pair_reference(C.P.signature(descriptor)[0]):
        reader = _float_pair_site
    elif not private and _boolean_integer_reference(C.P.signature(descriptor)[0]):
        reader = _boolean_int_site
    elif not private and not lookup and descriptor == '(Z)V':
        reader = _boolean_function_site
    elif not private and not lookup and descriptor.startswith('(Z'):
        reader = _boolean_site
    elif not private and not lookup and descriptor == '(I)V':
        reader = _int_function_site
    elif not private and not lookup and descriptor.endswith('I)V'):
        reader = _ref_int_site
    plan = reader(sources, host, constant)
    if plan['rule'] in UNBOX_RULES:
        if plan['rule'] == PUBLIC_BOOLEAN_INT_RULE:
            plan['constructor_unboxes'] = [_unbox(sources, host, *WRAPPERS[t])
                                           for t in plan['implementation_arguments'] if t in WRAPPERS]
        else:
            primitive = plan['implementation_arguments'][unbox_arguments(plan)[0] - 1]
            plan['constructor_unbox'] = _unbox(sources, host, *WRAPPERS[primitive])
        require(conversion_shape(plan), 'Expected exact constructor adaptation')
    require(C.reference(plan['sam_result']) and C.reference(plan['instantiated_result'])
            and sources.assignable(host['origin']['loader'], plan['implementation_result'], plan['instantiated_result']),
            'Allocated object must widen to a reference SAM result')
    plan['invocation'] = dict(reference_kind=8, opcode=183, allocation_opcode=187,
                              receiver_source='new_original_target_object',
                              declared_arguments=plan['implementation_arguments'],
                              effective_arguments=[plan['implementation_result']] + plan['implementation_arguments'],
                              declaring_owner_initialization_requested=True,
                              target_initialization_at_factory=False,
                              exact_original_normal_member_entry_required=True,
                              virtual_override_selection_required=False,
                              result_source='allocated_object_not_void_constructor_result')
    plan['access_proof'] = PRIVATE_ACCESS if private else LOOKUP_ACCESS if lookup else PUBLIC_ACCESS
    if lookup:
        target = plan['implementation_member']
        plan['lookup_access'] = dict(class_id=host['id'], name=host['name'], origin=copy.deepcopy(host['origin']),
                                     method=target['method'], access=target['access'])
    if private:
        plan['private_access'] = dict(lookup_host=copy.deepcopy(host), declaring_Class=copy.deepcopy(host['origin']),
                                      target_method=plan['implementation_member']['method'], hidden_nestmate=True,
                                      STRONG=True, raw_NestHost_invented=False, original_handle_preserved=True)
    require(plan['source_instructions'] == SHARED.occurrences(sources, host, constant),
            'Complete original constructor factory Code-PC provenance required')
    return plan


def instructions(plan):
    rows = plan['source_instructions']
    require(plan['rule'] in RULES and isinstance(rows, list) and rows
            and rows[0] == plan['source_instruction'], 'Exact constructor occurrence list required')
    require(len({(r['method'], r['pc']) for r in rows}) == len(rows), 'Duplicate constructor occurrence')
    require(all(set(r) == {'method', 'name', 'descriptor', 'pc', 'code_sha256'}
                and type(r['method']) is int and type(r['pc']) is int and r['pc'] >= 0
                and re.fullmatch('[0-9a-f]{64}', r['code_sha256']) for r in rows),
            'Whole original constructor caller identity required')
    return copy.deepcopy(rows)


def verify_contract(sources, plan):
    rows = instructions(plan)
    host = sources.classes[plan['host']['class_id']]
    require(site(sources, host, plan['constant'], private=plan['rule'] in PRIVATE_RULES,
                 lookup=plan['rule'] in LOOKUP_RULES) == plan,
            'Original constructor Class/bootstrap/Code-PC contract differs')
    return rows


def instruction_origin(plan):
    rows = instructions(plan)
    first = rows[0]
    result = dict(host_method=first['method'], host_Code_sha256=first['code_sha256'],
                  site=plan['constant'], pc=first['pc'])
    if len(rows) > 1:
        result['host_instructions'] = rows
    return result


def clone(function, **bindings):
    result = types.FunctionType(function.__code__, dict(function.__globals__, **bindings),
                                function.__name__, function.__defaults__)
    result.__kwdefaults__ = copy.copy(function.__kwdefaults__)
    return result


_writers = {rule: clone(BASE.generated_class, CTOR_RULE=rule) for rule in RULES}
_writers[PUBLIC_INT_FUNCTION_RULE], INT_WRITER_INVERSE = BASE.project(BASE.generated_class, [
    ("all(C.reference(t)for t in plan['sam_arguments']+plan['instantiated_arguments'])",
     "plan['sam_arguments']==plan['instantiated_arguments']==['I']"),
    ("sam.extend([25,i+1])", "sam.extend([21,i+1])"),
], dict(CTOR_RULE=PUBLIC_INT_FUNCTION_RULE))
_UNBOX = load('reference_constructor_integer_writer', 'normal-lambda-unboxing-constructor-source.py')
_unbox_writers = {rule: clone(_UNBOX.generated_class, RULE=rule) for rule in UNBOX_RULES}


def generated_class(plan):
    require(plan['rule'] in _writers, 'Expected a reference constructor')
    require(conversion_shape(plan), 'Unexpected constructor conversion')
    if plan['rule'] in UNBOX_RULES:
        calls = unbox_calls(plan)
        adapters = [dict(unbox=calls.get(i))
                    for i in range(1, len(plan['sam_arguments']) + 1)]
        return _unbox_writers[plan['rule']](dict(plan, constructor_adapters=adapters))
    return _writers[plan['rule']](plan)


record = clone(SHARED.record, verify_contract=verify_contract, generated_class=generated_class,
               instruction_origin=instruction_origin)
selected_callers = clone(CALLERS.selected_callers, verify_contract=verify_contract)
