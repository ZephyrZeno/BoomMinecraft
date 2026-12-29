"""Original static cohorts with complete shared-CP origin.

Single sites retain their existing reference or exact-primitive source rule.
The additive shared branch requires every original method/Code/PC occurrence
and preserves one factory identity. Reference captures precede the original
SAM arguments in calls to static Consumer, BiConsumer and Comparator targets.
"""
import copy
import re
import importlib.util
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]


def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


H=load('static_cohort_existing_reference','normal-lambda-initializer-source.py')
E=load('static_cohort_existing_exact_int','normal-lambda-exact-primitive-source.py')
X=load('static_cohort_original_occurrences','normal-lambda-shared-cp-source.py')
FUNCTION=load('static_cohort_function_declarations','normal-lambda-function-declarations.py')
C=H.C
CLOCK=H.MODULE.CLOCK
require=C.require
SHARED_RULE='normal-lambda-shared-static-reference-v1'
_shared,SHARED_SOURCE_INVERSE=H.project(C.site,[
    ("require(len(occurrences)==1,'shared_constant_pool_entry_multiple_instructions_deferred')",
     "require(len(occurrences)>1,'Real shared original CP required')"),
    ('source_instruction=occurrences[0],binding_label=',
     'source_instruction=occurrences[0],source_instructions=occurrences,binding_label=')],dict(RULE=SHARED_RULE))


BOOLEAN_RULE = 'normal-lambda-static-boolean-result-v1'
BOXED_BOOLEAN = 'Ljava/lang/Boolean;'

# Keep the original access, handle, loader, SAM and Code checks. A single
# constant can occur at multiple PCs, all belonging to one generated factory.
_boolean_site, BOOLEAN_SOURCE_INVERSE = H.project(C.site, [
    ("require(dynamic_result=='V' or target_result==dynamic_result,'primitive_result_exact_or_void_required')",
     "require(dynamic_result=='Z' and target_result==BOXED_BOOLEAN,'Expected a boxed Boolean predicate')"),
    ("require(len(occurrences)==1,'shared_constant_pool_entry_multiple_instructions_deferred')",
     "require(occurrences,'Missing original boolean factory')"),
    ('source_instruction=occurrences[0],binding_label=',
     'source_instruction=occurrences[0],source_instructions=occurrences,binding_label=')],
    dict(RULE=BOOLEAN_RULE, BOXED_BOOLEAN=BOXED_BOOLEAN))

_boolean_class, BOOLEAN_CLASS_INVERSE = H.project(C.generated_class, [
    ("if desired=='V' and result!='V':sam.append(0x58 if result in ('J','D') else 0x57)",
     "if result==BOXED_BOOLEAN:ref(sam,0xb6,p.member(10,'java/lang/Boolean','booleanValue','()Z'))")],
    dict(BOXED_BOOLEAN=BOXED_BOOLEAN))


def boolean_result(plan):
    """Accept only a noncapturing static predicate with an boxed Boolean result."""
    if plan.get('rule') != BOOLEAN_RULE or plan.get('captures') != []:
        return False
    try:
        impl, member = plan['implementation'], plan['implementation_member']
        result = plan['implementation_result']
        args = plan['implementation_arguments']
        if not (impl['reference_kind'] == 6 and not impl['interface']
                and impl['owner'] == member['owner'] == plan['host']['name']
                and member['class_id'] == plan['host']['class_id']
                and impl['name'] == member['name'] and member['access'] & 0x508 == 8
                and member['code_sha256'] and impl['descriptor'] == member['descriptor']
                and plan['sam_result'] == plan['instantiated_result'] == 'Z'
                and result == BOXED_BOOLEAN and 0 < len(args) <= 15
                and plan['factory_descriptor'] == '()L' + plan['interface']['name'] + ';'):
            return False
        for field, descriptor, ret in (('sam_arguments', plan['sam_descriptor'], 'Z'),
                                       ('instantiated_arguments', plan['instantiated_descriptor'], 'Z'),
                                       ('implementation_arguments', impl['descriptor'], result)):
            parts = plan[field]
            if not (len(parts) == len(args) and all(C.reference(t) for t in parts)
                    and descriptor == '(' + ''.join(parts) + ')' + ret):
                return False
        unbox = plan['result_unbox']
        return (unbox['owner'] == 'java/lang/Boolean' and unbox['name'] == 'booleanValue'
                and unbox['descriptor'] == '()Z' and unbox['loader'] == 'bootstrap'
                and unbox['source_id'] == 'jdk:java.base' and unbox['access'] & 0x50f == 1
                and type(unbox['method']) is int and unbox['method'] >= 0 and bool(unbox['code_sha256']))
    except (KeyError, TypeError, AttributeError):
        return False


def _boolean_contract(sources, host, constant, occurrences):
    plan = _boolean_site(sources, host, constant)
    require(occurrences == plan['source_instructions'], 'Incomplete original boolean factory positions')
    member = plan['implementation_member']
    interface = sources.classes[plan['interface']['class_id']]
    result = plan['implementation_result']
    cls = sources.lookup('bootstrap', 'java/lang/Boolean')
    require(cls and cls['access'] & 0x211 == 0x11 and not cls['origin'].get('generated')
            and sources.lookup(host['origin']['loader'], cls['name']) == cls,
            'Expected the original final Boolean class in both loader views')
    unbox = C.source_member(sources, cls, 'booleanValue', '()Z')
    boundary = E.ordinary_static_boundary(sources, host, sources.classes[member['class_id']], member,
                                          interface, plan['implementation_arguments'], result)
    plan = dict(plan, result_unbox=unbox, **boundary)
    require(boolean_result(plan), 'Unsupported boolean result adapter')
    return plan


def reference_consumer(plan):
    """Permit Object -> T checkcast, including array T, with no result conversion."""
    if (plan.get('rule') != C.RULE or plan.get('captures') != []
            or plan.get('factory_descriptor') != '()Ljava/util/function/Consumer;'
            or plan.get('interface', {}).get('name') != 'java/util/function/Consumer'
            or plan.get('sam_name') != 'accept' or plan.get('sam_descriptor') != '(Ljava/lang/Object;)V'
            or plan.get('sam_arguments') != ['Ljava/lang/Object;']
            or not all(plan.get(k) == 'V' for k in ('sam_result', 'instantiated_result', 'implementation_result'))):
        return False
    args = plan.get('instantiated_arguments', [])
    if len(args) != 1 or not C.reference(args[0]) or args != plan.get('implementation_arguments'):
        return False
    target = plan['implementation']
    return (target['reference_kind'] == 6 and target['descriptor'] == plan['instantiated_descriptor']
            == '(' + args[0] + ')V' and plan['implementation_member']['descriptor'] == target['descriptor'])


def _static_references(plan, interface, name, arity, result, *, minimum_captures=1):
    """Keep both the constructor and the static target within the 16-cell call frame."""
    if (plan.get('rule') != C.RULE or plan.get('sam_name') != name
            or plan.get('interface', {}).get('name') != interface):
        return False
    captures = plan.get('captures')
    args = plan.get('instantiated_arguments')
    if (not isinstance(captures, list) or not minimum_captures <= len(captures) <= 16 - arity
            or not isinstance(args, list) or len(args) != arity
            or not all(isinstance(t, str) and C.reference(t) for t in captures + args)):
        return False
    member, handle = plan.get('implementation_member', {}), plan.get('implementation', {})
    target_args = args
    if 'consumer_widening' in plan:
        proof = plan['consumer_widening']
        if (interface != 'java/util/function/Consumer' or arity != 1 or not isinstance(proof, dict)
                or proof.get('source') != args[0] or not _class_pair(args[0], proof.get('target'))
                or not proof.get('loader') or proof['loader'] != plan.get('host', {}).get('origin', {}).get('loader')
                or any(type(proof.get(k)) is not int or proof[k] < 0 for k in ('source_id', 'target_id'))
                or proof['source_id'] == proof['target_id']):
            return False
        target_args = [proof['target']]
    signature = '(' + ''.join(captures + target_args) + ')' + result
    erased = ['Ljava/lang/Object;'] * arity
    return (plan.get('factory_descriptor') == '(' + ''.join(captures) + ')L' + interface + ';'
            and plan.get('sam_descriptor') == '(' + ''.join(erased) + ')' + result
            and plan.get('sam_arguments') == erased
            and plan.get('instantiated_descriptor') == '(' + ''.join(args) + ')' + result
            and plan.get('implementation_arguments') == captures + target_args
            and all(plan.get(k + '_result') == result for k in ('sam', 'instantiated', 'implementation'))
            and handle.get('reference_kind') == 6 and handle.get('interface') is False
            and handle.get('descriptor') == member.get('descriptor') == signature
            and all(handle.get(k) and handle[k] == member.get(k) for k in ('name', 'owner'))
            and member.get('access', 0) & 0x508 == 8 and bool(member.get('code_sha256')))


def _class_pair(source, target):
    return source != target and all(isinstance(t, str) and t.startswith('L') and t.endswith(';')
                                    and len(t) > 2 for t in (source, target))


def _consumer_site(sources, plan):
    """Preserve the instantiated checkcast when the static Consumer body takes a supertype."""
    captures = plan['captures']
    actual, parameters = plan['instantiated_arguments'], plan['implementation_arguments']
    if (plan['rule'] != C.RULE or not captures or plan['interface']['name'] != 'java/util/function/Consumer'
            or len(actual) != 1 or len(parameters) != len(captures) + 1
            or parameters[:-1] != captures or not _class_pair(actual[0], parameters[-1])):
        return plan
    source, target = actual[0], parameters[-1]
    loader = plan['host']['origin']['loader']
    left, right = sources.ty(loader, source), sources.ty(loader, target)
    require(right['id'] in left['ancestors'] and sources.assignable(loader, source, target),
            'Consumer parameter must widen to a resolved supertype')
    proof = dict(loader=loader, source=source, target=target, source_id=left['id'], target_id=right['id'])
    return dict(plan, consumer_widening=proof)


def captured_consumer(plan):
    return _static_references(plan, 'java/util/function/Consumer', 'accept', 1, 'V')


def captured_biconsumer(plan):
    return _static_references(plan, 'java/util/function/BiConsumer', 'accept', 2, 'V')


_COMPARE = ('compare', '(Ljava/lang/Object;Ljava/lang/Object;)I')
_EQUALS = ('equals', '(Ljava/lang/Object;)Z')


def _comparator_declarations(sources, interface, abstract, name, sam):
    """Prove exactly which Comparator declaration is implemented by Object."""
    require((name, sam) == _COMPARE and abstract == {_COMPARE, _EQUALS},
            'Unexpected Comparator abstract methods')
    root = sources.lookup('bootstrap', 'java/lang/Object')
    for cls, expected in ((interface, 'java/util/Comparator'), (root, 'java/lang/Object')):
        require(cls and cls['name'] == expected and cls['origin']['loader'] == 'bootstrap'
                and cls['origin']['source_id'] == 'jdk:java.base'
                and not cls['origin'].get('generated') and not cls['origin'].get('transformed'),
                'Expected original java.base Comparator and Object')
    compare = C.source_member(sources, interface, *_COMPARE)
    equals = C.source_member(sources, interface, *_EQUALS)
    inherited = C.source_member(sources, root, *_EQUALS)
    require(all(m['access'] == 0x401 and m['code_sha256'] is None for m in (compare, equals))
            and inherited['access'] == 1 and inherited['code_sha256'],
            'Comparator.equals must match the original public Object.equals')
    return dict(compare=compare, equals=equals, inherited=inherited)


# Both exceptions require original member evidence, including the inherited Object method.
_comparator_site, COMPARATOR_SOURCE_INVERSE = H.project(C.site, [
    ("require(abstract=={(name,sam)},'single_exact_erased_SAM_required')",
     "members=_comparator_declarations(sources,interface,abstract,name,sam)"),
    ("return dict(schema=1,rule=RULE,host=", "return dict(schema=1,rule=RULE,comparator_declarations=members,host=")
], dict(_comparator_declarations=_comparator_declarations))


_function_site, FUNCTION_SOURCE_INVERSE = H.project(C.site, [
    ("require(abstract=={(name,sam)},'single_exact_erased_SAM_required')",
     "members=declarations(source,sources,interface,abstract,name,sam)"),
    ("return dict(schema=1,rule=RULE,host=", "return dict(schema=1,rule=RULE,function_declarations=members,host=")
], dict(declarations=FUNCTION.declarations, source=C))


def captured_comparator(plan):
    return bool(plan.get('captures')) and static_comparator(plan)


def static_comparator(plan):
    """A compare bridge takes exactly two reference arguments after any captures."""
    return (_static_references(plan, 'java/util/Comparator', 'compare', 2, 'I', minimum_captures=0)
            and comparator_declarations_match(plan))


def comparator_declarations_match(plan):
    """Check the same compare and inherited equals identities for both handle kinds."""
    proof = plan.get('comparator_declarations', {})
    interface = plan['interface']
    if (not isinstance(proof, dict) or interface.get('name') != 'java/util/Comparator'
            or not interface.get('source_sha256') or type(interface.get('class_id')) is not int):
        return False
    for key, signature in (('compare', _COMPARE), ('equals', _EQUALS)):
        m = proof.get(key, {})
        if (not isinstance(m, dict) or (m.get('name'), m.get('descriptor')) != signature
                or m.get('loader') != 'bootstrap' or m.get('source_id') != 'jdk:java.base'
                or m.get('owner') != interface['name'] or m.get('class_id') != interface['class_id']
                or m.get('class_sha256') != interface['source_sha256']
                or m.get('access') != 0x401 or m.get('code_sha256') is not None):
            return False
    inherited = proof.get('inherited', {})
    return (isinstance(inherited, dict) and (inherited.get('name'), inherited.get('descriptor')) == _EQUALS
            and inherited.get('loader') == 'bootstrap' and inherited.get('source_id') == 'jdk:java.base'
            and inherited.get('owner') == 'java/lang/Object' and inherited.get('access') == 1
            and type(inherited.get('class_id')) is int and bool(inherited.get('class_sha256'))
            and bool(inherited.get('code_sha256')))


def reference_to_int(plan):
    """Match a noncapturing ToIntFunction with no boxing or numeric conversion."""
    obj = 'Ljava/lang/Object;'
    if (plan.get('rule') != C.RULE or plan.get('captures') != []
            or plan.get('interface', {}).get('name') != 'java/util/function/ToIntFunction'
            or plan.get('factory_descriptor') != '()Ljava/util/function/ToIntFunction;'
            or plan.get('sam_name') != 'applyAsInt' or plan.get('sam_descriptor') != '(' + obj + ')I'
            or plan.get('sam_arguments') != [obj] or not all(plan.get(k) == 'I' for k in
                ('sam_result', 'instantiated_result', 'implementation_result'))):
        return False
    actual, args = plan.get('instantiated_arguments', []), plan.get('implementation_arguments', [])
    if len(actual) != 1 or not C.reference(actual[0]) or args not in (actual, [obj]):
        return False
    # The instantiated type can be narrower than both erased signatures.
    # That checkcast must survive even when the target accepts Object.
    target, member = plan['implementation'], plan['implementation_member']
    return (target['reference_kind'] == 6 and member['access'] & 0x508 == 8
            and plan['instantiated_descriptor'] == '(' + actual[0] + ')I'
            and target['descriptor'] == member['descriptor'] == '(' + args[0] + ')I'
            and (member['owner'], member['name']) == (target['owner'], target['name']))


def array_int_function(plan):
    """Match an array factory or an indexed read from a captured reference array."""
    result = plan.get('instantiated_result')
    captures = plan.get('captures')
    if not isinstance(result, str):
        return False
    if captures == []:
        if not result.startswith('['):
            return False
        element = result[1:]
    else:
        element = result
        array = '[' + element
        # An indexed lookup can capture a bound, the array and a fallback
        # of its element type. The invocation supplies the final int index.
        if captures not in ([array], [array, 'I'], ['I', array, element]):
            return False
    return bool(re.fullmatch(r'L[^.;\[/]+(?:/[^.;\[/]+)*;', element)) and _int_function(plan, captures, result)


def boolean_capture_function(plan):
    """Static Function.apply with boolean and optional reference captures."""
    captures = plan.get('captures')
    args = plan.get('instantiated_arguments')
    result = plan.get('instantiated_result')
    if (plan.get('rule') != E.RULE or plan.get('interface', {}).get('name') != 'java/util/function/Function'
            or not isinstance(captures, list) or 'Z' not in captures or len(captures) > 15
            or not isinstance(args, list) or len(args) != 1
            or not all(isinstance(t, str) and C.reference(t) for t in [*args, result])
            or not all(isinstance(t, str) and (t == 'Z' or C.reference(t)) for t in captures)):
        return False
    impl = plan.get('implementation', {})
    member = plan.get('implementation_member', {})
    ordinary = plan.get('ordinary_target', {})
    prefix = '(' + ''.join(captures)
    return (plan.get('factory_descriptor') == prefix + ')Ljava/util/function/Function;'
            and plan.get('sam_name') == 'apply'
            and plan.get('sam_descriptor') == '(Ljava/lang/Object;)Ljava/lang/Object;'
            and plan.get('sam_arguments') == ['Ljava/lang/Object;']
            and plan.get('sam_result') == 'Ljava/lang/Object;'
            and plan.get('instantiated_descriptor') == '(' + args[0] + ')' + result
            and plan.get('implementation_arguments') == captures + args
            and plan.get('implementation_result') == result
            and impl.get('descriptor') == member.get('descriptor') == prefix + args[0] + ')' + result
            and impl.get('reference_kind') == 6 and impl.get('interface') is False
            and all(impl.get(k) and impl[k] == member.get(k) for k in ('owner', 'name'))
            and member.get('access', 0) & 0x508 == 8 and bool(member.get('code_sha256'))
            and bool(member.get('class_sha256')) and ordinary.get('class_sha256') == member['class_sha256']
            and ordinary.get('CallerSensitive') is False and ordinary.get('signature_polymorphic') is False
            and plan.get('primitive_type_adaptation') == 'exact_descriptor_identity_only'
            and plan.get('capture_layout') == E.capture_layout(captures))


def reference_int_function(plan):
    """Match a static implementation with object captures followed by an exact int."""
    result = plan.get('instantiated_result')
    captures = plan.get('captures')
    # The generated invocation has sixteen argument slots, including the SAM int.
    return (isinstance(captures, list) and len(captures) <= 15
            and all(isinstance(t, str) and re.fullmatch(r'L[^.;\[/]+(?:/[^.;\[/]+)*;', t)
                    for t in [*captures, result])
            and _int_function(plan, captures, result))


def int_function(plan):
    return array_int_function(plan) or reference_int_function(plan)


def _int_function(plan, captures, result):
    prefix = '(' + ''.join(captures)
    interface = 'java/util/function/IntFunction'
    impl = plan.get('implementation', {})
    member = plan.get('implementation_member', {})
    ordinary = plan.get('ordinary_target', {})
    return (plan.get('rule') == E.RULE
            and plan.get('interface', {}).get('name') == interface
            and plan.get('factory_descriptor') == prefix + ')L' + interface + ';'
            and plan.get('sam_name') == 'apply' and plan.get('sam_descriptor') == '(I)Ljava/lang/Object;'
            and plan.get('sam_result') == 'Ljava/lang/Object;'
            and plan.get('sam_arguments') == plan.get('instantiated_arguments') == ['I']
            and plan.get('instantiated_descriptor') == '(I)' + result
            and plan.get('implementation_arguments') == [*captures, 'I']
            and plan.get('implementation_result') == result
            and impl.get('descriptor') == member.get('descriptor') == prefix + 'I)' + result
            and impl.get('reference_kind') == 6 and member.get('access', 0) & 0x508 == 8
            and (member.get('owner'), member.get('name')) == (impl.get('owner'), impl.get('name'))
            and plan.get('capture_layout') == E.capture_layout(captures)
            and plan.get('primitive_type_adaptation') == 'exact_descriptor_identity_only'
            and ordinary.get('CallerSensitive') is False and ordinary.get('signature_polymorphic') is False)


def privileged_action(plan):
    """A noncapturing PrivilegedAction returning an exact reference through run()."""
    result = plan.get('implementation_result')
    if not isinstance(result, str) or not C.reference(result):
        return False
    target = plan.get('implementation', {})
    member = plan.get('implementation_member', {})
    return (plan.get('rule') == C.RULE and plan.get('captures') == []
            and plan.get('interface', {}).get('name') == 'java/security/PrivilegedAction'
            and plan.get('factory_descriptor') == '()Ljava/security/PrivilegedAction;'
            and plan.get('sam_name') == 'run' and plan.get('sam_descriptor') == '()Ljava/lang/Object;'
            and plan.get('sam_result') == 'Ljava/lang/Object;'
            and all(plan.get(k + '_arguments') == [] for k in ('sam', 'instantiated', 'implementation'))
            and plan.get('instantiated_result') == result
            and plan.get('instantiated_descriptor') == target.get('descriptor') == member.get('descriptor') == '()' + result
            and target.get('reference_kind') == 6 and member.get('access', 0) & 0x508 == 8)


def long_unary(plan):
    """Exact, noncapturing LongUnaryOperator backed by an ordinary static method."""
    target = plan.get('implementation', {})
    member = plan.get('implementation_member', {})
    ordinary = plan.get('ordinary_target', {})
    return (plan.get('rule') == E.RULE and plan.get('captures') == []
            and plan.get('factory_descriptor') == '()Ljava/util/function/LongUnaryOperator;'
            and plan.get('interface', {}).get('name') == 'java/util/function/LongUnaryOperator'
            and plan.get('sam_name') == 'applyAsLong'
            and plan.get('sam_descriptor') == plan.get('instantiated_descriptor') == '(J)J'
            and target.get('descriptor') == member.get('descriptor') == '(J)J'
            and target.get('reference_kind') == 6 and member.get('access', 0) & 0x508 == 8
            and plan.get('primitive_type_adaptation') == 'exact_descriptor_identity_only'
            and all(plan.get(k + '_arguments') == ['J'] and plan.get(k + '_result') == 'J'
                    for k in ('sam', 'instantiated', 'implementation'))
            and ordinary.get('CallerSensitive') is False and ordinary.get('signature_polymorphic') is False)


def thread_handler(plan):
    """A static, noncapturing Thread.UncaughtExceptionHandler with no conversions."""
    interface = 'java/lang/Thread$UncaughtExceptionHandler'
    args = ['Ljava/lang/Thread;', 'Ljava/lang/Throwable;']
    signature = '(' + ''.join(args) + ')V'
    member = plan.get('implementation_member', {})
    target = plan.get('implementation', {})
    return (plan.get('rule') in (C.RULE, SHARED_RULE) and plan.get('captures') == []
            and plan.get('interface', {}).get('name') == interface
            and plan.get('factory_descriptor') == '()L' + interface + ';'
            and plan.get('sam_name') == 'uncaughtException'
            and plan.get('sam_descriptor') == plan.get('instantiated_descriptor') == signature
            and target.get('descriptor') == member.get('descriptor') == signature
            and target.get('reference_kind') == 6 and member.get('access', 0) & 0x508 == 8
            and all(plan.get(k + '_arguments') == args and plan.get(k + '_result') == 'V'
                    for k in ('sam', 'instantiated', 'implementation')))


def thread_factory(plan):
    """Exact static ThreadFactory with reference and boolean captures in declaration order."""
    interface = 'java/util/concurrent/ThreadFactory'
    captures = plan.get('captures', [])
    if (not captures or len(captures) > 15 or 'Z' not in captures
            or any(t != 'Z' and not C.reference(t) for t in captures)):
        return False
    target = plan.get('implementation', {})
    member = plan.get('implementation_member', {})
    ordinary = plan.get('ordinary_target', {})
    args = ['Ljava/lang/Runnable;']
    result = 'Ljava/lang/Thread;'
    signature = '(' + args[0] + ')' + result
    prefix = '(' + ''.join(captures)
    return (plan.get('rule') == E.RULE and plan.get('interface', {}).get('name') == interface
            and plan.get('factory_descriptor') == prefix + ')L' + interface + ';'
            and plan.get('sam_name') == 'newThread'
            and plan.get('sam_descriptor') == plan.get('instantiated_descriptor') == signature
            and all(plan.get(k + '_arguments') == args for k in ('sam', 'instantiated'))
            and all(plan.get(k + '_result') == result for k in ('sam', 'instantiated', 'implementation'))
            and plan.get('implementation_arguments') == captures + args
            and target.get('descriptor') == member.get('descriptor') == prefix + signature[1:]
            and target.get('reference_kind') == 6 and member.get('access', 0) & 0x508 == 8
            and plan.get('primitive_type_adaptation') == 'exact_descriptor_identity_only'
            and ordinary.get('CallerSensitive') is False and ordinary.get('signature_polymorphic') is False)


def interface_initializer_callback(plan):
    """A noncapturing callback with a source-checked initializing interface."""
    init = plan.get('host_initializer')
    if not init or plan.get('rule') != E.RULE or plan.get('captures') != []:
        return False
    host, interface = plan['host'], plan['interface']
    origin, site = host['origin'], plan['source_instruction']
    target, member = plan['implementation'], plan['implementation_member']
    params = plan['sam_arguments']
    result = plan['sam_result']
    reference = E.reference_initializer_signature(params, result)
    if not reference and not E.initializer_signature(params, result):
        return False
    caller = init
    if 'host_factory' in plan:
        caller = plan['host_factory']
        if not (reference and caller and caller.get('name') not in (None, '<init>', '<clinit>')
                and caller.get('method') not in (None, init['method'], member['method'])
                and caller.get('code_sha256') and caller.get('access', 0) & 0x508 == 8
                and all(caller.get(k) == init[k] for k in
                        ('class_id', 'owner', 'class_sha256', 'source_id', 'loader'))):
            return False
    descriptor = '(' + ''.join(params) + ')' + result
    return (host['class_id'] == interface['class_id'] == init['class_id'] == member['class_id']
            and host['name'] == interface['name'] == init['owner'] == member['owner'] == target['owner']
            and origin['sha256'] == interface['source_sha256'] == init['class_sha256'] == member['class_sha256']
            and origin['loader'] == init['loader'] == member['loader']
            and origin['source_id'] == init['source_id'] == member['source_id']
            and plan['factory_descriptor'] == '()L' + host['name'] + ';'
            and init['name'] == '<clinit>' and init['descriptor'] == '()V' and bool(init['code_sha256'])
            and all(site[k] == caller[k] for k in ('method', 'code_sha256', 'name', 'descriptor'))
            and init['access'] & 0x508 == member['access'] & 0x508 == 8
            and member['method'] != init['method'] and member['name'] == target['name']
            and target['reference_kind'] == 6 and target['interface'] is True
            and params == plan['instantiated_arguments'] == plan['implementation_arguments']
            and plan['sam_descriptor'] == plan['instantiated_descriptor'] == target['descriptor']
            == member['descriptor'] == descriptor
            and result == plan['instantiated_result'] == plan['implementation_result']
            and plan['primitive_type_adaptation'] == 'exact_descriptor_identity_only'
            and plan['ordinary_target']['CallerSensitive'] is False
            and plan['ordinary_target']['signature_polymorphic'] is False)


def interface_initializer_action(plan):
    return plan.get('sam_result') == 'V' and interface_initializer_callback(plan)


def _action_signature(plan):
    """Single-site static void calls with only reference captures and arguments."""
    if (plan.get('rule') != C.RULE or plan.get('sam_result') != 'V'
            or plan.get('instantiated_result') != 'V' or plan.get('implementation_result') != 'V'):
        return False
    captures, erased, args = plan['captures'], plan['sam_arguments'], plan['instantiated_arguments']
    handle, member = plan['implementation'], plan['implementation_member']
    target = captures + args
    return (len(captures) <= 15 and len(erased) == len(args) <= 15 and len(target) <= 16
            and all(C.reference(t) for t in captures + erased + args)
            and plan['implementation_arguments'] == target
            and plan['factory_descriptor'] == '(' + ''.join(captures) + ')L' + plan['interface']['name'] + ';'
            and plan['sam_descriptor'] == '(' + ''.join(erased) + ')V'
            and plan['instantiated_descriptor'] == '(' + ''.join(args) + ')V'
            and handle['reference_kind'] == 6 and type(handle['interface']) is bool
            and handle['descriptor'] == member['descriptor'] == '(' + ''.join(target) + ')V'
            and all(handle[k] == member[k] for k in ('name', 'owner'))
            and member['access'] & 0x508 == 8 and bool(member['code_sha256']))


def reference_action(plan):
    """Preserve the Class vs InterfaceMethodref tag and original access proof."""
    if 'action_interface_owner' not in plan:
        return False
    try:
        host, member, proof = plan['host'], plan['implementation_member'], plan['ordinary_target']
        same = host['class_id'] == member['class_id']
        access = 'same_original_lookup_host' if same else 'same_locked_module_ordinary_member_access'
        return (_action_signature(plan) and plan['access_proof'] == access and plan['action_interface_owner'] is plan['implementation']['interface']
                and member['source_id'] == host['origin']['source_id']
                and member['loader'] == host['origin']['loader']
                and not member['name'].startswith('<') and (not member['access'] & 2 or same)
                and (same or bool(member['access'] & 1) or
                     host['name'].rpartition('/')[0] == member['owner'].rpartition('/')[0])
                and (not same or (host['name'] == member['owner']
                                  and host['origin']['sha256'] == member['class_sha256']))
                and proof['class_sha256'] == member['class_sha256']
                and proof['CallerSensitive'] is proof['signature_polymorphic'] is False
                and [row['descriptor'] for row in plan['reference_loader_constraints']]
                == plan['implementation_arguments']
                and all(row['host_type_id'] == row['declaring_loader_type_id']
                        for row in plan['reference_loader_constraints']))
    except (KeyError, TypeError, AttributeError):
        return False


# Preserve the static source reader and require both original class files to
# establish private access before generating a hidden nestmate.
_nest_site, NEST_SOURCE_INVERSE = H.project(C.site, [
    ("require(same_host or not target_member['access']&2,'private_target_requires_same_original_lookup_host')",
     "nest=private_nest_access(sources,cls,target_cls)"),
    ("access_proof='same_original_lookup_host' if same_host else 'same_locked_module_ordinary_member_access',",
     "access_proof='original_private_static_nestmate',nest_access=nest,")],
    dict(private_nest_access=H.private_nest_access))


def nest_function(plan):
    """A zero-capture, reference-only static Function in the original nest."""
    try:
        proof, host = plan['nest_access'], plan['host']
        member, impl = plan['implementation_member'], plan['implementation']
        origin, root = host['origin'], proof['original_nest_host']
        args, result = plan['instantiated_arguments'], plan['instantiated_result']
        return (plan['rule'] == C.RULE and plan['access_proof'] == 'original_private_static_nestmate'
                and impl['reference_kind'] == 6 and impl['interface'] is False
                and member['access'] & 0x50f == 10 and not member['name'].startswith('<')
                and all(member[k] == impl[k] for k in ('name', 'owner', 'descriptor'))
                and member['class_id'] == proof['declaring_class'] != proof['lookup_host'] == host['class_id']
                and proof['mode'] == 'same_original_runtime_package' and proof['hidden_NESTMATE_required'] is True
                and proof['private_non_overridable'] is True and proof['raw_NestHost_invented'] is False
                and proof['original_loader'] == origin['loader'] == member['loader'] == root['origin']['loader']
                and member['source_id'] == origin['source_id'] == root['origin']['source_id']
                and all(row['major'] >= 55 and row['module'] == proof['original_module_id']
                        and row['loader'] == proof['loader_key'] for row in (
                            proof['host_Class_module_record'], proof['declaring_Class_module_record']))
                and not plan['captures'] and plan['factory_descriptor'] == '()Ljava/util/function/Function;'
                and plan['interface']['name'] == 'java/util/function/Function' and plan['sam_name'] == 'apply'
                and plan['sam_descriptor'] == '(Ljava/lang/Object;)Ljava/lang/Object;'
                and args == plan['implementation_arguments'] and len(args) == 1 and C.reference(args[0])
                and result == plan['implementation_result'] and C.reference(result)
                and impl['descriptor'] == plan['instantiated_descriptor'] == '(' + args[0] + ')' + result)
    except (AttributeError, KeyError, IndexError, TypeError):
        return False


def reference_site(sources, host, constant):
    try:
        return H.MODULE.site(sources, host, constant)
    except ValueError as error:
        if type(error).__name__ != 'Deferred' or str(error) != 'private_target_requires_same_original_lookup_host':
            raise
    plan = _nest_site(sources, host, constant)
    require(nest_function(plan), 'Expected a private static Function in the original nest')
    for cid in (host['id'], plan['implementation_member']['class_id'], plan['nest_access']['original_nest_host']['class_id']):
        origin = sources.classes[cid]['origin']
        require(not origin.get('generated') and not origin.get('transformed') and origin['java_class_major'] >= 55,
                'Unmodified original nest members required')
    return plan


def domain(plan):
    if 'nest_access' in plan or plan.get('access_proof') == 'original_private_static_nestmate':
        return nest_function(plan)
    if 'consumer_widening' in plan:
        return captured_consumer(plan)
    if plan.get('rule') == BOOLEAN_RULE:
        return boolean_result(plan)
    if 'action_interface_owner' in plan:
        return reference_action(plan)
    if (plan.get('interface', {}).get('name') == FUNCTION.FUNCTION or 'function_declarations' in plan):
        if not FUNCTION.matches(plan):
            return False
    if 'host_initializer' in plan or 'host_factory' in plan:
        return interface_initializer_callback(plan)
    if boolean_capture_function(plan):
        return True
    if int_function(plan) or reference_to_int(plan) or static_comparator(plan) or captured_consumer(plan):
        return True
    if captured_biconsumer(plan) or reference_consumer(plan) or long_unary(plan) or thread_handler(plan) or thread_factory(plan) or CLOCK.domain(plan):
        return True
    return (plan['rule']in(C.RULE,SHARED_RULE,E.RULE)and plan['implementation']['reference_kind']==6
        and all(C.reference(t)or t in('I','F')for t in plan['captures'])
        and all(C.reference(t)for t in plan['sam_arguments']+plan['instantiated_arguments'])
        and all(C.reference(plan[k])for k in('sam_result','instantiated_result','implementation_result'))
        and len(plan['captures'])<=15 and len(plan['implementation_arguments'])<=16)


def site(sources,host,constant):
    raw=sources.raw(host);tag,(bootstrap,_)=raw.cp[constant];require(tag==18,'Original InvokeDynamic required');_,args=raw.bootstraps[bootstrap]
    require(len(args)==3,'Original standard metafactory required');impl=C.handle(raw,args[1]);require(impl['reference_kind']==6,'Original static handle required')
    rows=X.occurrences(sources,host,constant)
    if (impl['owner'] == host['name'] and not impl['interface']
            and C.method_type(raw, args[0]).endswith(')Z') and C.method_type(raw, args[2]).endswith(')Z')
            and raw.symbol(constant)['InvokeDynamic']['descriptor'].startswith('()')
            and impl['descriptor'].endswith(')' + BOXED_BOOLEAN)):
        return _boolean_contract(sources, host, constant, rows)
    if len(rows)>1:
        plan=_shared(sources,host,constant);require(plan['source_instructions']==rows,'Complete original shared CP occurrences required')
    elif CLOCK.handle(impl):
        plan=H.MODULE._cross_source_static_site(sources,host,constant,clock=True)
    elif (C.method_type(raw, args[0]) == _COMPARE[1]
          and raw.symbol(constant)['InvokeDynamic']['descriptor'].endswith(')Ljava/util/Comparator;')):
        plan = _comparator_site(sources, host, constant)
        require(static_comparator(plan), 'Expected a static Comparator with exact int result')
    elif raw.symbol(constant)['InvokeDynamic']['descriptor'].endswith(')L' + FUNCTION.FUNCTION + ';'):
        plan = _function_site(sources, host, constant)
        require(FUNCTION.matches(plan), 'Invalid Guava Function declaration identities')
    elif (C.method_type(raw,args[0]) == '(I)Ljava/lang/Object;'
          and raw.symbol(constant)['InvokeDynamic']['descriptor'].endswith(')Ljava/util/function/IntFunction;')):
        plan = E.primitive_site(sources,host,constant)
        require(int_function(plan), 'Expected a supported static IntFunction with an exact reference result')
    elif (host['access'] & 0x200 and impl['interface'] and impl['owner'] == host['name']
          and (E.initializer_signature(*C.P.signature(C.method_type(raw, args[0])))
               or (E.reference_initializer_signature(*C.P.signature(C.method_type(raw, args[0])))
                   and any(m['name'] == '<clinit>' for m in raw.methods)))
          and (impl['descriptor'].endswith(')V')
               or raw.symbol(constant)['InvokeDynamic']['descriptor'] == '()L' + host['name'] + ';')):
        plan = E.primitive_site(sources, host, constant, allow_host_initializer=True)
        require(interface_initializer_callback(plan), 'Expected a callback in its initializing interface')
    elif C.method_type(raw,args[0])=='(J)J':
        plan=E.primitive_site(sources,host,constant)
        require(long_unary(plan),'Expected a noncapturing exact LongUnaryOperator')
    else:
        params,_=C.P.signature(raw.symbol(constant)['InvokeDynamic']['descriptor'])
        plan=E.primitive_site(sources,host,constant)if any(not C.reference(t)for t in params)else reference_site(sources,host,constant)
    plan = _consumer_site(sources, plan)
    # Keep existing profiles and their generated identities byte-for-byte.
    # The original site parser already checks the metafactory, single abstract
    # method, access, capture prefix and each erased-to-instantiated cast.
    if not domain(plan) and _action_signature(plan):
        member = plan['implementation_member']
        target = sources.classes[member['class_id']]
        interface = sources.classes[plan['interface']['class_id']]
        boundary = E.ordinary_static_boundary(sources, host, target, member, interface,
                                              plan['implementation_arguments'], 'V')
        plan = dict(plan, action_interface_owner=bool(target['access'] & 0x200), **boundary)
    require(domain(plan),'Expected a supported static callback signature')
    return plan


def instructions(plan):
    primary=plan['source_instruction'];rows=plan.get('source_instructions')
    if plan['rule'] == BOOLEAN_RULE:
        require(rows and rows[0] == primary and len({(r['method'], r['pc']) for r in rows}) == len(rows),
                'Expected unique original boolean factory instructions')
        return rows
    if rows is None:
        require(plan['rule']!=SHARED_RULE,'Shared rule needs complete original occurrences');return[primary]
    require(plan['rule']==SHARED_RULE and len(rows)>1 and rows[0]==primary and len({(r['method'],r['pc'])for r in rows})==len(rows),
        'Complete unique shared instructions and primary required')
    return rows


def verify_contract(sources,plan):
    require(site(sources,sources.classes[plan['host']['class_id']],plan['constant'])==plan,'Complete original static-cohort contract differs')
    require(instructions(plan)==X.occurrences(sources,sources.classes[plan['host']['class_id']],plan['constant']),'Every original occurrence must be preserved')
    return True


def instruction_origin(plan):
    rows=instructions(plan);primary=rows[0]
    result=dict(host_method=primary['method'],host_Code_sha256=primary['code_sha256'],site=plan['constant'],pc=primary['pc'])
    if len(rows)>1:result['host_instructions']=copy.deepcopy(rows)
    return result


def generated_class(plan):
    require(domain(plan),'Qualified static callback Class program required');instructions(plan)
    if plan['rule'] == BOOLEAN_RULE:
        return _boolean_class(plan)
    return E.generated_class(plan)if plan['rule']==E.RULE else C.generated_class(plan)


def capture_layout(plan):
    if plan['rule']==E.RULE:return E.capture_layout(plan['captures'])
    fields=[dict(index=i,name='c'+str(i),descriptor=t,offset=8*i,reference=True,storage_bytes=8)for i,t in enumerate(plan['captures'])]
    return dict(abi=2,payload_bytes=8*len(fields),reference_prefix=len(fields),fields=fields)
