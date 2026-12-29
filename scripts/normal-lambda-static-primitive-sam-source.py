"""Compose exact primitive callbacks with the static module profile.

The existing primitive Source API owns eligibility, Class serialization and
loader/access proofs. Exact int/boolean arguments can feed a reference result
or an uncaptured void action in the originating interface. Exact predicates
preserve each primitive argument and return a boolean. An exact (J)J callback
passes one full-width value through the same Context32 boundary.
Captured void consumers forward exact int and double arguments after references.
Reference predicates preserve the erased argument cast. Suppliers with no
dynamic arguments read captured state in declaration order.
"""
from pathlib import Path
import importlib.util
import re

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / filename)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


OLD = load('primitive_SAM_preserved_static_profile', 'normal-lambda-static-module-cohort-source.py')
C, H, E = OLD.C, OLD.H, OLD.E
require = C.require


def exact_predicate(plan):
    """Reference or I/Z captures followed by exact I/Z parameters and a Z return."""
    if 'host_initializer' in plan:
        return plan.get('sam_result') == 'Z' and OLD.F.interface_initializer_callback(plan)
    if (plan.get('rule') != E.RULE
            or plan.get('primitive_type_adaptation') != 'exact_descriptor_identity_only'):
        return False
    captures, args = plan.get('captures'), plan.get('sam_arguments')
    if (not isinstance(captures, list) or not isinstance(args, list)
            or len(captures) > 15 or not 1 <= len(args) <= 15 or len(captures) + len(args) > 16
            or not all(isinstance(t, str) and (C.reference(t) or t in ('I', 'Z')) for t in captures)
            or not all(t in ('I', 'Z') for t in args)):
        return False
    return _exact_static(plan, captures, args, args, 'Z')


def exact_void_consumer(plan):
    """A concrete static void target takes captured references followed by exact I/D values."""
    if (plan.get('rule') != E.RULE or 'host_initializer' in plan or 'source_instructions' in plan
            or 'long_function_declarations' in plan
            or plan.get('primitive_type_adaptation') != 'exact_descriptor_identity_only'):
        return False
    captures, args = plan.get('captures'), plan.get('sam_arguments')
    if (not isinstance(captures, list) or not isinstance(args, list)
            or not 1 <= len(captures) <= 15 or not 1 <= len(args) <= 15 or len(captures) + len(args) > 16
            or not all(isinstance(t, str) and C.reference(t) for t in captures)
            or not all(t in ('I', 'D') for t in args)):
        return False
    return _exact_static(plan, captures, args, args, 'V')


def _interface_int_target(plan):
    """Qualify a private static lambda body in the interface that owns the factory."""
    host = plan.get('host', {})
    origin = host.get('origin', {})
    member = plan.get('implementation_member', {})
    return (plan.get('interface', {}).get('name') == 'java/util/function/ToIntFunction'
            and plan.get('captures') == ['I'] and plan.get('sam_name') == 'applyAsInt'
            and member.get('access') == 0x100a  # private static synthetic
            and host.get('name') == member.get('owner')
            and host.get('class_id') is not None and host['class_id'] == member.get('class_id')
            and origin.get('sha256') == member.get('class_sha256')
            and all(origin.get(k) and origin[k] == member.get(k) for k in ('loader', 'source_id')))


def _exact_static(plan, captures, erased, instantiated, result, *, erased_result=None, declared=None,
                  declared_result=None):
    """Check the complete signature again at the metadata and assembly boundaries."""
    target, member = plan.get('implementation', {}), plan.get('implementation_member', {})
    ordinary = plan.get('ordinary_target', {})
    interface = plan.get('interface', {}).get('name')
    if erased_result is None:
        erased_result = result
    sam = '(' + ''.join(erased) + ')' + erased_result
    dynamic = '(' + ''.join(instantiated) + ')' + result
    parameters = captures + (instantiated if declared is None else declared)
    if declared_result is None:
        declared_result = result
    full = '(' + ''.join(parameters) + ')' + declared_result
    return (isinstance(interface, str) and bool(interface)
            and plan.get('factory_descriptor') == '(' + ''.join(captures) + ')L' + interface + ';'
            and plan.get('capture_layout') == E.capture_layout(captures)
            and plan.get('sam_arguments') == erased and plan.get('sam_descriptor') == sam
            and plan.get('instantiated_arguments') == instantiated and plan.get('instantiated_descriptor') == dynamic
            and plan.get('implementation_arguments') == parameters
            and plan.get('sam_result') == erased_result
            and plan.get('instantiated_result') == result and plan.get('implementation_result') == declared_result
            and target.get('reference_kind') == 6
            and (target.get('interface') is False
                 or (target.get('interface') is True and _interface_int_target(plan)))
            and target.get('descriptor') == member.get('descriptor') == full
            and all(target.get(k) is not None and target[k] == member.get(k) for k in ('owner', 'name'))
            and member.get('access', 0) & 0x508 == 8 and bool(member.get('code_sha256'))
            and bool(member.get('class_sha256')) and ordinary.get('class_sha256') == member['class_sha256']
            and ordinary.get('CallerSensitive') is False and ordinary.get('signature_polymorphic') is False)


_OBJECT = 'Ljava/lang/Object;'
_CALLBACKS = {
    'java/util/function/Predicate': ('test', [_OBJECT], 'Z'),
    'java/util/function/BooleanSupplier': ('getAsBoolean', [], 'Z'),
    'java/util/function/IntSupplier': ('getAsInt', [], 'I'),
    'java/util/function/Supplier': ('get', [], _OBJECT),
}


def _callback_shape(interface, captures):
    # Preserve the existing noncapturing ToIntFunction renderer.
    if interface == 'java/util/function/ToIntFunction' and captures == ['I']:
        return 'applyAsInt', [_OBJECT], 'I'
    return _CALLBACKS.get(interface)


def public_predicate(plan):
    """Check a cross-source public predicate with an erased argument and a possible widening conversion."""
    try:
        args, declared = plan['instantiated_arguments'], plan['implementation_arguments']
        member = plan['implementation_member']
        row, = plan['reference_loader_constraints']
        access = plan['module_access']
        return (plan['original_static_site_boundary'] == 'cross_source_public_static_only'
                and plan['access_proof'] == 'public_static_readable_exported_original_module_and_loader_identity'
                and plan['host']['origin']['source_id'] != member['source_id']
                and member['access'] & 0x50f == 9
                and plan['interface']['name'] == 'java/util/function/Predicate'
                and not plan['captures'] and plan['sam_name'] == 'test'
                and len(args) == len(declared) == 1 and C.reference(args[0]) and C.reference(declared[0])
                and plan['predicate_widening'] == dict(instantiated=args[0], declared=declared[0])
                and row['descriptor'] == declared[0] and row['host_type_id'] == row['declaring_loader_type_id']
                and all(p['fixed_original_source_loader_domain'] and not p['custom_dynamic_loader_access_proved']
                        and p['mode'] in ('same_original_module_or_classpath_unnamed',
                                          'original_readable_exported_package')
                        for p in (access, plan['functional_interface_module_access']))
                and _exact_static(plan, [], [_OBJECT], args, 'Z', declared=declared))
    except (AttributeError, KeyError, IndexError, TypeError, ValueError):
        return False


def predicate_site(sources, host, constant):
    # The public module reader checks original access, annotations, loader constraints and assignability.
    original = OLD.M.site(sources, host, constant)
    require(original['rule'] == OLD.M.RULE and not original['captures'], 'Expected a public static Predicate')
    actual, = original['instantiated_arguments']
    declared, = original['implementation_arguments']
    plan = dict(original, rule=E.RULE, capture_layout=E.capture_layout([]),
                primitive_type_adaptation='exact_descriptor_identity_only',
                predicate_widening=dict(instantiated=actual, declared=declared))
    require(public_predicate(plan), 'Invalid original predicate argument conversion')
    return plan


def exact_callback(plan):
    """Match a typed erased reference callback or a no-argument supplier."""
    shape = _callback_shape(plan.get('interface', {}).get('name'), plan.get('captures'))
    if (shape is None or plan.get('rule') != E.RULE or 'host_initializer' in plan
            or plan.get('primitive_type_adaptation') != 'exact_descriptor_identity_only'):
        return False
    name, erased, result = shape
    captures, actual = plan.get('captures'), plan.get('instantiated_arguments')
    if (plan.get('sam_name') != name or not isinstance(captures, list) or len(captures) > 15
            or not isinstance(actual, list) or len(actual) != len(erased)
            or not all(isinstance(t, str) and C.reference(t) for t in actual)
            or not all(isinstance(t, str) and (C.reference(t) or t in ('I', 'J', 'Z')) for t in captures)):
        return False
    if 'predicate_widening' in plan or 'original_static_site_boundary' in plan:
        return public_predicate(plan)
    # Existing reference-only and int/float Supplier records keep their rule.
    if result == _OBJECT and 'J' not in captures:
        return False
    return _exact_static(plan, captures, erased, actual, result)


def exact_reference_result(plan):
    """A static factory takes exact I/Z and reference parameters and returns a reference.

    Only the result may erase to Object. No parameter casts, boxing, or
    narrowing of the implementation result are needed for this case.
    """
    if (plan.get('rule') != E.RULE or 'host_initializer' in plan
            or plan.get('primitive_type_adaptation') != 'exact_descriptor_identity_only'):
        return False
    captures, args = plan.get('captures'), plan.get('sam_arguments')
    result, erased = plan.get('instantiated_result'), plan.get('sam_result')
    if (not isinstance(captures, list) or not isinstance(args, list)
            or len(captures) > 15 or len(args) > 15 or len(captures) + len(args) > 16
            or not all(isinstance(t, str) and C.reference(t) for t in captures)
            or not any(t in ('I', 'Z') for t in args)
            or not all(isinstance(t, str) and (C.reference(t) or t in ('I', 'Z')) for t in args)
            or not isinstance(result, str) or not C.reference(result) or erased not in (result, _OBJECT)):
        return False
    return _exact_static(plan, captures, args, args, result, erased_result=erased)


_LONG_FUNCTION = 'it/unimi/dsi/fastutil/longs/Long2ObjectFunction'
_FUNCTION = 'it/unimi/dsi/fastutil/Function'
_JAVA_FUNCTION = 'java/util/function/Function'
_JAVA_LONG = 'java/util/function/LongFunction'
_WIDE = '(J)' + _OBJECT
_GENERIC = '(' + _OBJECT + ')' + _OBJECT
# The erased get and both apply declarations have original default bodies.
_LONG_MEMBERS = {
    'sam': (_LONG_FUNCTION, 'get', _WIDE, 0x401),
    'erased': (_FUNCTION, 'get', _GENERIC, 0x401),
    'wide_apply': (_JAVA_LONG, 'apply', _WIDE, 0x401),
    'apply': (_JAVA_FUNCTION, 'apply', _GENERIC, 0x401),
    'default_get': (_LONG_FUNCTION, 'get', _GENERIC, 1),
    'default_wide_apply': (_LONG_FUNCTION, 'apply', _WIDE, 1),
    'default_apply': (_FUNCTION, 'apply', _GENERIC, 1),
}


def _long_declarations(sources, interface, abstract, name, sam):
    """Resolve only the verified fastutil hierarchy with its three default overrides."""
    require(interface['name'] == _LONG_FUNCTION and (name, sam) == ('get', _WIDE)
            and abstract == {(n, d) for _, n, d, a in _LONG_MEMBERS.values() if a == 0x401},
            'Unexpected long function abstract methods')
    owners = {}
    for owner, parents in ((_LONG_FUNCTION, [_FUNCTION, _JAVA_LONG]), (_FUNCTION, [_JAVA_FUNCTION]),
                           (_JAVA_FUNCTION, []), (_JAVA_LONG, [])):
        cls = sources.lookup(interface['origin']['loader'], owner)
        require(cls and cls['name'] == owner and not cls['origin'].get('generated')
                and not cls['origin'].get('transformed'), 'Original function interface required')
        raw = sources.raw(cls)
        require(raw.name == owner and raw.access & 0x601 == 0x601 and raw.interfaces == parents,
                'Different long function inheritance')
        origin = cls['origin']
        if owner in (_JAVA_FUNCTION, _JAVA_LONG):
            require(origin['loader'] == 'bootstrap' and origin['source_id'] == 'jdk:java.base',
                    'Original java.base function required')
        else:
            require(origin['loader'] == interface['origin']['loader']
                    and origin['source_id'] == interface['origin']['source_id'],
                    'Both fastutil interfaces must share a defining loader and archive')
        # Check the declaring owner too. A redeclaration can mask a default
        # without introducing a new signature in the set of abstract methods.
        shapes = {(n, d) for _, n, d, _ in _LONG_MEMBERS.values()}
        actual = [(m['name'], m['descriptor'], m['access']) for m in raw.methods
                  if (m['name'], m['descriptor']) in shapes or m['access'] & 0x400]
        expected = [(n, d, a) for o, n, d, a in _LONG_MEMBERS.values() if o == owner]
        require(sorted(actual) == sorted(expected), 'Different default method or abstract redeclaration')
        owners[owner] = cls
    require(owners[_LONG_FUNCTION] == interface, 'Different long function class')
    return {key: C.source_member(sources, owners[o], n, d) for key, (o, n, d, _) in _LONG_MEMBERS.items()}


def long_function(plan):
    if (plan.get('rule') != E.RULE or plan.get('interface', {}).get('name') != _LONG_FUNCTION
            or plan.get('sam_name') != 'get' or plan.get('captures') != [] or 'host_initializer' in plan
            or 'source_instructions' in plan or plan.get('primitive_type_adaptation') != 'exact_descriptor_identity_only'):
        return False
    result = plan.get('implementation_result')
    members = plan.get('long_function_declarations')
    if (not isinstance(result, str) or not C.reference(result) or not isinstance(members, dict)
            or members.keys() != _LONG_MEMBERS.keys()
            or not _exact_static(plan, [], ['J'], ['J'], result, erased_result=_OBJECT)):
        return False
    owners = {}
    for key, (owner, name, descriptor, access) in _LONG_MEMBERS.items():
        m = members[key]
        if not isinstance(m, dict):
            return False
        identity = tuple(m.get(k) for k in ('class_id', 'class_sha256', 'loader', 'source_id'))
        if (type(identity[0]) is not int or not all(identity[1:]) or owners.setdefault(owner, identity) != identity
                or (m.get('owner'), m.get('name'), m.get('descriptor'), m.get('access')) != (owner, name, descriptor, access)
                or type(m.get('method')) is not int or (not m.get('code_sha256') if access == 1 else m.get('code_sha256') is not None)):
            return False
    return (owners[_LONG_FUNCTION][:2] == (plan['interface']['class_id'], plan['interface']['source_sha256'])
            and owners[_LONG_FUNCTION][2:] == owners[_FUNCTION][2:]
            and owners[_JAVA_LONG][2:] == owners[_JAVA_FUNCTION][2:] == ('bootstrap', 'jdk:java.base')
            and len({m['method'] for m in members.values()}) == len(members))


def _shared_positions(plan):
    """One noncapturing factory per CP entry, retaining every original caller."""
    rows = plan.get('source_instructions')
    if (plan.get('rule') != E.RULE or 'host_initializer' in plan or 'long_function_declarations' in plan
            or plan.get('primitive_type_adaptation') != 'exact_descriptor_identity_only'
            or plan.get('captures') != [] or not isinstance(rows, list) or len(rows) < 2
            or rows[0] != plan.get('source_instruction')):
        return False
    return (all(isinstance(r, dict) and type(r.get('method')) is int and type(r.get('pc')) is int
                and r['pc'] >= 0 and r['method'] >= 0 and r.get('code_sha256') and r.get('name') and r.get('descriptor')
                for r in rows) and len({(r['method'], r['pc']) for r in rows}) == len(rows))


def shared_int_callback(plan):
    args = ['I', _OBJECT]
    return _shared_positions(plan) and _exact_static(plan, [], args, args, 'I')


def shared_int_function(plan):
    """The SAM accepts an int and exposes the instantiated reference through Object."""
    result = plan.get('implementation_result')
    exposed = plan.get('instantiated_result')
    return (_shared_positions(plan) and plan.get('interface', {}).get('name') == 'java/util/function/IntFunction'
            and plan.get('sam_name') == 'apply' and plan.get('implementation', {}).get('interface') is False
            and all(isinstance(t, str) and re.fullmatch(r'L[^.;\[/]+(?:/[^.;\[/]+)*;', t)
                    for t in (result, exposed))
            and _exact_static(plan, [], ['I'], ['I'], exposed, erased_result=_OBJECT, declared_result=result))


def _shared_function_site(sources, host, constant, rows):
    plan = _shared_int_site(sources, host, constant)
    require(shared_int_function(plan) and plan['source_instructions'] == rows,
            'Expected all original IntFunction positions')
    require(sources.assignable(host['origin']['loader'], plan['implementation_result'], plan['instantiated_result']),
            'IntFunction implementation must return a subtype of its instantiated result')
    return plan


_long_site, LONG_SOURCE_INVERSE = H.project(E.primitive_site, [
    ("require(abstract=={(name,sam)},'single_exact_erased_SAM_required')",
     "members=_long_declarations(sources,interface,abstract,name,sam)"),
    ("extra = {}", "extra = dict(long_function_declarations=members)")
], dict(_long_declarations=_long_declarations))

_shared_int_site, SHARED_INT_SOURCE_INVERSE = H.project(E.primitive_site, [
    ("require(len(occurrences)==1,'shared_constant_pool_entry_multiple_instructions_deferred')",
     "require(len(occurrences)>1,'shared_int_callback_needs_multiple_positions')"),
    ("extra = {}", "extra = dict(source_instructions=occurrences)")
], {})


def primitive_sam_domain(plan):
    if 'long_function_declarations' in plan:
        return long_function(plan)
    if plan.get('rule') == E.RULE and 'source_instructions' in plan:
        return shared_int_callback(plan) or shared_int_function(plan)
    if 'host_initializer' in plan:
        return OLD.F.interface_initializer_callback(plan)
    if plan.get('sam_result') == 'V':
        return exact_void_consumer(plan)
    if exact_predicate(plan) or exact_callback(plan) or OLD.F.long_unary(plan) or OLD.F.array_int_function(plan):
        return True
    return (plan.get('rule') == E.RULE and plan['implementation']['reference_kind'] == 6
            and plan['primitive_type_adaptation'] == 'exact_descriptor_identity_only'
            and all(C.reference(t) for t in plan['captures'])
            and any(t in ('I', 'Z') for t in plan['sam_arguments'])
            and all(C.reference(t) or t in ('I', 'Z') for t in
                    plan['sam_arguments'] + plan['instantiated_arguments'] + plan['implementation_arguments'])
            and all(C.reference(plan[k]) for k in ('sam_result', 'instantiated_result', 'implementation_result'))
            and len(plan['captures']) <= 15 and len(plan['sam_arguments']) <= 15
            and len(plan['implementation_arguments']) <= 16
            and plan['ordinary_target']['CallerSensitive'] is False
            and plan['ordinary_target']['signature_polymorphic'] is False)


def domain(plan):
    if 'long_function_declarations' in plan or (plan.get('rule') == E.RULE and 'source_instructions' in plan):
        return primitive_sam_domain(plan)
    return OLD.domain(plan) or primitive_sam_domain(plan)


def site(sources, host, constant):
    raw = sources.raw(host)
    require(type(constant) is int and 0 < constant < len(raw.cp)
            and raw.cp[constant] is not None and raw.cp[constant][0] == 18,
            'Original InvokeDynamic constant required')
    bootstrap, _ = raw.cp[constant][1]
    _, args = raw.bootstraps[bootstrap]
    require(len(args) == 3 and all(0 < i < len(raw.cp) and raw.cp[i] is not None for i in args)
            and tuple(raw.cp[i][0] for i in args) == (16, 15, 16),
            'Original standard MethodType/Handle/MethodType constants required')
    sam_args, result = C.P.signature(C.method_type(raw, args[0]))
    factory = raw.symbol(constant)['InvokeDynamic']
    captures, interface = C.P.signature(factory['descriptor'])
    if interface == 'L' + _LONG_FUNCTION + ';' and not captures and sam_args == ['J'] and result == _OBJECT:
        plan = _long_site(sources, host, constant)
        require(long_function(plan), 'Expected original long function defaults and exact long argument')
        return plan
    if (interface == 'Ljava/util/function/IntFunction;' and not captures
            and sam_args == ['I'] and result == _OBJECT):
        rows = OLD.F.X.occurrences(sources, host, constant)
        if len(rows) > 1:
            return _shared_function_site(sources, host, constant, rows)
    if (not captures and sam_args == ['I', _OBJECT] and result == 'I'
            and len(OLD.F.X.occurrences(sources, host, constant)) > 1):
        plan = _shared_int_site(sources, host, constant)
        require(shared_int_callback(plan), 'Expected an exact shared int callback')
        return plan
    shape = _callback_shape(interface[1:-1], captures) if interface.startswith('L') else None
    if (shape is not None and shape[1:] == (sam_args, result)
            and (result != _OBJECT or 'J' in captures)
            and all(C.reference(t) or t in ('I', 'J', 'Z') for t in captures)):
        if interface == 'Ljava/util/function/Predicate;' and not captures:
            impl = C.handle(raw, args[1])
            target = sources.lookup(host['origin']['loader'], impl['owner'])
            if target and target['origin']['source_id'] != host['origin']['source_id']:
                return predicate_site(sources, host, constant)
        plan = E.primitive_site(sources, host, constant, allow_scalar_result_only=True)
        require(exact_callback(plan), 'Expected an exact static callback')
        return plan
    if not any(not C.reference(t) for t in sam_args):
        return OLD.site(sources, host, constant)
    if result == 'V' and captures:
        plan = E.primitive_site(sources, host, constant)
        require(exact_void_consumer(plan), 'Expected an exact static void consumer with reference captures')
        return plan
    if result == 'V' or (result == 'Z' and not captures and host.get('access', 0) & 0x200
                         and interface == 'L' + host['name'] + ';'
                         and any(m['name'] == '<clinit>' for m in raw.methods)):
        plan = OLD.site(sources, host, constant)
        require(OLD.F.interface_initializer_callback(plan), 'Expected an exact interface initializer callback')
        return plan
    plan = E.primitive_site(sources, host, constant)
    require(primitive_sam_domain(plan), 'Expected a supported exact primitive SAM')
    return plan


capture_layout = OLD.capture_layout


def instructions(plan):
    if plan.get('rule') == E.RULE and 'source_instructions' in plan:
        require(shared_int_callback(plan) or shared_int_function(plan), 'Incomplete shared integer callback')
        return plan['source_instructions']
    return OLD.instructions(plan)


def instruction_origin(plan):
    if plan.get('rule') == E.RULE and 'source_instructions' in plan:
        rows = instructions(plan)
        primary = rows[0]
        return dict(host_method=primary['method'], host_Code_sha256=primary['code_sha256'],
                    site=plan['constant'], pc=primary['pc'], host_instructions=[dict(r) for r in rows])
    return OLD.instruction_origin(plan)


def verify_contract(sources, plan):
    require(site(sources, sources.classes[plan['host']['class_id']], plan['constant']) == plan,
            'Complete original primitive SAM contract differs')
    require(instructions(plan) == OLD.F.X.occurrences(sources, sources.classes[plan['host']['class_id']], plan['constant']),
            'Complete original instruction inventory required')
    return True


def generated_class(plan):
    require(domain(plan), 'Qualified static Class program required')
    return E.generated_class(plan) if primitive_sam_domain(plan) else OLD.generated_class(plan)
