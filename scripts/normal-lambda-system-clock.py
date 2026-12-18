"""Validate LongSupplier method references to registered java.lang.System clocks.

Native declarations have no Code attribute. Class identity, the runtime table
slot and the normal method entry take the place of a selected Java body.
"""
import re


RULE = 'normal-lambda-system-clock-v1'
INTERFACE = 'java/util/function/LongSupplier'
OPERATIONS = {'currentTimeMillis': 0, 'nanoTime': 1}


def handle(value):
    return (value.get('owner') == 'java/lang/System' and value.get('name') in OPERATIONS
            and value.get('descriptor') == '()J' and value.get('reference_kind') == 6
            and value.get('interface') is False)


def declaration(member):
    return (member.get('owner') == 'java/lang/System' and member.get('name') in OPERATIONS
            and member.get('descriptor') == '()J' and member.get('access') == 0x109
            and member.get('loader') == 'bootstrap' and member.get('source_id') == 'jdk:java.base'
            and 'code_sha256' in member and member['code_sha256'] is None
            and type(member.get('method')) is int and member['method'] >= 0
            and type(member.get('class_id')) is int and member['class_id'] >= 0
            and bool(re.fullmatch('[a-f0-9]{64}', member.get('class_sha256', ''))))


def functional_interface(sources, interface, source_member, require):
    """Resolve a unique inherited LongSupplier even if the child adds defaults."""
    ancestors = {interface['id']} | set(sources.types[interface['id']]['ancestors'])
    holder = sources.lookup('bootstrap', INTERFACE)
    require(holder and holder['id'] in ancestors and holder['origin']['source_id'] == 'jdk:java.base'
            and not holder['origin'].get('generated'), 'Expected original LongSupplier')
    methods = {}
    for ident in sorted(ancestors):
        cls = sources.classes[ident]
        if not cls['access'] & 0x200:
            continue
        for method in sources.raw(cls).methods:
            if method['access'] & (2 | 8):
                continue
            key = (method['name'], method['descriptor'])
            methods.setdefault(key, []).append((ident, method['access']))
    abstract = []
    for key, rows in methods.items():
        # A more specific default can implement an abstract ancestor method.
        maximal = [(i, flags) for i, flags in rows if not any(
            i != j and i in sources.types[j]['ancestors'] for j, _ in rows)]
        require(len(maximal) == 1, 'Ambiguous maximally specific clock interface method')
        owner, flags = maximal[0]
        if flags & 0x400:
            abstract.append((owner, key))
    require(abstract == [(holder['id'], ('getAsLong', '()J'))], 'Expected a single LongSupplier method')
    return source_member(sources, holder, 'getAsLong', '()J')


def domain(plan):
    if plan.get('rule') != RULE:
        return False
    impl = plan.get('implementation', {})
    member = plan.get('implementation_member', {})
    sam = plan.get('sam_declaration', {})
    ordinary = plan.get('ordinary_target', {})
    interface = plan.get('interface', {}).get('name')
    return (bool(interface) and handle(impl) and declaration(member) and member['name'] == impl['name']
            and plan.get('factory_descriptor') == '()L' + interface + ';'
            and plan.get('captures') == [] and plan.get('sam_name') == 'getAsLong'
            and plan.get('sam_descriptor') == plan.get('instantiated_descriptor') == '()J'
            and all(plan.get(k + '_arguments') == [] and plan.get(k + '_result') == 'J'
                    for k in ('sam', 'instantiated', 'implementation'))
            and sam.get('owner') == INTERFACE and sam.get('name') == 'getAsLong'
            and sam.get('descriptor') == '()J' and sam.get('access') == 0x401
            and sam.get('loader') == 'bootstrap' and sam.get('source_id') == 'jdk:java.base'
            and ordinary.get('class_sha256') == member['class_sha256']
            and ordinary.get('CallerSensitive') is False and ordinary.get('signature_polymorphic') is False)


def selected(member, selection, require):
    require(declaration(member), 'Only registered System clock declarations are supported')
    uid = str(member['method'])
    expected = {k: member[k] for k in ('method', 'class_id', 'class_sha256', 'name', 'descriptor', 'access')}
    expected.update(operation=OPERATIONS[member['name']], assembly_unit=0)
    native = selection.get('selected_native_methods', {}).get(uid)
    states = [r for r in selection['selected_classes'] if r['class_id'] == member['class_id']]
    require(native == expected and type(native['operation']) is int and uid not in selection['selected_methods']
            and len(states) == 1 and states[0]['diagnostic'] is None,
            'Missing or different System clock registration')
    return dict(original_member=dict(member), selected_native=expected, entry='boom_m' + uid)
