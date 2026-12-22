"""Check the two apply declarations and Object.equals for Guava Function."""

FUNCTION = 'com/google/common/base/Function'
PARENT = 'java/util/function/Function'
OBJECT = 'java/lang/Object'
APPLY = ('apply', '(Ljava/lang/Object;)Ljava/lang/Object;')
EQUALS = ('equals', '(Ljava/lang/Object;)Z')


def _original(cls, name, loader):
    if not cls or cls['name'] != name:
        return False
    origin = cls['origin']
    return (origin['loader'] == loader and origin['sha256']
            and not origin.get('transformed') and not origin.get('generated')
            and (loader != 'bootstrap' or origin['source_id'] == 'jdk:java.base'))


def declarations(source, sources, interface, abstract, name, sam):
    """Allow only the original Function hierarchy with no additional abstract methods."""
    require = source.require
    require((name, sam) == APPLY and abstract == {APPLY, EQUALS},
            'Unexpected Function abstract methods')
    parent = sources.lookup('bootstrap', PARENT)
    root = sources.lookup('bootstrap', OBJECT)
    require(_original(interface, FUNCTION, 'vanilla-application')
            and _original(parent, PARENT, 'bootstrap') and _original(root, OBJECT, 'bootstrap')
            and interface['access'] == parent['access'] == 0x601
            and sources.raw(interface).interfaces == [PARENT] and not sources.raw(parent).interfaces
            and sorted(sources.types[interface['id']]['ancestors']) == sorted([root['id'], parent['id']]),
            'Unexpected original Function hierarchy')
    for cls, expected in ((interface, {APPLY, EQUALS}), (parent, {APPLY})):
        raw = sources.raw(cls)
        declared = [(m['name'], m['descriptor']) for m in raw.methods if m['access'] & 0x400]
        require(len(declared) == len(expected) and set(declared) == expected,
                'Different abstract Function members')
    members = dict(apply=source.source_member(sources, interface, *APPLY),
                   parent=source.source_member(sources, parent, *APPLY),
                   equals=source.source_member(sources, interface, *EQUALS),
                   inherited=source.source_member(sources, root, *EQUALS))
    require(all(members[k]['access'] == 0x401 and members[k]['code_sha256'] is None
                for k in ('apply', 'parent', 'equals'))
            and members['inherited']['access'] == 1 and members['inherited']['code_sha256'],
            'Expected two abstract apply declarations and public Object.equals')
    return members


def matches(plan):
    """Validate recorded identities before emitting or consuming an erased bridge."""
    proof = plan.get('function_declarations')
    iface = plan.get('interface', {})
    if (not isinstance(proof, dict) or not isinstance(iface, dict) or iface.get('name') != FUNCTION
            or (plan.get('sam_name'), plan.get('sam_descriptor')) != APPLY
            or set(proof) != {'apply', 'parent', 'equals', 'inherited'}):
        return False
    for key, owner, signature in (('apply', FUNCTION, APPLY), ('parent', PARENT, APPLY),
                                  ('equals', FUNCTION, EQUALS), ('inherited', OBJECT, EQUALS)):
        member = proof[key]
        if (not isinstance(member, dict) or member.get('owner') != owner
                or (member.get('name'), member.get('descriptor')) != signature
                or any(type(member.get(k)) is not int or member[k] < 0 for k in ('class_id', 'method'))
                or not member.get('class_sha256') or not member.get('source_id')
                or member.get('access') != (1 if owner == OBJECT else 0x401)
                or 'code_sha256' not in member
                or (not member['code_sha256'] if owner == OBJECT else member['code_sha256'] is not None)):
            return False
        if owner == FUNCTION:
            if (member.get('loader') != 'vanilla-application' or member['class_id'] != iface.get('class_id')
                    or member['class_sha256'] != iface.get('source_sha256')):
                return False
        elif member.get('loader') != 'bootstrap' or member['source_id'] != 'jdk:java.base':
            return False
    return (proof['apply']['source_id'] == proof['equals']['source_id']
            and len({m['method'] for m in proof.values()}) == 4
            and len({m['class_id'] for m in proof.values()}) == 3)


def check_object(require, plan, obj):
    require(matches(plan) and plan['function_declarations']['inherited']['class_id'] == obj['class_id']
            and plan['function_declarations']['inherited']['class_sha256'] == obj['class_sha256'],
            'Function must inherit equals from the original Object superclass')
