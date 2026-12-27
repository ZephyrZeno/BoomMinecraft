"""Recognize one-local Java field readers whose original types survive the x64 call."""
from collections import namedtuple
import re


# The JVM consumes two stack slots for a long. A reference uses one JVM slot
# even though both values occupy eight bytes in the generated program.
Shape = namedtuple('Shape', 'opcode slots width reference')
_SCALARS = {'()Z': Shape(0xac, 1, 1, False),
            '()I': Shape(0xac, 1, 4, False),
            '()J': Shape(0xad, 2, 8, False)}
_REFERENCE = Shape(0xb0, 1, 8, True)
_OBJECT = r'L[^.;\[/]+(?:/[^.;\[/]+)*;'
_REFERENCE_TYPE = re.compile(r'\(\)(?:' + _OBJECT + r'|\[{1,255}(?:' + _OBJECT + r'|[BCDFIJSZ]))')


def shape(descriptor):
    if _REFERENCE_TYPE.fullmatch(descriptor):
        return _REFERENCE
    return _SCALARS.get(descriptor)


def valid_return(field_type, result_type, *, sources=None, loader=None):
    """Only widen class references along the receiver loader's recorded type hierarchy."""
    if field_type == result_type:
        return True
    return (sources is not None and loader is not None
            and field_type.startswith('L') and result_type.startswith('L')
            and shape('()' + field_type) == shape('()' + result_type) == _REFERENCE
            and sources.assignable(loader, field_type, result_type))


def static_reference(raw, method, state):
    """Return the selected static slot read by an exact getstatic / areturn method."""
    if (shape(method['descriptor']) != _REFERENCE or method['access'] & 7 not in (1, 4)
            or method['access'] & 0x528):
        return None
    code = raw.code(method)
    if not code:
        return None
    body = code['bytes']
    if (len(body) != 4 or body[0] != 178 or body[3] != 176 or code['handlers']
            or code['max_stack'] != 1 or code['max_locals'] != 1):
        return None
    field = raw.member(int.from_bytes(body[1:3], 'big'))
    if (field['owner'] != raw.name or 'interface' in field
            or field['descriptor'] != method['descriptor'][2:]):
        return None
    slots = [(i, f) for i, f in enumerate(raw.fields)
             if (f['name'], f['descriptor']) == (field['name'], field['descriptor'])]
    if len(slots) != 1:
        return None
    index, declared = slots[0]
    if declared['access'] & 0x58 != 0x18:
        return None
    entries = [s for s in state['fields'] if s['index'] == index]
    if (len(entries) != 1 or entries[0]['reference'] is not True or entries[0]['declared_storage_bytes'] != 8
            or any(entries[0][k] != declared[k] for k in ('name', 'descriptor', 'access'))):
        raise ValueError('Static reference reader differs from selected field layout')
    return dict(class_id=state['class_id'], index=index, name=field['name'], descriptor=field['descriptor'])


def reader(raw, method, *, sources=None, package_loader=None, public_loader=None):
    """Recognize one directly declared, nonvolatile field with a compatible return."""
    if package_loader is not None and public_loader is not None:
        raise ValueError('Ambiguous field reader visibility')
    kind = shape(method['descriptor'])
    # Standalone discovery only admits public methods. A package-private
    # target needs a separately checked invokevirtual receiver and package.
    visibility = 0 if package_loader is not None else 1
    loader = package_loader if package_loader is not None else public_loader
    if kind is None or method['access'] & 7 != visibility or method['access'] & 0x528:
        return None
    code = raw.code(method)
    if (not code or code['handlers'] or code['max_stack'] != kind.slots
            or code['max_locals'] != 1):
        return None
    body = code['bytes']
    if len(body) != 5 or body[:2] != b'\x2a\xb4' or body[-1] != kind.opcode:
        return None
    field = raw.member(int.from_bytes(body[2:4], 'big'))
    if (field['owner'] != raw.name or 'interface' in field
            or not valid_return(field['descriptor'], method['descriptor'][2:],
                                sources=sources, loader=loader)):
        return None
    declared = [f for f in raw.fields if (f['name'], f['descriptor']) ==
                (field['name'], field['descriptor'])]
    if len(declared) != 1 or declared[0]['access'] & 0x48:
        return None
    return field, body
