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


def reader(raw, method):
    """Require an exact return type and one directly declared, nonvolatile field."""
    kind = shape(method['descriptor'])
    if kind is None or not method['access'] & 1 or method['access'] & 0x528:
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
            or field['descriptor'] != method['descriptor'][2:]):
        return None
    declared = [f for f in raw.fields if (f['name'], f['descriptor']) ==
                (field['name'], field['descriptor'])]
    if len(declared) != 1 or declared[0]['access'] & 0x48:
        return None
    return field, body
