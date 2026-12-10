r"""Lexical boom-symbol inventory for complete generated MASM source owners.

This build-time helper neither assembles nor grants a runtime implementation.
Statement anchors deliberately use horizontal whitespace, not ``\s``: cached
owners can contain long blank-line runs between independent data fragments.
References include comments, just like the existing conservative source scans.
"""
import re

NAME = r'boom_[A-Za-z0-9_]+'
DEFINITION = re.compile(
    r'(?m)^[ \t]*(' + NAME + r')(?::|[ \t]+(?:PROC|LABEL|QWORD|DWORD|WORD|BYTE|EQU)\b)')
EXTERNAL = re.compile(r'(?m)^[ \t]*EXTERN[ \t]+(' + NAME + r'):')
REFERENCE = re.compile(r'\b' + NAME + r'\b')
CALL = re.compile(r'(?m)^[ \t]*(?:call|jmp)[ \t]+(' + NAME + r')\b')
TRACE = re.compile(
    r'(?m)^boom_trace_method(\d+) DWORD \1,(\d+)\n'
    r' QWORD OFFSET boom_t(\d+)\n DWORD (\d+),(\d+)\n QWORD 0\n')


def inventory(text):
    """Return explicit sets; PUBLIC alone never defines a symbol."""
    if not isinstance(text, str) or '\r' in text:
        raise ValueError('Complete LF assembly source required')
    definitions = set(DEFINITION.findall(text))
    external = set(EXTERNAL.findall(text))
    references = set(REFERENCE.findall(text))
    calls = set(CALL.findall(text))
    return dict(definitions=sorted(definitions), external=sorted(external),
                references=sorted(references), calls=sorted(calls),
                missing=sorted(references - definitions - external))


def external_prefix(text):
    """Declare missing dependencies, without defining or providing any of them."""
    result = inventory(text)
    calls = set(result['calls'])
    prefix = ''.join('EXTERN ' + name + (':PROC\n' if name in calls else ':BYTE\n')
                     for name in result['missing'])
    return prefix, result


def original_trace_rows(text, method_UIDs):
    """Read a requested Java-Code cohort in one pass; supply no Code or flags.

    Callers still establish ownership and recompute flags/lengths from original
    Class bytes. Other rows are retained source, not newly qualified metadata.
    """
    if not isinstance(text, str) or '\r' in text:
        raise ValueError('Complete LF Trace source required')
    wanted = list(method_UIDs)
    if (not wanted or any(type(uid) is not int or not 0 <= uid <= 0xffffffff for uid in wanted)
            or len(set(wanted)) != len(wanted)):
        raise ValueError('Unique nonempty original method UID scope required')
    scope, rows = set(wanted), {}
    for match in TRACE.finditer(text):
        uid, flags, type_id, length, class_id = map(int, match.groups())
        if uid not in scope:
            continue
        if (uid in rows or not 0 <= flags <= 0xffffffff or type_id != class_id
                or not 0 <= class_id <= 0xffffffff or not 0 < length <= 65535):
            raise ValueError('Unique complete original Java Trace32 identity required')
        rows[uid] = dict(id=uid, class_id=class_id, flags=flags, code_length=length)
    if set(rows) != scope:
        raise ValueError('Every requested original Java Trace32 row required')
    return [rows[uid] for uid in sorted(scope)]
