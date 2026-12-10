"""Qualify a retained import-only prefix before a member directory's MASM header.

The member writer keeps every old byte in place. Only its insertion offset is
projected; imports neither implement methods nor establish runtime readiness.
"""
import re


HEADER = 'option casemap:none\n'
IMPORTS = re.compile(r'(?:EXTERN boom_[A-Za-z0-9_]+:(?:PROC|BYTE)\n)*')
GUARD = ("at=len('option casemap:none\\n');"
         "require(c.startswith('option casemap:none\\n'),'Known MASM header required')")


def insertion_offset(text):
    """Return the exact header end, accepting no declarations in its prefix."""
    if not isinstance(text, str) or '\r' in text or text.count(HEADER) != 1:
        raise ValueError('One exact LF MASM header required')
    at = text.index(HEADER)
    prefix = text[:at]
    if IMPORTS.fullmatch(prefix) is None:
        raise ValueError('Only retained boom PROC/BYTE imports may precede the header')
    names = [line.split()[1].split(':')[0] for line in prefix.splitlines()]
    if len(names) != len(set(names)):
        raise ValueError('Retained prefix imports must be unique')
    return at + len(HEADER)


def project_writer(writer, projector, **bindings):
    """Use the maintained source-inverse projector; do not patch its globals."""
    if not callable(writer) or not callable(projector) or 'MEMBER_IMPORT_OFFSET' in bindings:
        raise ValueError('Explicit writer/projector and owned insertion qualifier required')
    return projector(writer, [(GUARD, 'at=MEMBER_IMPORT_OFFSET(c)')],
                     dict(bindings, MEMBER_IMPORT_OFFSET=insertion_offset))
