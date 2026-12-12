"""Preserve declared imports preceding the canonical MASM option directive.

Original-method readiness can prepend imports to an existing MHCT owner. The
member writer must append its new imports without changing that complete prefix.
This projection only changes the import insertion offset, never member data,
Java eligibility, actual graph admission or game execution.
"""
import hashlib
import inspect
import re


HEADER = 'option casemap:none\n'
LEGACY = "at=len('option casemap:none\\n');require(c.startswith('option casemap:none\\n'),'Known MASM header required')"
PROJECTED = 'at=member_import_offset(c)'
IMPORT = re.compile(r'EXTERN [A-Za-z_]\w*:(?:PROC|BYTE|WORD|DWORD|QWORD)\n', re.ASCII)


def member_import_offset(text):
    if not isinstance(text, str) or '\r' in text or text.count(HEADER) != 1:
        raise ValueError('One canonical LF MASM option directive required')
    start = text.index(HEADER)
    prefix = text[:start]
    declarations = IMPORT.findall(prefix)
    if ''.join(declarations) != prefix or len(set(declarations)) != len(declarations):
        raise ValueError('Only complete unique leading import declarations are accepted')
    return start + len(HEADER)


def project(function):
    original = inspect.getsource(function)
    if original.count(LEGACY) != 1:
        raise ValueError('Exact maintained member import insertion seam required')
    source = original.replace(LEGACY, PROJECTED, 1)
    if source.count(PROJECTED) != 1 or source.replace(PROJECTED, LEGACY, 1) != original:
        raise ValueError('Complete member writer Source inverse required')
    namespace = dict(function.__globals__, member_import_offset=member_import_offset)
    exec(compile(source, __file__, 'exec'), namespace)
    return namespace[function.__name__], dict(
        original_function_SHA256=hashlib.sha256(original.encode()).hexdigest(),
        projected_function_SHA256=hashlib.sha256(source.encode()).hexdigest(),
        edits=[dict(before=LEGACY, after=PROJECTED)],
        whole_original_function_inverse=True,
        canonical_header_layout_unchanged=True,
        leading_import_bytes_preserved=True,
        only_member_import_insertion_offset_changed=True,
        game_runtime_modified=False)
