"""Rebuild class membership inputs while retaining the installed Java guard policy."""
from hashlib import sha256
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


STACK = _load('java-stack-budget-source')
MEMBERS = _load('normal-lambda-member-patch')
require = STACK.require


def before_guards(original, installed, updated, policy):
    """Reapply existing guard sites once, allowing only a metadata prefix change.

    These owners place the metadata before all procedures. The helper import
    is inserted directly before the first FRAME procedure, which can occur
    after other procedures. Retain the full suffix from the earlier boundary.
    """
    require(STACK.project(original, policy['sites']) == (installed, policy),
            'Installed source and stack guard policy differ')
    pos = original.find(b' PROC')
    require(pos > 0 and original != installed and updated != installed, 'Expected changed metadata')
    boundary = original.rfind(b'\n', 0, pos) + 1
    require(boundary and installed[:boundary] == original[:boundary]
            and updated.endswith(installed[boundary:]), 'Runtime procedure suffix changed')
    prefix = updated[:len(updated) - (len(installed) - boundary)]
    require(b' PROC' not in prefix and b' ENDP' not in prefix, 'New procedures in the metadata prefix')
    source = prefix + original[boundary:]
    after, new_policy = STACK.project(source, policy['sites'])
    require(after == updated and new_policy['registers'] == policy['registers'],
            'Restoring the unguarded input changed the final assembly')
    return source, new_policy


LEXICAL = {
    'enclosing-method-service': ('boom_enclosing_method_pool', '0454E434Dh', 'encm_rows',
                                 b' DWORD 0,4294967295\n QWORD 0,0\n DWORD 0,0\n'),
    'declaring-class-service': ('boom_declaring_class_pool', '044434C52h', 'dclr_rows',
                                b' DWORD 0,4294967295\n QWORD 0\n DWORD 0,0\n QWORD 0\n'),
}


def lexical(role, source, namespace, receipt):
    """Append only classes whose absence of lexical attributes was already checked."""
    require(role in LEXICAL and role == receipt['plan']['role']
            and receipt['plan']['exact_complete_source_inverse'], 'Wrong lexical projection')
    name, magic, label, empty = LEXICAL[role]
    start, end = namespace['old_type_capacity'], namespace['type_capacity']
    require(0 < start < end <= 0x100000 and end - start == receipt['rows']
            and [g['type_id'] for g in namespace['new_normal_additions']] == list(range(start, end)),
            'Lexical class range differs')
    old = f'{name} DWORD {magic},1,{start},32\n'.encode('ascii')
    new = f'{name} DWORD {magic},1,{end},32\n'.encode('ascii')
    marker = f'{label} LABEL BYTE\n'.encode('ascii')
    require(source.count(old) == source.count(marker) == 1 and source.index(old) < source.index(marker),
            'Missing lexical header or directory')
    text = source.replace(old, new, 1)
    first = text.index(marker) + len(marker)
    at = receipt['append_offset']
    require(first < at < len(text) and text[at - 1:at] == b'\n'
            and text.count(b'\n', first, at) == start * empty.count(b'\n'),
            'Wrong lexical insertion boundary')
    appended = empty * (end - start)
    result = text[:at] + appended + text[at:]
    require(len(result) == receipt['length'] and sha256(result).hexdigest() == receipt['sha256']
            and (result[:at] + result[at + len(appended):]).replace(new, old, 1) == source,
            'Lexical assembly changed or failed to restore')
    return result


def materialize(kind, source, recipe):
    """Restore an exact member-table input, including pre-existing method imports."""
    require(kind in MEMBERS.KINDS, 'Unknown member table')
    base = source.decode('ascii')
    text = MEMBERS.materialize(kind, base, recipe)
    require(MEMBERS.restore(kind, text, recipe) == base, 'Assembly edit is not reversible')
    return text.encode('ascii')
