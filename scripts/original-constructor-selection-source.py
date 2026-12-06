"""Reconcile original constructor sites with the current source-qualified selection.

Only original directory entries and newly ready CINV records are emitted.
Existing disabled sites, appended generated classes, Java procedures and class
state bytes are preserved. Inputs must come from the caller's locked Source
and current-object qualification; this build helper does not execute Java.
"""
from pathlib import Path
import hashlib
import importlib.util
import re

_spec = importlib.util.spec_from_file_location('original_constructor_site_canonical',
    Path(__file__).with_name('constructor-invocation-source.py'))
C = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(C)
require = C.check
MARKER = 'boom_provider_constructor_selected_sites LABEL QWORD\n'
BLOCK = re.compile(r'(?m)^ALIGN 8\nprovider_cinvoke_site(\d+) DWORD')


def directory(text, count):
    require(text.count(MARKER) == 1, 'Unique constructor directory required')
    start = text.index(MARKER) + len(MARKER)
    lines = text[start:].split('\n', count)
    require(len(lines) == count + 1, 'Complete original constructor prefix required')
    return start, [line + '\n' for line in lines[:count]]


def project(text, model, selection):
    """Return ASM plus an exact inverse; never promote an unselected Java body."""
    rows = model['records']; count = len(rows)
    require(count > 0 and len({r['method'] for r in rows}) == count
        and len({(r['owner'], r['slot']) for r in rows}) == count,
        'Unique original constructor identities required')
    classes = [r['class_id'] for r in selection['selected_classes']]
    require(len(set(classes)) == len(classes), 'Duplicate selected Class')
    methods = selection['selected_methods']
    require(isinstance(methods, dict), 'Current source-qualified method map required')
    for row in rows:
        selected = methods.get(str(row['method']))
        if selected is None:
            continue
        expected = dict(class_id=row['owner'], name='<init>', descriptor=row['descriptor'],
            code_sha256=row['code_sha256'], source_sha256=row['source_sha256'])
        require(selected == expected,
            'Selected constructor must retain original Class, Code and declaration: ' + str(row['method']))
    canonical, pending_methods, pending_classes, ready = C.selected_sites(model, classes, methods)
    _, wanted = directory(canonical, count)
    start, before = directory(text, count)
    canonical_matches = list(BLOCK.finditer(canonical))
    blocks = {int(match.group(1)): canonical[match.start():
        canonical_matches[i+1].start() if i+1 < len(canonical_matches) else len(canonical)]
        for i, match in enumerate(canonical_matches)}
    actual_matches = list(BLOCK.finditer(text))
    actual = {int(match.group(1)): match.start() for match in actual_matches}
    require(len(actual) == len(actual_matches), 'Duplicate actual CINV declaration')
    ready_set = set(ready); disabled = []; changed = []; existing_ready = []
    after = list(wanted)
    for index, (row, line) in enumerate(zip(rows, before)):
        allowed = {' QWORD 0,0\n', f" QWORD 0,OFFSET boom_batch_initialize_{row['owner']}\n",
            f" QWORD 0,OFFSET boom_m{row['method']}\n", f' QWORD OFFSET provider_cinvoke_site{index},0\n'}
        require(line in allowed, 'Constructor directory target identity differs')
        if not row['available']:
            require(line == ' QWORD 0,0\n', 'Unavailable original constructor was enabled')
        elif line == ' QWORD 0,0\n':
            disabled.append(index); after[index] = line
        if line.startswith(' QWORD OFFSET '):
            require(index in ready_set and index in actual
                and text.startswith(blocks[index], actual[index]),
                'Retained ready CINV must match original parameters and selected Code: ' + str(index))
            existing_ready.append(index)
        if line != after[index]:
            changed.append(index)
    additions = sorted(ready_set - set(existing_ready) - set(disabled))
    require(all(index not in actual for index in additions), 'Unexpected retained CINV label')
    data = ''.join(blocks[index] for index in additions)
    offsets = set(re.findall(r'\bOFFSET (\w+)\b', ''.join(after) + data))
    declared = set(re.findall(r'(?m)^(?:EXTERN |PUBLIC )([A-Za-z_]\w*)', text))
    declared.update(re.findall(r'(?m)^([A-Za-z_]\w*) (?:PROC|LABEL|BYTE|WORD|DWORD|QWORD)\b', text))
    declared.update(re.findall(r'(?m)^provider_cinvoke_(?:site|params)\d+', data))
    missing = sorted(offsets - declared)
    require(all(re.fullmatch(r'boom_(?:m\d+|batch_initialize_\d+|layout\d+|class\d+|t\d+)', name)
        for name in missing), 'Only original constructor dependencies may be imported')
    imports = ''.join('EXTERN ' + name + (':PROC\n' if re.fullmatch(r'boom_m\d+|boom_batch_initialize_\d+', name) else ':BYTE\n')
        for name in missing)
    edits = []
    def edit(at, old, new, label):
        nonlocal text
        require(text[at:at+len(old)] == old, 'Exact constructor edit anchor required')
        edits.append(dict(at=at, before=old, after=new, label=label))
        text = text[:at] + new + text[at+len(old):]
    edit(start, ''.join(before), ''.join(after), 'Original constructor directory prefix')
    if data:
        require(text.endswith('\nEND\n'), 'Exact final ASM boundary required')
        edit(len(text)-len('END\n'), '', '.const\n' + data + '\n', 'Newly selected original CINV records')
    if imports:
        edit(0, '', imports, 'Original constructor dependency imports')
    restored = restore(text, edits)
    return text, dict(verified=True, original_constructor_rows=count, changed_indices=changed,
        retained_disabled_indices=disabled, retained_ready_indices=existing_ready,
        added_ready_indices=additions, pending_method_UIDs=sorted(pending_methods),
        pending_Class_IDs=sorted(pending_classes), added_imports=missing,
        canonical_selection_sha256=hashlib.sha256(canonical.encode()).hexdigest(),
        old_Source_sha256=hashlib.sha256(restored.encode()).hexdigest(),
        new_Source_sha256=hashlib.sha256(text.encode()).hexdigest(), edits=edits,
        all_old_Java_and_initialization_PROCs_preserved=True,
        appended_generated_constructor_directory_preserved=True,
        original_Class_or_Java_Code_selection_changed=False, Native_executed=False)


def restore(text, edits):
    for edit in reversed(edits):
        at = edit['at']; after = edit['after']
        require(text[at:at+len(after)] == after, 'Constructor inverse differs')
        text = text[:at] + edit['before'] + text[at+len(after):]
    return text
