"""Append generated receiver rows across separately assembled dispatch tables."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re


spec = spec_from_file_location('inherited_dispatch', Path(__file__).with_name(
    'normal-lambda-inherited-dispatch-source.py'))
INHERITED = module_from_spec(spec)
spec.loader.exec_module(INHERITED)
require = INHERITED.require


class _Tables:
    """Expose a single immutable header index to the existing batch projector."""

    def __init__(self, edits, owners):
        self.owners = owners
        self.updates = {}
        self.symbols = {role: set() for role in edits}
        self.text = '\n'.join(edit.text for edit in edits.values())

    def replace(self, before, after, reason):
        header = re.match(r'boom_batch_vtable(\d+) DWORD ', before)
        require(header and after.startswith(header[0]), 'Changed dispatch table identity')
        tid = int(header[1])
        require(tid in self.owners and tid not in self.updates, 'Unowned or repeated table replacement')
        self.updates[tid] = (before, after, reason)

    def externs(self, imports):
        self.imports = set(imports)


def append(edits, records, declarations, tables, proof, resolver):
    """Project the receiver set once and assign each change to the original assembly."""
    require(edits and records and tables, 'Missing dispatch inputs')
    owners = {}
    for role, edit in edits.items():
        for tid in INHERITED.I.header_index(edit.text):
            require(tid not in owners, 'A dispatch table belongs to multiple objects')
            owners[tid] = role
    requested = {t['id'] for t in tables}
    require(len(requested) == len(tables) and requested <= owners.keys(), 'Missing or duplicated selected table')
    view = _Tables(edits, owners)
    changed = INHERITED.append_dispatch_rows(view, records, declarations, tables, proof, resolver)
    require(view.updates.keys() == requested == {row['id'] for row in changed},
            'Every selected receiver table needs an exact replacement')
    groups = {role: [] for role in edits}
    for row in changed:
        tid = row['id']
        role = owners[tid]
        before, after, _ = view.updates[tid]
        old_count, new_count = row['old_rows'], row['new_rows']
        old_header = f'boom_batch_vtable{tid} DWORD 056445350h,1,{old_count},0\n'
        new_header = f'boom_batch_vtable{tid} DWORD 056445350h,1,{new_count},0\n'
        prefix = new_header + before[len(old_header):]
        require(before.startswith(old_header) and after.startswith(prefix), 'Retained dispatch rows changed')
        extra = after[len(prefix):]
        for receiver in row['appended_receiver_types']:
            match = re.match(rf' DWORD {receiver},0\n QWORD OFFSET (boom_m\d+)\n', extra)
            require(match, 'Wrong appended receiver or target')
            view.symbols[role].add(match[1])
            extra = extra[match.end():]
        require(not extra and new_count - old_count == len(row['appended_receiver_types']),
                'Different appended receiver count')
        groups[role].append(row)
    require(set().union(*view.symbols.values()) == view.imports, 'Dispatch imports differ from emitted targets')
    for role, rows in groups.items():
        if rows:
            for row in rows:
                edits[role].replace(*view.updates[row['id']])
            edits[role].externs(view.symbols[role])
    return groups
