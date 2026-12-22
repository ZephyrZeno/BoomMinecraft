"""Merge source-qualified original frames into an already extended STE ROM.

Original method UIDs can precede generated UIDs already present in the image.
Keep every retained Row64 and payload byte instead of rebuilding an older ROM
or assuming all new method IDs belong at the end. This is a source projection,
not a Java implementation, runtime admission or execution result.
"""
from pathlib import Path
import importlib.util
import re


def load(name):
    spec = importlib.util.spec_from_file_location('original_STE_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


R = load('normal-lambda-runtime-append-source')
S = load('stack-trace-elements-source')
require = R.require
ROW = re.compile(r' DWORD (\d+),(\d+),(\d+),(\d+)\n'
                 r' QWORD OFFSET boom_trace_method\1,[^\n]+\n'
                 r' DWORD \d+,\d+,\d+,0\n')
HEADER = re.compile(r'(?m)^boom_stack_trace_elements_pool DWORD 050455453h,1,(\d+),128$')
LABEL = 'ste_methods LABEL BYTE\n'


def read_rows(text, count):
    require(text.count(LABEL) == 1, 'One complete STE method directory required')
    begin = text.index(LABEL) + len(LABEL)
    at = begin
    rows = {}
    for _ in range(count):
        match = ROW.match(text, at)
        require(match is not None, 'Every retained STE Row64 must be complete')
        uid = int(match[1])
        require(uid not in rows and (not rows or uid > next(reversed(rows))), 'Sorted unique retained frame UIDs required')
        rows[uid] = match[0]
        at = match.end()
    require(ROW.match(text, at) is None, 'STE header must cover the entire method directory')
    return begin, at, rows


def _encode(records):
    # The maintained encoder validates flags, Code lengths, UTF16 limits and
    # canonical LineNumberTable bounds before any retained Source is edited.
    encoded = S.data(dict(native=dict(class_id=0)), records, 'boom_t0')
    prefix = 'original_ste_' + str(records[0]['uid']) + '_'
    encoded = encoded.replace('ste_text_', prefix + 'text_').replace('ste_lines_', prefix + 'lines_')
    begin, end, added = read_rows(encoded, len(records))
    payload = encoded[end:].removesuffix('END\n')
    return prefix, added, payload


def rebuild(text, history, first_object, installed_object, installed_sha256):
    """Merge retained frame batches once, preserving the original payload and import order."""
    headers = list(HEADER.finditer(text))
    require(history and len(headers) == 1 and text.endswith('\nEND\n'),
            'Expected frame batches and one complete base directory')
    header = headers[0]
    start, stop, directory = read_rows(text, int(header[1]))
    require(header.end() < start, 'Misplaced stack trace header')
    payloads, imports = [], []
    previous = first_object
    for receipt in history:
        unit, plan = receipt['unit'], receipt['edits']
        records, detail = receipt['records'], plan['detail']
        require(receipt['verified'] and unit['complete_COFF_equal'] and plan['exact_complete_source_inverse']
                and unit['role'] == plan['role'] == 'StackTraceElement-original-frame-ROM'
                and plan['replaced_object'] == unit['previous'] == previous and unit['object'] != previous,
                'Frame batch has a different predecessor or role')
        ids = [row['uid'] for row in records]
        require(ids and ids == detail['added_UIDs'] == sorted(set(ids))
                and detail['old_rows'] == len(directory)
                and detail['new_rows'] == len(directory) + len(ids) <= 1048576
                and detail['retained_rows_and_payload_exact'], 'Frame batch row inventory changed')
        prefix, added, payload = _encode(records)
        require(not directory.keys() & added.keys() and prefix not in text,
                'Repeated frame or retained payload name')
        names = sorted('boom_trace_method' + str(uid) for uid in ids)
        lines = ['EXTERN ' + name + ':BYTE' for name in names]
        require(lines == plan['added_externs'], 'Frame import list changed')
        imports.append('\n'.join(lines) + '\n')
        directory.update(added)
        payloads.append(payload)
        previous = unit['object']
    require(previous == installed_object and history[-1]['unit']['projected_sha256'] == installed_sha256,
            'The retained history does not end at the installed frame object')
    result = ''.join(reversed(imports)) + text[:header.start(1)] + str(len(directory))
    result += text[header.end(1):start] + ''.join(directory[uid] for uid in sorted(directory))
    result += text[stop:-4] + ''.join(payloads) + 'END\n'
    require(R.sha(result) == installed_sha256, 'Reconstructed stack trace source differs from installed assembly')
    return result


def project(current_unit, contracts):
    """contracts contain original Class/bytes and exact immutable Trace rows."""
    require(contracts, 'Nonempty original frame source cohort required')
    records = []
    class_ids = set()
    for contract in contracts:
        cls = contract['Class']
        require(not cls['origin'].get('generated') and not cls['origin'].get('transformed')
                and cls['id'] not in class_ids and contract['traces'], 'Unique untransformed original Class contracts required')
        class_ids.add(cls['id'])
        records.extend(S.frames(cls, contract['bytes'], contract['traces']))
    records.sort(key=lambda row: row['uid'])
    require(len({row['uid'] for row in records}) == len(records), 'Unique original method UID cohort required')
    prefix, added, payload = _encode(records)
    edit = R.Edit(current_unit)
    headers = list(HEADER.finditer(edit.text))
    require(len(headers) == 1 and edit.text.endswith('\nEND\n'), 'One complete retained STE ROM required')
    old_count = int(headers[0][1])
    require(0 < old_count <= 1048576 - len(records), 'Bounded nonempty retained frame directory required')
    start, stop, retained = read_rows(edit.text, old_count)
    require(not retained.keys() & added.keys(), 'New original frame UIDs must not replace retained rows')
    require(prefix not in edit.text, 'Fresh original frame payload namespace required')
    merged = dict(retained)
    merged.update(added)
    before = edit.text[start:stop]
    after = ''.join(merged[uid] for uid in sorted(merged))
    edit.replace(before, after, 'Sorted original frame merge retaining every previous Row64')
    edit.replace(headers[0][0], f'boom_stack_trace_elements_pool DWORD 050455453h,1,{len(merged)},128', 'STE method count')
    edit.replace('\nEND\n', '\n' + payload + 'END\n', 'Source-qualified original method names and line tables')
    edit.externs('boom_trace_method' + str(row['uid']) for row in records)
    return edit.plan(old_rows=old_count, new_rows=len(merged), added_UIDs=list(added),
                     retained_rows_and_payload_exact=True, runtime_roots_added=0,
                     Java_implementations_supplied=0, Native_executed=False, full_game_ready=False), records
