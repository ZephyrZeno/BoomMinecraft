"""Admit missing original SAM tables without inventing public access or rows.

The compiler's locked dispatch index is the authority even for nonpublic
interfaces. This emits metadata, grants no Java caller access, selects no Code,
and preserves every original receiver/error row. Existing derived receivers are
resolved separately from their complete Class declarations before a new cohort
is appended by the normal runtime projector.
"""
from pathlib import Path
import copy
import hashlib
import importlib.util
import json
import re
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / filename)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


F = load('original_SAM_complete_receiver_selection', 'instance-handle-dispatch-source.py')
D = load('original_SAM_cached_dispatch', 'original-dispatch-data-source.py')
A, C, require = F.A, F.C, F.require


def project(sources, namespace_ref, current, *, available_table_ids, owned_type_ids=()):
    ns = json.loads(A.checked(namespace_ref).read_bytes())
    records = ns['new_normal_additions']
    require(records and len({g['type_id'] for g in records}) == len(records),
            'Complete nonempty current generated cohort required')
    available, owned = set(available_table_ids), set(owned_type_ids)
    require(owned <= {g['type_id'] for g in records}, 'Owned coverage must belong to this cohort')
    index = sources.summary['dispatch']['index']
    A.checked(index)
    with zipfile.ZipFile(index['path']) as archive:
        tables = [json.loads(line) for line in archive.open('tables.jsonl')]
    require(len({t['id'] for t in tables}) == len(tables), 'Unique original dispatch table identities required')
    by_member = {}
    for table in tables:
        by_member.setdefault(table['resolved_method'], []).append(table)
    image = F.Image(sources, namespace_ref)
    selected, bindings, inputs = {}, [], [namespace_ref, index, *image.inputs]
    cache = D.B.Sources()
    for g in records:
        if g['type_id'] in owned:
            continue
        cid = g['contract']['interface']['class_id']
        host = sources.classes[cid]
        raw = sources.raw(host)
        sam = g['methods'][2]
        matches = [(uid, m) for uid, m in zip(host['method_ids'], raw.methods)
                   if (m['name'], m['descriptor']) == (sam['name'], sam['descriptor'])]
        require(len(matches) == 1 and raw.access & 0x200,
                'Exact directly implemented original SAM interface required')
        uid, declaration = matches[0]
        require(declaration['access'] & (1 | 8 | 0x400) == (1 | 0x400),
                'Original public abstract nonstatic SAM declaration required')
        candidates = [t for t in by_member.get(uid, ()) if t['interface'] and t['diagnostic'] is None]
        require(len(candidates) == 1, 'Unique available original interface dispatch table required')
        table = candidates[0]
        if table['id'] in available:
            continue
        bindings.append(dict(type_id=g['type_id'], table=table['id'], original_declaration=uid,
                             interface=cid, interface_access=raw.access,
                             original_Class_SHA256=host['origin']['sha256']))
        if table['id'] in selected:
            continue
        require(str(table['id']) not in current['selected_dispatch_tables'],
                'A previously selected table needs its actual owner, not duplicate admission')
        canonical = D.D.table_source(table)
        ref = sources.summary['dispatch']['units'][table['assembly_unit']]['assembly']
        require(cache.fragment(A.checked(ref), 'boom_batch_vtable'+str(table['id']), canonical) == canonical,
                'Whole locked original dispatch fragment required')
        inputs.append(ref)
        # No declaration access is relaxed: selection uses an already resolved,
        # source-owned original interface table, including its error rows.
        member = dict(class_id=cid, name=declaration['name'], descriptor=declaration['descriptor'], interface=True)
        original_rows = [image.select(receiver, member) for receiver in image.original_receivers
                         if cid in image.ancestors(receiver)]
        require(original_rows == table['rows'], 'Independent original receiver selection differs')
        require(table['array_target'] is None and table['array_error'] == 13,
                'Original interface array behavior must remain unchanged')
        old_derived = [image.select(receiver, member) for receiver in sorted(image.extra)
                       if receiver < ns['old_type_capacity'] and cid in image.ancestors(receiver)]
        prepared = dict(table, rows=table['rows']+old_derived)
        selected[table['id']] = dict(original_table=copy.deepcopy(table),
            canonical_fragment=canonical, canonical_SHA256=hashlib.sha256(canonical.encode()).hexdigest(),
            prepared_fragment=D.D.table_source(prepared), retained_derived_rows=old_derived,
            original_assembly=ref)
    require(selected, 'Missing original SAM tables must be nonempty')
    parts = [selected[k]['prepared_fragment'] for k in sorted(selected)]
    body = '\n'.join(parts)
    definitions = set(re.findall(r'^(boom_\w+) (?:LABEL|QWORD|DWORD|WORD|BYTE)\b', body, re.M))
    imports = sorted(set(re.findall(r'\bboom_\w+\b', body))-definitions)
    targets = sorted({r['target'] for t in selected.values() for r in t['original_table']['rows']
                      if r['target'] is not None})
    for ref in inputs:
        A.checked(ref)
    return dict(verified=True, namespace=namespace_ref, tables=[selected[k] for k in sorted(selected)],
        bindings=bindings, imports=imports, exports=['boom_batch_vtable'+str(k) for k in sorted(selected)],
        body=body, original_target_UIDs=targets, inputs=inputs,
        original_receiver_rows_preserved=True, original_access_unmodified=True,
        original_Java_caller_claimed=False, Code_selected=False, full_game_ready=False)
