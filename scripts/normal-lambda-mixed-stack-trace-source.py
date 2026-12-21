"""Append mixed normal-Lambda STE rows and compose a staged original-frame delta.

Mixed Source contracts and actual Class/Trace bytes are qualified before the
maintained named-method tail encoder consumes a queue. Generated origins stay
generated. The final replacement always belongs to the actual parent owner,
not the independently assembled, still-uninstalled intermediate object.
"""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re


def load(name):
    spec = importlib.util.spec_from_file_location('mixed_STE_' + name.replace('-', '_'),
                                                Path(__file__).with_name(name + '.py'))
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


M = load('normal-lambda-mixed-after-named-runtime-source')
T = load('named-generated-stack-trace-source')
D = load('original-stack-trace-delta-source')
R, S, F, need = T.R, T.S, T.F, T.need

FRONTEND = """    g,=namespace['named_additions'];blob=R.checked(g['class_file']).read_bytes();raw=S.module('verify-translation-ir').Source(blob)
    need(raw.name==g['raw_class_name']and not g['hidden'],'Actual visible ordinary generated Class required')
    trace=R.checked(trace_unit['assembly']).read_text(encoding='utf8');parsed,_=F.trace_rows(trace,namespace['method_capacity']);traces=[]
    for method in g['methods']:
        row=parsed[method['id']];need(row is not None and row[3]and(row[0],row[1],row[2])==(g['type_id'],method['frame_flags'],method['code_length']),
            'Actual compiled Class/Code/visible Trace row required')
        traces.append(dict(id=method['id'],class_id=row[0],flags=row[1],code_length=row[2]))
    cls=dict(id=g['type_id'],name=raw.name,method_ids=[m['id']for m in g['methods']],origin=dict(sha256=g['source_sha256']))
    records=S.frames(cls,blob,traces);edit=R.Edit(current_unit)
"""


def sha(text):
    return hashlib.sha256(text.encode('utf8')).hexdigest()


def rom(text):
    matches = list(D.HEADER.finditer(text))
    need(len(matches) == 1 and text.endswith('\nEND\n'), 'One complete bounded STE ROM required')
    count = int(matches[0][1])
    need(0 < count <= 1048576, 'Bounded nonempty STE row directory required')
    begin, end, rows = D.read_rows(text, count)
    return dict(count=count, begin=begin, end=end, rows=rows, header=matches[0][0])


def retain(before, after, added_uids):
    """Qualify the complete row/payload transition, not just a row count."""
    old, new = rom(before), rom(after)
    need(added_uids and len(set(added_uids)) == len(added_uids), 'Unique explicit added STE UIDs required')
    need(not set(added_uids).intersection(old['rows']), 'New frames cannot overwrite an existing STE UID')
    need(set(new['rows']) == set(old['rows']) | set(added_uids)
         and new['count'] == old['count'] + len(added_uids), 'Exact complete STE cohort delta required')
    need(all(new['rows'][uid] == row for uid, row in old['rows'].items()), 'Every old Row64 must remain byte equal')
    old_payload = before[old['end']:].removesuffix('END\n')
    new_payload = after[new['end']:].removesuffix('END\n')
    need(new_payload.startswith(old_payload), 'Every retained payload byte and its ordering must remain exact')
    old_prefix = before[:old['begin']].replace(old['header'], new['header'], 1)
    new_prefix = after[:new['begin']]
    at = new_prefix.find(old_prefix)
    need(at >= 0 and new_prefix[at:] == old_prefix, 'Only the STE count and an extern prefix may change before rows')
    externs = new_prefix[:at]
    need(all(re.fullmatch(r'EXTERN boom_trace_method\d+:BYTE\n', line)
             for line in externs.splitlines(keepends=True)), 'Only exact new Trace dependencies may be imported')
    need({int(uid) for uid in re.findall(r'boom_trace_method(\d+):BYTE', externs)} <= set(added_uids),
         'Foreign Trace imports cannot enter this append')
    # A whole-range Edit has a literal inverse. The hash-only plan records that
    # inverse while the immutable before artifact remains its actual authority.
    return dict(old_rows=old['count'], new_rows=new['count'], added_UIDs=list(added_uids),
                old_Row64_SHA256=sha(before[old['begin']:old['end']]),
                retained_payload_SHA256=sha(old_payload), before_SHA256=sha(before), after_SHA256=sha(after),
                all_previous_rows_byte_equal=True, all_previous_payload_bytes_equal=True)


def qualify_records(namespace, trace_unit, authority, *, sources, prefix, prior):
    M._source_domain(sources, prefix, prior)
    M.validate_lineage(prefix, prior, namespace)
    trace = R.checked(trace_unit['assembly']).read_text(encoding='utf8')
    parsed, count = F.trace_rows(trace, namespace['method_capacity'])
    cid, uid, fid = (prior[k] for k in ('type_capacity', 'method_capacity', 'field_capacity'))
    validate = M.validator(authority, sources=sources)
    records = []
    for g in namespace['new_normal_additions']:
        blob = R.checked(g['class_file']).read_bytes()
        raw = M.C.I.Source(blob)
        validate(g, blob, cid, uid, fid)
        need(raw.name == g['contract']['generated_name'] and g['class_mirror']['flags'] & 2,
             'Actual hidden normal Lambda Class required')
        # A serializable comparator declares a private writeReplace after its SAM.
        count_methods = len(raw.methods)
        need(count_methods and [m['id'] for m in g['methods']] == list(range(uid, uid + count_methods)),
             'Every declared method needs one contiguous frame identity')
        traces = []
        for method in g['methods']:
            row = parsed[method['id']]
            need(row is not None and row[3] and (row[0], row[1], row[2]) ==
                 (g['type_id'], method['frame_flags'], method['code_length']),
                 'Exact actual Trace declaring Class, hidden flags and Code length required')
            traces.append(dict(id=method['id'], class_id=row[0], flags=row[1], code_length=row[2]))
        cls = dict(id=g['type_id'], name=raw.name, method_ids=[m['id'] for m in g['methods']],
                   origin=copy.deepcopy(g['origin']))
        need(cls['origin'].get('generated'), 'Generated frame provenance cannot be relabelled original')
        records.extend(S.frames(cls, blob, traces))
        cid += 1; uid += count_methods; fid += len(raw.fields)
    need((cid, uid, fid) == tuple(namespace[k] for k in ('type_capacity', 'method_capacity', 'field_capacity')),
         'Exact complete mixed Class/method/field tail required')
    need([row['uid'] for row in records] == list(range(namespace['old_method_capacity'], namespace['method_capacity'])),
         'Every exact generated method UID must be present once and ordered')
    return records, dict(trace_rows=count, Trace_Source=trace_unit['assembly'], original_contracts_replayed=True,
                         actual_generated_Class_Trace_and_frames_qualified=True,
                         generated_origins_preserved=True, actual_hidden_flags_retained=True)


def append(current_unit, records):
    """Internal qualified queue -> unchanged maintained tail encoder."""
    need(records and [r['uid'] for r in records] == sorted({r['uid'] for r in records}),
         'Sorted unique qualified generated frame queue required')
    # Reuse the generic encoder's format/line/UTF16 validation independently of
    # the source-inverse tail producer. This text is not returned or installed.
    S.data(dict(native=dict(class_id=0)), records, 'boom_t0')
    writer, inverse = M.STATIC.F.H.project(T.project, [
        (FRONTEND, '    records=QUALIFIED_RECORDS;edit=R.Edit(current_unit)\n')],
        dict(QUALIFIED_RECORDS=copy.deepcopy(records)))
    plan, actual = writer({}, current_unit, {})
    need(actual == records, 'The encoder must consume the complete prequalified record queue')
    before = R.checked(current_unit['assembly']).read_text(encoding='utf8')
    transition = retain(before, plan['text'], [r['uid'] for r in records])
    plan['detail'].update(transition, actual_hidden_Trace_flags_retained=True,
                          qualified_queue_frontend_Source_inverse=inverse, Source_only=True,
                          actual_runtime_or_machine_admission=False)
    return plan, actual


def project_generated(namespace, actual_unit, trace_unit, authority, *, sources, prefix, prior):
    """Append callbacks whose Java implementation methods are already linked."""
    records, qualification = qualify_records(namespace, trace_unit, authority, sources=sources,
                                             prefix=prefix, prior=prior)
    plan, written = append(actual_unit, records)
    need(plan['original_assembly'] == actual_unit['assembly'] and
         plan['replaced_object'] == actual_unit['object'] and plan['exact_complete_source_inverse'],
         'Generated frames must replace the current stack trace owner')
    plan['previous'] = actual_unit['object']
    plan['detail'].update(qualification=qualification, new_generated_methods=len(written),
                          previous_actual_owner_retained_until_link=True)
    return plan, written


def qualify_stage(actual_unit, staged_unit, staged_source, parsed_trace, *, sources):
    need(staged_source['verified'] is True and staged_source['plan']['exact_complete_source_inverse'] is True,
         'Independently qualified staged original-frame Source required')
    source_plan = staged_source['plan']
    need(actual_unit['role'] == staged_unit['role'] == source_plan['role']
         and source_plan['original_assembly'] == actual_unit['assembly']
         and source_plan['replaced_object'] == actual_unit['object'], 'Stage must originate at the actual parent owner')
    need(staged_source['assembly']['digest'] == staged_unit['assembly']['digest'],
         'Staged machine Source must equal the qualified original-frame Source bytes')
    expected = json.loads(R.checked(staged_source['records']).read_bytes())
    uids = [row['uid'] for row in expected]
    need(uids == staged_source['original_Code_UIDs'] and expected, 'Exact staged original method cohort required')
    recovered = []
    for row in expected:
        cls = sources.classes[row['class_id']]
        need(not cls['origin'].get('generated') and row['uid'] in cls['method_ids'],
             'Only the real original Stage-one Class can qualify its frame')
        blob = M.C.S.original_class(sources.summary, cls)
        trace = parsed_trace[row['uid']]
        need(trace is not None and trace[3] and trace[:3] == (row['class_id'], row['flags'], row['code_length']),
             'Staged original frame must match the actual immutable Trace row')
        recovered.extend(S.frames(cls, blob, [dict(id=row['uid'], class_id=trace[0], flags=trace[1], code_length=trace[2])]))
    need(recovered == expected, 'Staged original Class/Code/SourceFile/line facts differ')
    actual = R.checked(actual_unit['assembly']).read_text(encoding='utf8')
    staged = R.checked(staged_unit['assembly']).read_text(encoding='utf8')
    transition = retain(actual, staged, uids)
    need((transition['old_rows'], transition['new_rows']) == (staged_source['old_rows'], staged_source['new_rows']),
         'Exact staged old/new directory counts required')
    # Its independent stage plan's inverse was already checked by Edit.plan;
    # recheck a whole-range inverse against the actual immutable inputs too.
    edit = R.Edit(actual_unit)
    edit.replace(actual, staged, 'Qualified original Stage-one STE transition')
    inverse = edit.plan(**transition)
    return inverse, transition


def project(namespace, actual_unit, staged_unit, staged_source, trace_unit, authority, *, sources, prefix, prior):
    records, qualification = qualify_records(namespace, trace_unit, authority, sources=sources, prefix=prefix, prior=prior)
    trace = R.checked(trace_unit['assembly']).read_text(encoding='utf8')
    parsed, _ = F.trace_rows(trace, namespace['method_capacity'])
    first, first_detail = qualify_stage(actual_unit, staged_unit, staged_source, parsed, sources=sources)
    second, records = append(staged_unit, records)
    actual = R.checked(actual_unit['assembly']).read_text(encoding='utf8')
    final = second['text']
    total = retain(actual, final, first_detail['added_UIDs'] + [row['uid'] for row in records])
    edit = R.Edit(actual_unit)
    edit.replace(actual, final, 'Composite qualified original plus mixed-Lambda STE transition')
    plan = edit.plan(**total, intermediate_rows=first_detail['new_rows'], new_generated_methods=len(records),
                     intermediate_object_not_installed=True, whole_composite_Source_inverse=True,
                     previous_actual_owner_retained_until_link=True, Source_only=True,
                     actual_runtime_or_machine_admission=False)
    plan['previous'] = actual_unit['object']
    plan['detail'].update(qualification=qualification, stages=[
        dict(kind='qualified-original-frame-delta', original_assembly=actual_unit['assembly'],
             staged_assembly=staged_unit['assembly'], staged_object=staged_unit['object'],
             inverse={k:v for k,v in first.items() if k!='text'}, transition=first_detail),
        dict(kind='qualified-mixed-Lambda-tail', original_assembly=staged_unit['assembly'],
             inverse={k:v for k,v in second.items() if k!='text'})])
    need(plan['original_assembly'] == actual_unit['assembly'] and plan['replaced_object'] == plan['previous'] == actual_unit['object'],
         'Final replacement must target the actual graph, never the staged object')
    return plan, records
