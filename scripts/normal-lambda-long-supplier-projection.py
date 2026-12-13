"""Derive a supplier request from an observed invocation in original Code.

The host, CP, caller, implementation and boxing method are resolved from
the original class files. No application IDs are part of the translator.
"""
import importlib.util
from pathlib import Path
from types import SimpleNamespace


def load(name):
    spec = importlib.util.spec_from_file_location(
        'long_supplier_' + name.replace('-', '_'), Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


A = load('normal-lambda-long-supplier-runtime-source')
FRAME = load('normal-lambda-mixed-stack-trace-source')
ORIGINAL = load('original-source-delta')
R, F, require = A.R, A.F, A.require


def coordinates(stop, selection):
    row, caller = stop['diagnostic'], stop['caller']
    member, op = caller['original'], caller['operation']
    cid, uid, cp = member['ClassID'], member['UID'], op['operand']['Constant']
    label = f'boom_batch_call_{cid}_{cp}_186'
    require(all(type(v) is int and v >= 0 for v in (cid, uid, cp, op['pc'], row['row'])) and 0 < cp < 65535
            and stop['verified'] is True and stop['next_is_original_Java_Code_gap'] is False
            and op['opcode'] == 186 and op['next'] == op['pc'] + 5 and op['wide_opcode'] is None
            and row['DWORDs'] == [row['row'], 3, cid, uid, cp, 186] and row['canonical_symbol'] == label
            and label in selection['unprovided_diagnostic_symbols'], 'Original unresolved invokedynamic required')
    expected = dict(class_id=cid, name=member['name'], descriptor=member['descriptor'],
                    code_sha256=member['Code_SHA256'], source_sha256=member['origin']['sha256'])
    require(member['already_selected_Code'] is True and selection['selected_methods'].get(str(uid)) == expected,
            'Factory caller must be the selected original Code')
    return cid, cp


def request(sources, stop, selection):
    cid, cp = coordinates(stop, selection)
    member = stop['caller']['original']
    host = sources.classes[cid]
    require(host['id'] == cid and host['origin'] == member['origin'] and host['name'] == member['Class'],
            'Observed host must equal the locked original Class')
    plan = R.site(sources, host, cp)
    require(F.boxed_domain(plan) and plan['binding_label'] == stop['diagnostic']['canonical_symbol'],
            'No-capture long supplier required')
    row, = R.selected_callers(sources, plan, selection)
    ins = row['source_instruction']
    require(ins['method'] == member['UID'] and ins['pc'] == stop['caller']['operation']['pc']
            and ins['code_sha256'] == member['Code_SHA256'], 'Factory instruction differs from observed Code')
    required = [plan['implementation_member'], plan['boxing_member']]
    missing = []
    for target in required:
        if str(target['method']) in selection['selected_methods']:
            R.selected_member(target, selection)
        else:
            missing.append(target)
    return dict(site=[cid, cp], contract=plan, caller=row, required_original_methods=required,
                missing_original_methods=missing, linked=False, executed=False, full_game_ready=False)


def project_frames(*args, **kwargs):
    """Read library frames from their locked JARs and JDK frames from the system image."""
    refs = []

    def original_class(summary, cls):
        blob, inputs = ORIGINAL.original_class(summary, cls)
        for ref in inputs:
            if ref not in refs:
                refs.append(ref)
        return blob

    # Only the staged original Class reader changes. Generated methods and
    # the complete prior frame payload retain the mixed-profile checks.
    reader = SimpleNamespace(S=SimpleNamespace(original_class=original_class))
    qualify = R.clone(FRAME.qualify_stage, M=SimpleNamespace(C=reader))
    checked = R.private_module(FRAME, M=R, qualify_stage=qualify)
    plan, records = checked.project(*args, **kwargs)
    require(refs, 'Every original frame must have a backing source')
    return plan, records, refs
