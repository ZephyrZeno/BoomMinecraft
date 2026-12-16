"""Group unselected int field readers behind the same selected Java interface.

Only the original diagnostic is a runtime observation. Additional roots are
discovered from selected callers, original class bytes and intact dispatch rows.
No interface table, field layout or invocation is rewritten here.
"""
from hashlib import sha256
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(
        'getter_batch_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


REPLAY = _load('original-entry-replay')
IR = _load('verify-translation-ir')
require = REPLAY.require


def _reader(raw, method):
    """Recognize only the three-instruction read of a declared, nonvolatile int."""
    if (method['descriptor'] != '()I' or not method['access'] & 1
            or method['access'] & 0x528):
        return None
    code = raw.code(method)
    if not code or code['handlers'] or code['max_stack'] != 1 or code['max_locals'] != 1:
        return None
    body = code['bytes']
    if len(body) != 5 or body[:2] != b'\x2a\xb4' or body[-1] != 0xac:
        return None
    field = raw.member(int.from_bytes(body[2:4], 'big'))
    if field['owner'] != raw.name or field['descriptor'] != 'I' or 'interface' in field:
        return None
    declared = [f for f in raw.fields if (f['name'], f['descriptor']) == (field['name'], 'I')]
    if len(declared) != 1 or declared[0]['access'] & 0x48:
        return None
    return field, sha256(body).hexdigest()


def _target(selection, label, site, cid):
    if (site['label'] != label or label != f"boom_batch_call_{site['caller_class']}_{site['constant']}_185"
            or site['diagnostic'] is not None or site['descriptor'] != '()I' or site['opcode'] != 185
            or not site['dispatch']['interface']):
        return None
    table = selection['selected_dispatch_tables'][str(site['table'])]
    require(table['id'] == site['table'] and table['interface'] and table['diagnostic'] is None
            and table['resolved_method'] == site['resolved_method'], 'Different selected interface table')
    hits = [row for row in table['rows'] if row['receiver'] == cid]
    require(len(hits) <= 1, 'Duplicate receiver in selected table')
    if hits and not hits[0]['error']:
        return hits[0]['target']
    return None


def expand(stop, request, selection, classes, read_class, *, max_methods=512):
    """Expand a replayable leaf with independent readers reached from the same caller class."""
    require(request['compiler_requests'] == REPLAY.requests(stop, request)
            and not selection['dispatch_rows_pruned'] and not request['execution_inferred']
            and len(request['original_method_roots']) == 1 and not request['calls']
            and not request['pending_interface_targets'] and not request['additional_virtual_ids']
            and type(max_methods) is int and 1 <= max_methods <= 4096,
            'Expected one uncompiled leaf and complete selected dispatch')
    first = stop['target']
    uid, cid = first['UID'], first['ClassID']
    require(request['direct_method_ids'] == [uid] and str(uid) not in selection['selected_methods'],
            'Expected the missing method as the sole direct request')
    loc = stop['context_location']
    origin = loc['original']
    caller = origin['ClassID']
    op = loc['operation']
    require(op['opcode'] == 185 and op['operand']['Interface']['count'] == 1
            and op['pc'] == stop['original_Context']['PC'] and origin['UID'] == stop['original_Context']['UID'],
            'Expected the observed no-argument interface instruction')
    constant = op['operand']['Interface']['constant']
    observed = f'boom_batch_call_{caller}_{constant}_185'
    sites = selection['selected_dispatch_sites']
    anchor = sites[observed]
    require(origin['UID'] in anchor['caller_methods'] and _target(selection, observed, anchor, cid) == uid,
            'The observed table does not select the missing method for the declaring class')

    def read(index):
        cls = classes[index]
        data = read_class(cls)
        require(cls['id'] == index and not cls['origin'].get('generated')
                and sha256(data).hexdigest() == cls['origin']['sha256'], 'Original class identity differs')
        raw = IR.Source(data)
        require(raw.name == cls['name'] and len(raw.methods) == len(cls['method_ids'])
                and len(set(cls['method_ids'])) == len(raw.methods), 'Original class declarations differ')
        return cls, raw, dict(zip(cls['method_ids'], raw.methods))

    cls, raw, declarations = read(cid)
    host, source, callers = read(caller)
    require(cls['name'] == first['Class'] and cls['origin'] == first['origin']
            and host['origin'] == origin['origin'], 'Diagnostic and class identities differ')
    scope = anchor['dispatch']['symbolic_owner']
    interface = classes[scope]['name']
    eligible = {}
    for label, site in sites.items():
        if (site['caller_class'] != caller or site['opcode'] != 185 or site['descriptor'] != '()I'
                or site['dispatch']['symbolic_owner'] != scope):
            continue
        target = _target(selection, label, site, cid)
        if target not in declarations or str(target) in selection['selected_methods']:
            continue
        method = declarations[target]
        reader = _reader(raw, method)
        if reader is None:
            continue
        field, digest = reader
        require(site['class_sha256'] == host['origin']['sha256'] and source.member(site['constant']) ==
                dict(owner=interface, name=method['name'], descriptor='()I', interface=True),
                'Interface member or caller class differs')
        evidence = []
        for caller_id in site['caller_methods']:
            selected = selection['selected_methods'].get(str(caller_id))
            if not selected:
                continue
            code = source.code(callers[caller_id])['bytes']
            require(selected['class_id'] == caller and selected['source_sha256'] == site['class_sha256']
                    and selected['code_sha256'] == sha256(code).hexdigest(), 'Selected caller identity differs')
            pcs = [i['pc'] for i in IR.stream(code) if i['opcode'] == 185
                   and i['operand']['Interface'] == dict(constant=site['constant'], count=1)]
            require(pcs, 'Selected caller does not use the specified interface member')
            evidence.append(dict(caller=caller_id, PCs=pcs, label=label, table=site['table']))
        if not evidence:
            continue
        root = dict(UID=target, ClassID=cid, Class=cls['name'], origin=cls['origin'], name=method['name'],
                    descriptor='()I', access=method['access'], Code_length=5, Code_SHA256=digest,
                    already_selected_Code=False, loader=cls['origin']['loader'], owner=cls['name'])
        row = eligible.setdefault(target, dict(root=root, field=field, sites=[]))
        row['sites'].extend(evidence)
    require(uid in eligible and eligible[uid]['root'] == request['original_method_roots'][0]
            and any(e['caller'] == origin['UID'] and e['label'] == observed and op['pc'] in e['PCs']
                    for e in eligible[uid]['sites']), 'Missing original int getter or observed caller')
    ids = [uid, *sorted(set(eligible) - {uid})][:max_methods]
    roots = [eligible[i]['root'] for i in ids]
    result = dict(request, original_method_roots=roots, direct_method_ids=ids,
                  observed_getter=uid, additional_getters=ids[1:],
                  getter_sources=[eligible[i] for i in ids])
    result['compiler_requests'] = REPLAY.requests(stop, result)
    return result
