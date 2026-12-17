"""Group int, long and reference field readers reached through the same Java owner.

Only the original diagnostic is a runtime observation. Additional roots are
discovered from selected callers, original class bytes and intact dispatch rows.
The group keeps the observed dispatch kind. A virtual reader must be declared
directly on the symbolic receiver. No table or field layout is rewritten here.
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
GETTER = _load('original-field-getter-source')
require = REPLAY.require


def _target(selection, label, site, cid, opcode):
    interface = opcode == 185
    dispatch = site['dispatch']
    if (site['label'] != label or label != f"boom_batch_call_{site['caller_class']}_{site['constant']}_{opcode}"
            or site['diagnostic'] is not None or GETTER.shape(site['descriptor']) is None
            or site['opcode'] != opcode or dispatch['interface'] is not interface):
        return None
    if not interface and (dispatch['symbolic_owner'] != cid or dispatch.get('resolved_owner') != cid
                          or dispatch.get('receiver_constraint') != cid):
        return None
    table = selection['selected_dispatch_tables'][str(site['table'])]
    require(table['id'] == site['table'] and table['interface'] is interface and table['diagnostic'] is None
            and table['resolved_method'] == site['resolved_method'], 'Different selected dispatch table')
    hits = [row for row in table['rows'] if row['receiver'] == cid]
    require(len(hits) <= 1, 'Duplicate receiver in selected table')
    if hits and not hits[0]['error']:
        require(interface or hits[0]['target'] == site['resolved_method'], 'Different virtual declaration')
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
    opcode = op['opcode']
    require(opcode in (182, 185) and (opcode == 182 or op['operand']['Interface']['count'] == 1)
            and op['pc'] == stop['original_Context']['PC'] and origin['UID'] == stop['original_Context']['UID'],
            'Expected the observed virtual or interface instruction')
    constant = op['operand']['Constant'] if opcode == 182 else op['operand']['Interface']['constant']
    observed = f'boom_batch_call_{caller}_{constant}_{opcode}'
    sites = selection['selected_dispatch_sites']
    anchor = sites.get(observed)
    require(anchor and origin['UID'] in anchor['caller_methods']
            and _target(selection, observed, anchor, cid, opcode) == uid,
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
    owner = classes[scope]['name']
    eligible = {}
    for label, site in sites.items():
        if (site['caller_class'] != caller or site['opcode'] != opcode or GETTER.shape(site['descriptor']) is None
                or site['dispatch']['symbolic_owner'] != scope):
            continue
        target = _target(selection, label, site, cid, opcode)
        if target not in declarations or str(target) in selection['selected_methods']:
            continue
        method = declarations[target]
        if opcode == 182:
            index = site['dispatch'].get('resolved_index')
            require(type(index) is int and 0 <= index < len(cls['method_ids'])
                    and cls['method_ids'][index] == target, 'Different virtual method slot')
        require(site['descriptor'] == method['descriptor'], 'Call and reader return types differ')
        reader = GETTER.reader(raw, method)
        if reader is None:
            continue
        field, body = reader
        require(site['class_sha256'] == host['origin']['sha256'] and source.member(site['constant']) ==
                dict(owner=owner, name=method['name'], descriptor=method['descriptor'], interface=opcode == 185),
                'Original member or caller class differs')
        operand = (dict(Constant=site['constant']) if opcode == 182
                   else dict(Interface=dict(constant=site['constant'], count=1)))
        evidence = []
        for caller_id in site['caller_methods']:
            selected = selection['selected_methods'].get(str(caller_id))
            if not selected:
                continue
            code = source.code(callers[caller_id])['bytes']
            require(selected['class_id'] == caller and selected['source_sha256'] == site['class_sha256']
                    and selected['code_sha256'] == sha256(code).hexdigest(), 'Selected caller identity differs')
            pcs = [i['pc'] for i in IR.stream(code) if i['opcode'] == opcode and i['operand'] == operand]
            require(pcs, 'Selected caller does not use the specified member')
            evidence.append(dict(caller=caller_id, PCs=pcs, label=label, table=site['table']))
        if not evidence:
            continue
        root = dict(UID=target, ClassID=cid, Class=cls['name'], origin=cls['origin'], name=method['name'],
                    descriptor=method['descriptor'], access=method['access'], Code_length=len(body), Code_SHA256=sha256(body).hexdigest(),
                    already_selected_Code=False, loader=cls['origin']['loader'], owner=cls['name'])
        row = eligible.setdefault(target, dict(root=root, field=field, sites=[]))
        row['sites'].extend(evidence)
    require(uid in eligible and eligible[uid]['root'] == request['original_method_roots'][0]
            and any(e['caller'] == origin['UID'] and e['label'] == observed and op['pc'] in e['PCs']
                    for e in eligible[uid]['sites']), 'Missing original field getter or observed caller')
    ids = [uid, *sorted(set(eligible) - {uid})][:max_methods]
    roots = [eligible[i]['root'] for i in ids]
    result = dict(request, original_method_roots=roots, direct_method_ids=ids,
                  observed_getter=uid, additional_getters=ids[1:],
                  getter_sources=[eligible[i] for i in ids])
    result['compiler_requests'] = REPLAY.requests(stop, result)
    return result
