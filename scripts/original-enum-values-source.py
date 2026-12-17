"""Expand an observed enum values() gap to related, selected enum class literals.

Only the actual static MethodHandle target is observed. Peer requests are
derived from qualified class literals in the same host and loader. A batch
may include sibling hosts in the same package and source archive after
rechecking their selected ldc instructions. Every clone is compiled normally.
"""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


spec = spec_from_file_location('enum_static_target', Path(__file__).with_name('original-static-handle-frontier-source.py'))
STATIC = module_from_spec(spec)
spec.loader.exec_module(STATIC)
require = STATIC.need


def _array(raw, method, fields):
    array = '[L' + raw.name + ';'
    require(method['name'] == 'values' and method['descriptor'] == '()' + array and method['access'] == 9,
            'Expected the public static enum values method')
    body = raw.code(method)
    require(body and not body['handlers'] and len(body['bytes']) == 10,
            'Expected a straight-line values method')
    get, field, invoke, clone, cast, target, ret = struct.unpack('>BHBHBHB', body['bytes'])
    require((get, invoke, cast, ret) == (178, 182, 192, 176) and raw.class_name(target) == array,
            'Expected a clone followed by a cast to the enum array')
    source = raw.member(field)
    require(source == dict(owner=raw.name, name=source['name'], descriptor=array)
            and raw.member(clone) == dict(owner=array, name='clone', descriptor='()Ljava/lang/Object;',
                                          interface=False), 'Different array owner or clone signature')
    matches = [i for i, f in enumerate(raw.fields)
               if f['name'] == source['name'] and f['descriptor'] == array and f['access'] == 0x101a]
    require(len(matches) == 1, 'Unique synthetic private static final array required')
    slot = matches[0]
    stored = [f for f in fields if f['index'] == slot]
    require(len(stored) == 1 and stored[0]['reference'] and stored[0]['declared_storage_bytes'] == 8
            and all(stored[0][k] == raw.fields[slot][k] for k in ('name', 'descriptor', 'access')),
            'The original static array must already have storage')
    return slot, clone, body['bytes']


def _sibling(host, anchor, record, selection, read_class):
    """Qualify a different literal host without claiming a second observed call."""
    origin = host['origin']
    if (origin['loader'] != anchor['origin']['loader']
            or origin['source_id'] != anchor['origin']['source_id']
            or host['name'].rpartition('/')[0] != anchor['name'].rpartition('/')[0]):
        return False
    require(not origin.get('generated') and not origin.get('transformed'),
            'Expected an original sibling host')
    blob = read_class(host)
    require(sha256(blob).hexdigest() == origin['sha256'], 'Sibling class changed')
    raw = STATIC.I.Source(blob)
    require(raw.name == host['name'] and len(raw.methods) == len(host['method_ids']),
            'Sibling method catalogue differs')
    constant = record['site']['constant']
    require(raw.class_name(constant) == record['literal_name'], 'Different enum class constant')
    instructions = record['original_instructions']
    require(instructions and sorted(r['UID'] for r in instructions) == sorted(set(record['selected_callers'])),
            'Incomplete sibling call sites')
    for row in instructions:
        uid = row['UID']
        require(uid in host['method_ids'], 'Sibling method belongs to another class')
        method = raw.methods[host['method_ids'].index(uid)]
        body = raw.code(method)
        selected = selection['selected_methods'][str(uid)]
        require(body and selected['source_sha256'] == origin['sha256']
                and (selected['name'], selected['descriptor']) == (method['name'], method['descriptor'])
                and sha256(body['bytes']).hexdigest() == selected['code_sha256'] == row['Code_SHA256'],
                'Sibling selected Code differs')
        pcs = [op['pc'] for op in STATIC.I.stream(body['bytes'])
               if op['opcode'] in (18, 19) and op['operand'] == {'Constant': constant}]
        require(pcs and pcs == row['PCs'], 'Class literal does not match original ldc sites')
    return True


def discover(site, directory, selection, classes, read_class, literals, *, include_siblings=False):
    observed = STATIC.discover([site], directory, selection, classes, read_class)
    target, = observed['original_method_roots']
    require(target['name'] == 'values' and target['descriptor'] == '()[L' + target['owner'] + ';'
            and target['access'] == 9, 'Observed method is not an enum values candidate')
    require(literals['verified'] and literals['sites'] and not selection['dispatch_rows_pruned'],
            'Qualified original class literals required')
    hosts = {r['site']['caller_class'] for r in literals['sites'] if r['site']['type_id'] == target['Class']}
    require(len(hosts) == 1, 'Expected one literal host for the observed enum')
    host_id = hosts.pop()
    require(type(host_id) is int and 0 <= host_id < len(classes), 'Invalid literal host')
    anchor = classes[host_id]
    rows = {r[0]: r for r in directory['rows']}
    states = {r['class_id']: r for r in selection['selected_classes']}
    candidates = {}
    for record in literals['sites']:
        literal = record['site']
        caller = literal['caller_class']
        if caller != host_id and not include_siblings:
            continue
        require(type(caller) is int and 0 <= caller < len(classes), 'Invalid caller class')
        host = classes[caller]
        cid = literal['type_id']
        require(type(cid) is int and 0 <= cid < len(classes), 'Original literal type required')
        cls = classes[cid]
        origin = cls['origin']
        if not cls['access'] & 0x4000 or origin['loader'] != target['loader']:
            continue
        require(not origin.get('generated') and not origin.get('transformed') and cls['superclass'] == 'java/lang/Enum'
                and record['literal_name'] == cls['name'] and record['original_Class'] == host['origin']
                and literal['class_sha256'] == host['origin']['sha256'] and not literal['diagnostic']
                and selection['selected_Class_literals'].get(literal['label']) == literal,
                'Enum class literal differs from the qualified selection')
        callers = record['selected_callers']
        require(callers and all(i in literal['caller_methods'] and
                selection['selected_methods'].get(str(i), {}).get('class_id') == host['id'] for i in callers),
                'Missing selected original literal caller')
        if caller != host_id:
            if (origin['source_id'] != classes[target['Class']]['origin']['source_id']
                    or not _sibling(host, anchor, record, selection, read_class)):
                continue
        state = states.get(cid)
        require(state and state['source_sha256'] == origin['sha256'] and state['name'] == cls['name']
                and not state['diagnostic'], 'Unqualified enum storage')
        blob = read_class(cls)
        require(sha256(blob).hexdigest() == origin['sha256'], 'Enum class changed')
        raw = STATIC.I.Source(blob)
        require((raw.name, raw.parent, raw.access, len(raw.methods))
                == (cls['name'], 'java/lang/Enum', cls['access'], len(cls['method_ids'])), 'Enum identity changed')
        matches = [(i, m) for i, m in enumerate(raw.methods) if m['name'] == 'values'
                   and m['descriptor'] == '()[L' + cls['name'] + ';']
        require(len(matches) == 1, 'Missing or ambiguous enum values method')
        index, method = matches[0]
        uid = cls['method_ids'][index]
        if str(uid) in selection['selected_methods']:
            continue
        slot, cp, code = _array(raw, method, state['fields'])
        require(rows.get(uid) == [uid, cid, 9, 0, None, None], 'Expected an empty ordinary target row')
        request = dict(class_id=cid, method_id=uid, name='values', descriptor=method['descriptor'],
                       class_sha256=origin['sha256'], code_sha256=sha256(code).hexdigest())
        item = dict(request=request, observed=uid == target['UID'], array_slot=slot, clone_constant=cp)
        require(candidates.setdefault(uid, item) == item, 'Conflicting enum method facts')
    require(target['UID'] in candidates and candidates[target['UID']]['request']['code_sha256'] == target['Code_SHA256'],
            'Missing observed enum target')
    ordered = [candidates[target['UID']], *(candidates[k] for k in sorted(candidates) if k != target['UID'])]
    return dict(verified=True, observed_source=observed, methods=ordered,
                compiler_requests=[r['request'] for r in ordered], source_only=True,
                compiled=False, linked=False, executed=False, full_game_ready=False)
