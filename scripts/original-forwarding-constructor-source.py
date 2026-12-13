"""Select original forwarding constructors from a real pending constructor stop.

The receiver, String constant, static reference and int argument are read from
each original Code attribute. A shared superclass entry is selected once. This
is compiler input only and does not supply, link or execute any Java methods.
"""
from pathlib import Path
import hashlib
import importlib.util


def load(name):
    path = Path(__file__).with_name(name + '.py')
    spec = importlib.util.spec_from_file_location('forwarding_' + name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RAW = load('verify-translation-ir')
BANK = load('original-constructor-pending-retirement-source')
require = BANK.require


def observed_method(stop, observation, build, unit, text, pending):
    """Match the original frame and its actual unprovided constructor entry."""
    ctx = stop['original_Context']
    require(stop['verified'] and observation['verified'] and build['verified']
            and stop['actual_build'] == observation['actual_build']
            and stop['actual_PE'] == observation['actual_PE']
            and stop['actual_execution'] == observation['execution']
            and ctx == observation['original_Context'], 'Inconsistent stop provenance')
    require(ctx['kind'] == 20 and ctx['PC'] == 0 and not stop['diagnostic']
            and observation['first_diagnostic_row'] == 0, 'Expected a constructor entry stop')
    original = stop['caller']['original']
    uid = ctx['UID']
    require(type(uid) is int and uid == original['UID'] and original['name'] == '<init>'
            and original['descriptor'] == '()V' and original['already_selected_Code'] is False,
            'An unselected original no-argument constructor is required')
    matches = [row for row in pending['rows'] if row['UID'] == uid]
    require(len(matches) == 1, 'Missing or ambiguous pending constructor')
    row = matches[0]
    require((row['Class'], row['descriptor'], row['original_Class_SHA256'], row['original_Code_SHA256'])
            == (original['ClassID'], original['descriptor'], original['origin']['sha256'], original['Code_SHA256']),
            'Original frame differs from pending entry')
    require(unit['role'] == 'original-constructor-pending-stops' and build['objects'].count(unit['object']) == 1
            and unit['exports'].count(row['symbol']) == 1 and text.count(BANK.stub(row)) == 1,
            'Physical constructor stub missing or ambiguous')
    return uid


def requests(uid, classes, selection, pending, constructors, read_original):
    """Find related selected classes with the same direct superclass call."""
    require(pending['verified'] and pending['diagnostic_only'] and pending['provided_Java_methods'] == 0,
            'A diagnostic-only constructor bank is required')
    stops = {r['UID']: r for r in pending['rows']}
    sites = {r['method']: r for r in constructors['records']}
    states = {r['class_id']: r for r in selection['selected_classes']}
    catalog = {c['id']: c for c in classes}
    bootstrap = {c['name']: c for c in classes if c['origin']['loader'] == 'bootstrap'}
    require(len(stops) == len(pending['rows']) and len(sites) == len(constructors['records'])
            and len(states) == len(selection['selected_classes']) and len(catalog) == len(classes)
            and len(bootstrap) == sum(c['origin']['loader'] == 'bootstrap' for c in classes),
            'Duplicate nominal or selection record')
    require(uid in stops and uid in sites, 'Observed constructor is missing')
    cache = {}

    def source(cls):
        cid, origin = cls['id'], cls['origin']
        if cid not in cache:
            require(cid in states and origin['loader'] == 'bootstrap' and origin['source_id'] == 'jdk:java.base'
                    and not origin.get('generated') and not origin.get('transformed'),
                    'Selected original bootstrap class required')
            blob = read_original(cls)
            require(hashlib.sha256(blob).hexdigest() == origin['sha256'] == states[cid]['source_sha256']
                    and int.from_bytes(blob[6:8], 'big') == origin['java_class_major'], 'Class digest or version differs')
            raw = RAW.Source(blob)
            require((raw.name, raw.parent, raw.access, raw.interfaces, len(raw.methods)) ==
                    (cls['name'], cls['superclass'] or '', cls['access'], cls['interfaces'], len(cls['method_ids'])),
                    'Class declaration differs')
            cache[cid] = raw
        return cache[cid]

    def constructor(mid):
        row, site = stops[mid], sites[mid]
        cls = catalog[site['owner']]
        raw = source(cls)
        slot = site['slot']
        require(type(slot) is int and 0 <= slot < len(raw.methods) and cls['method_ids'][slot] == mid,
                'Constructor slot or nominal ID differs')
        method = raw.methods[slot]
        code = raw.code(method)
        require(code is not None and not method['access'] & 0x508 and method['name'] == '<init>'
                and site['available'] and site['target_emitted'], 'Original executable constructor required')
        symbol = f'boom_m{mid}'
        require(str(mid) not in selection['selected_methods']
                and not {symbol, symbol + '_body'}.intersection(selection['selected_function_sha256']),
                'Constructor already supplied')
        digest = hashlib.sha256(code['bytes']).hexdigest()
        require(row['Java_implementation_supplied'] is False and row['symbol'] == symbol
                and row['Class'] == cls['id'] and row['slot'] == slot
                and row['descriptor'] == site['descriptor'] == method['descriptor']
                and row['original_Class_SHA256'] == site['source_sha256'] == cls['origin']['sha256']
                and row['original_Code_SHA256'] == site['code_sha256'] == digest, 'Constructor identity differs')
        request = dict(class_id=cls['id'], method_id=mid, name='<init>', descriptor=method['descriptor'],
                       class_sha256=site['source_sha256'], code_sha256=digest)
        return request, raw, code

    def forwarding(mid):
        request, raw, code = constructor(mid)
        ops = list(RAW.stream(code['bytes']))
        if (request['descriptor'] != '()V' or code['handlers'] or len(ops) != 6
                or [op['opcode'] for op in ops] not in ([42, 18, 178, 16, 183, 177], [42, 19, 178, 16, 183, 177])):
            return None
        string, field, call = [raw.symbol(ops[i]['operand']['Constant']) for i in (1, 2, 4)]
        require('StringUtf16' in string and 'Field' in field and 'Method' in call, 'Unexpected operand type')
        field, call = field['Field'], call['Method']
        desc = field['descriptor']
        require(desc.startswith('L') and desc.endswith(';') and call == dict(
            owner=raw.parent, name='<init>', descriptor=f'(Ljava/lang/String;{desc}I)V', interface=False),
            'Original invokespecial must call the corresponding direct superclass constructor')
        require(field['owner'] in bootstrap, 'Original field holder absent')
        holder = bootstrap[field['owner']]
        declared = [(i, f) for i, f in enumerate(source(holder).fields)
                    if f['name'] == field['name'] and f['descriptor'] == desc]
        require(len(declared) == 1 and declared[0][1]['access'] & 8, 'Unique static reference required')
        index, member = declared[0]
        bindings = [r for r in states[holder['id']]['fields'] if r['index'] == index]
        require(len(bindings) == 1 and bindings[0]['reference'] and bindings[0]['name'] == field['name']
                and bindings[0]['descriptor'] == desc and bindings[0]['access'] == member['access'],
                'Selected static field differs from original declaration')
        return dict(request=request, call=call, field=field, holder=holder['id'], field_index=index,
                    literal=string['StringUtf16'], argument=ops[3]['operand']['Immediate'],
                    field_PC=ops[2]['pc'], call_PC=ops[4]['pc'])

    root = forwarding(uid)
    require(root is not None and root['call']['owner'] in bootstrap, 'Unsupported forwarding constructor')
    parent = bootstrap[root['call']['owner']]
    targets = [mid for mid, m in zip(parent['method_ids'], source(parent).methods)
               if m['name'] == '<init>' and m['descriptor'] == root['call']['descriptor']]
    require(len(targets) == 1 and targets[0] in sites and targets[0] in stops
            and sites[targets[0]]['owner'] == parent['id'], 'Missing shared parent constructor')
    common, _, _ = constructor(targets[0])
    family = [root]
    for mid, site in sites.items():
        if (mid == uid or mid not in stops or site['owner'] not in states or site['descriptor'] != '()V'
                or not site['available'] or not site['target_emitted']):
            continue
        cls = catalog[site['owner']]
        if cls['superclass'] != parent['name'] or cls['origin']['loader'] != 'bootstrap':
            continue
        candidate = forwarding(mid)
        if candidate and candidate['call'] == root['call'] and candidate['holder'] == root['holder']:
            family.append(candidate)
    family.sort(key=lambda r: r['request']['method_id'])
    batch = [common, *(r['request'] for r in family)]
    require(len(batch) <= 4096 and len({r['method_id'] for r in batch}) == len(batch),
            'Unique bounded constructor batch required')
    return dict(verified=True, observed=uid, shared_parent=common['method_id'], forwarding=family,
                requests=batch, linked=False, executed=False, full_game_ready=False)
