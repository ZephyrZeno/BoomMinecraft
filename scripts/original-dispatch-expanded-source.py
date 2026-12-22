"""Replay retained Object and interface dispatch tables with generated receivers.

Source discovery uses the original table. The executable also has receivers
added by later Class definitions. Reconstruct those rows from the published
namespace, compare the entire retained assembly, then check every row again
at its linked address. No table is emitted by this path.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace


def _load(name):
    path = Path(__file__).with_name(name + '.py')
    spec = importlib.util.spec_from_file_location('expanded_' + name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


BASE = _load('original-dispatch-retained-table-source')
VIRTUAL = _load('original-virtual-receiver-batch')
FUNCTION = _load('normal-lambda-function-declarations')
T, require = BASE.T, BASE.require
SIGNATURES = {('equals', '(Ljava/lang/Object;)Z'), ('hashCode', '()I'),
              ('toString', '()Ljava/lang/String;')}


def receivers(prefix, namespace):
    """Only ordinary layouts participate, including ordinary hidden lambdas."""
    records = prefix['generated'] + namespace['all_normal_additions'] + namespace['all_named_additions']
    for slot in namespace['all_slots']:
        profile = slot.get('definition_profile')
        if profile == 'caller-captured-reference-lambda':
            require('type' in slot and 'fields' in slot and 'static_field' not in slot,
                    'Missing ordinary hidden lambda layout')
            records.append(slot)
        elif profile == 'caller-sensitive-injected-invoker':
            require('type' not in slot and 'fields' in slot and 'static_field' not in slot,
                    'Invalid injected invoker layout')
        else:
            require('static_field' in slot and 'type' not in slot and 'fields' not in slot,
                    'Ambiguous hidden slot layout')
    ordered = sorted(records, key=lambda r: r['type_id'])
    previous = -1
    for record in ordered:
        cid = record['type_id']
        require(type(cid) is int and previous < cid < namespace['type_capacity']
                and cid == record['class_id'], 'Duplicate or invalid generated receiver')
        previous = cid
    return ordered


def extension(table, declaration, object_id, records):
    """Resolve supported public Object methods using the retained class hierarchy."""
    signature = declaration['name'], declaration['descriptor']
    method = table['resolved_method']
    require(declaration['class_id'] == object_id and signature in SIGNATURES
            and not table['interface'] and table['array_target'] == method
            and table['array_error'] == 0, 'Expected a supported original Object method')
    targets = {row['receiver']: row['target'] for row in table['rows'] if row['error'] == 0}
    require(targets.get(object_id) == method, 'Original Object declaration missing')
    last = max(row['receiver'] for row in table['rows'])
    rows = []
    for record in records:
        cid = record['type_id']
        require(cid > last, 'Generated receivers must follow the entire original table')
        last = cid
        matches = [m for m in record['methods'] if (m['name'], m['descriptor']) == signature]
        if matches:
            require(len(matches) == 1, 'Duplicate generated method')
            override = matches[0]
            require(override['class_id'] == cid and override['access'] & 1
                    and not override['access'] & 0x50e and type(override['id']) is int
                    and override['id'] >= 0 and override['code_length'] > 0,
                    'Expected a public concrete instance override')
            target = override['id']
        else:
            parent = record['class_mirror']['superclass']
            target = targets.get(parent)
            require(target is not None, 'Missing inherited target on generated superclass')
        targets[cid] = target
        rows.append(dict(receiver=cid, target=target, error=0))
    return rows


def interface_object_extension(sources, root, table, sites, declaration, records):
    """An InterfaceMethodref can resolve to a public instance method on Object."""
    uid = table['resolved_method']
    require(table['interface'] is True and table['diagnostic'] is None
            and root['name'] == 'java/lang/Object' and root['origin']['loader'] == 'bootstrap'
            and not root['origin'].get('generated') and root['method_ids'].count(uid) == 1,
            'Expected original Object method through an interface')
    index = root['method_ids'].index(uid)
    raw = sources.raw(root)
    method = raw.methods[index]
    require(method['access'] & 0x40f == 1
            and (method['name'], method['descriptor']) == (declaration['name'], declaration['descriptor'])
            and root['id'] == declaration['class_id'], 'Wrong Object declaration')
    if not method['access'] & 0x100:
        code = raw.code(method)
        require(code and declaration['source_sha256'] == root['origin']['sha256']
                and declaration['code_sha256'] == hashlib.sha256(code['bytes']).hexdigest(),
                'Original Object Code differs')
    callers = [site for site in sites.values() if site['table'] == table['id']]
    require(callers, 'Missing interface call to Object')
    for site in callers:
        dispatch = site['dispatch']
        require(site['opcode'] == 185 and site['resolved_method'] == uid and site['diagnostic'] is None
                and site['descriptor'] == method['descriptor'] and dispatch['interface'] is True
                and dispatch['resolved_owner'] == root['id'] and dispatch['resolved_index'] == index,
                'Interface call resolves to a different method')
    # Reuse only the class hierarchy lookup. The original interface table ID,
    # constraint fragments and assembly comparison remain independent.
    return extension(dict(table, interface=False), declaration, root['id'], records)


def interface_method(sources, table, sites):
    """Bind every invokeinterface site to its original instance declaration."""
    routes = [s for s in sites.values() if s['table'] == table['id']]
    require(table['interface'] and routes and table['diagnostic'] is None,
            'Selected interface table and original callers required')
    dispatch = routes[0]['dispatch']
    owner = sources.classes[dispatch['resolved_owner']]
    raw = sources.raw(owner)
    index = dispatch['resolved_index']
    require(raw.access & 0x200 and type(index) is int and 0 <= index < len(raw.methods)
            and owner['method_ids'][index] == table['resolved_method'],
            'Resolved method must belong to its original declaring interface')
    member = raw.methods[index]
    abstract = bool(member['access'] & 0x400)
    require(member['access'] & 0x10f == 1 and (raw.code(member) is None) == abstract,
            'A public interface instance declaration with matching Code is required')
    signature = member['name'], member['descriptor']
    for site in routes:
        d = site['dispatch']
        caller = sources.classes[site['caller_class']]
        ref = sources.raw(caller).member(site['constant'])
        require(site['opcode'] == 185 and d['interface'] and ref['interface']
                and d['resolved_owner'] == owner['id'] and d['resolved_index'] == index
                and site['resolved_method'] == table['resolved_method']
                and (ref['name'], ref['descriptor']) == signature,
                'All retained sites must call the original interface method')
    return owner['id'], signature, abstract


def _same_input(recorded, current):
    """A relocated receipt can name the same verified file through a directory junction."""
    if recorded == current:
        return True
    if not (isinstance(recorded, dict) and isinstance(current, dict)
            and isinstance(recorded.get('path'), str) and isinstance(current.get('path'), str)
            and Path(recorded['path']).is_absolute() and Path(current['path']).is_absolute()
            and dict(recorded, path=current['path']) == current):
        return False
    # checked() resolves junctions and verifies size and hashes against each receipt.
    # A second copy with identical bytes is still a different compiler input.
    return T.A.checked(recorded) == T.A.checked(current)


def named_interface_target(sources, table, record, signature):
    """Apply the original resolver to a named class and its loader-qualified ancestry."""
    named = _load('named-generated-dispatch-source')
    typ, cid = record['type'], record['type_id']
    mirror = record['class_mirror']
    ref = record['class_file']
    require(record['definition_profile'] == 'ordinary-generated-named-Class-v1'
            and record['hidden'] is False and not record.get('contract')
            and cid == typ['id'] == record['class_id'] == mirror['type_id']
            and typ['kind'] == 1 and typ['name'] == record['raw_class_name']
            and typ['name'].replace('/', '.') == record['defined_name'] == record['runtime_class_name']
            and typ['source_sha256'] == ref['digest']['sha256'] == record['source_sha256'],
            'Inconsistent named receiver identity')
    proof_ref = record['source_refs']['compiler_proof']
    links_ref = record['source_refs']['compiler_links']
    proof = json.loads(T.A.checked(proof_ref).read_bytes())
    reservation = json.loads(T.A.checked(proof['link_plan']).read_bytes())
    links = json.loads(T.A.checked(links_ref).read_bytes())
    require(proof['verified'] and _same_input(proof['original_Classfile'], ref) and proof['complete_COFF_equal']
            and proof['complete_method_emission_equal'] and proof['original_Code_CP_PC_and_exception_ranges_preserved']
            and reservation['verified'] and _same_input(reservation['link_plan'], links_ref)
            and reservation['proposed_ClassID'] == cid
            and reservation['proposed_method_UIDs'] == [m['id'] for m in record['methods']]
            and links['definition_key'] == record['compiler_definition_key'],
            'Named receiver does not match its original compiler inputs')
    model, evidence = named.receiver_model(record, sources.classes, links['original_types'])
    raw = T.C.I.Source(T.A.checked(ref).read_bytes())
    require(raw.name == typ['name'] and raw.access == mirror['raw_access'] and not raw.access & 0x600,
            'Named receiver must be a concrete class')
    target, error = model.select(cid, table['resolved_method'], True)
    require(error == 0 and target is not None and model.inventory[target][0] == cid,
            'Named receiver needs an original, directly declared implementation')
    ordinal = model.indices[target]
    method = raw.methods[ordinal]
    selected = record['methods'][ordinal]
    code = raw.code(method)
    require((method['name'], method['descriptor']) == signature == (selected['name'], selected['descriptor'])
            and selected['id'] == target and selected['class_id'] == cid and selected['ordinal'] == ordinal
            and selected['access'] == method['access'] and method['access'] & 0x50f == 1
            and code and code['bytes'] and len(code['bytes']) == selected['code_length']
            and hashlib.sha256(code['bytes']).hexdigest() == selected['code_sha256'],
            'Named interface method identity or Code differs')
    inputs = [proof_ref, proof['link_plan'], links_ref, *[item['class_file'] for item in evidence['raw_ancestry']],
              *[T.A.artifact(m.__file__) for m in (named, named.N, named.D)]]
    return target, inputs


def _captured_definition(ref):
    """Recheck a captured Class and its original host once per template in this table."""
    captured = _load('derived-captured-lambda-source')
    api = SimpleNamespace(checked=T.A.checked, artifact=T.A.artifact,
                          read=lambda item: json.loads(T.A.checked(item).read_bytes()))
    source = api.read(ref)
    proof, _, raw, _, _ = captured.definition(source['parent_build'], source['capture'], ref, namespace_api=api)
    inputs = [ref, proof['capture'], proof['class_file'], proof['runtime_type_index'],
              proof['host']['class_file'], proof['host']['archive'], proof['interfaces'][0]['class_file'],
              T.A.artifact(captured.__file__)]
    # A capture can predate a workspace move. Publish the verified physical files.
    return proof, raw, [T.A.artifact(T.A.checked(item)) for item in inputs]


def _captured_target(sources, record, proof, raw, owner, signature, resolved_method):
    """Bind the template's public method to this hidden Class's own method ID."""
    host, interface = proof['host'], proof['interfaces'][0]
    parent = proof['type_ids']['Ljava/lang/Object;']
    cid, mirror = record['type_id'], record['class_mirror']
    require(not record.get('contract') and _same_input(proof['class_file'], record['class_file'])
            and record['source_sha256'] == proof['class_file']['digest']['sha256']
            and record['defined_name'] == record['raw_class_name'] == raw.name
            and record['runtime_class_name'] == raw.name.replace('/', '.') + f'/0x{cid:016x}'
            and cid == record['class_id'] == mirror['type_id'] and mirror['raw_access'] == raw.access
            and record['type'] == dict(kind=1, parent_component=parent, ancestors=sorted([parent, owner]))
            and mirror['superclass'] == parent, 'Captured receiver identity differs')
    require(record['lookup_type'] == record['access_domain_alias'] == host['type_id']
            and record['effective_nest_host'] == host['nest_host_type_id']
            and (mirror['loader'], mirror['module']) == (host['loader'], host['module'])
            and sources.classes[host['type_id']]['origin']['sha256'] == host['source_sha256'],
            'Captured receiver lookup class differs')
    declared = sources.classes[owner]
    # Some captures only store the method ID. The original interface has one slot.
    slot = interface.get('declared_slot', 0)
    require(interface['type_id'] == owner and interface['name'] == declared['name']
            and interface['class_file']['digest']['sha256'] == declared['origin']['sha256']
            and type(slot) is int and slot == 0 and declared['method_ids'] == [resolved_method]
            and interface['method_uid'] == resolved_method, 'Captured functional interface differs')
    require(len(record['methods']) == len(raw.methods) == 2, 'Expected a constructor and one captured method')
    method, selected = raw.methods[1], record['methods'][1]
    code = raw.code(method)
    uid = selected['id']
    ctor = record['methods'][0]
    require(type(uid) is int and 0 < uid < 2**32 and type(ctor['id']) is int and uid == ctor['id'] + 1
            and ctor['class_id'] == cid and ctor['ordinal'] == 0 and ctor['name'] == '<init>'
            and selected['class_id'] == cid and selected['ordinal'] == 1
            and (selected['name'], selected['descriptor']) == signature == (method['name'], method['descriptor'])
            and selected['access'] == method['access'] == 1
            and code and code['bytes'] and len(code['bytes']) == selected['code_length']
            and hashlib.sha256(code['bytes']).hexdigest() == selected['code_sha256'],
            'Captured method differs from the original Code')
    return uid


def _serializable_comparator(sources, record, blob, comparator):
    """Replay the two-interface altMetafactory Class from the exact original marker."""
    plan, typ = record['contract'], record['type']
    marker = sources.lookup('bootstrap', comparator.SERIAL)
    root = sources.lookup('bootstrap', 'java/lang/Object')
    require(plan.get('rule') == comparator.RULE and marker and root
            and typ['defining_loader'] == marker['origin']['loader'] == root['origin']['loader'] == 'bootstrap'
            and record['origin']['generated']['generator'] == comparator.RULE
            and record['origin']['sha256'] == typ['source_sha256'] == hashlib.sha256(blob).hexdigest()
            and plan.get('marker_interface') == dict(name=comparator.SERIAL, class_id=marker['id'],
                                                      source_sha256=marker['origin']['sha256']),
            'Different serializable Comparator origin or marker identity')
    raw = sources.raw(marker)
    require(raw.name == comparator.SERIAL and raw.access & 0x200 and not raw.methods and not raw.interfaces,
            'Expected the original empty Serializable interface')
    ancestors = {root['id']}
    for ident in (plan['interface']['class_id'], marker['id']):
        ancestors.update([ident, *sources.types[ident]['ancestors']])
    require(typ['ancestors'] == sorted(ancestors) and typ['parent_component'] == root['id'],
            'Serializable Comparator ancestry differs')
    comparator.verify(blob, plan)


def _inherited_default(sources, record, raw, signature, selected, resolver):
    """Resolve a non-SAM call on an ordinary lambda whose only superclass is Object."""
    typ, contract = record['type'], record['contract']
    direct = contract['interface']
    root = sources.lookup('bootstrap', 'java/lang/Object')
    require(root and raw.parent == root['name'] and typ['parent_component'] == root['id']
            and raw.interfaces == [direct['name']] and 'marker_interface' not in contract
            and signature != (contract['sam_name'], contract['sam_descriptor'])
            and not any((m['name'], m['descriptor']) == signature for m in raw.methods + record['methods']),
            'Expected an unshadowed default-method declaration on a single-interface lambda')
    declared = direct['class_id']
    ancestors = {root['id'], declared, *sources.types[declared]['ancestors']}
    require(typ['ancestors'] == sorted(ancestors), 'Generated default receiver ancestry differs')
    declarations = {}
    for cid in sorted(ancestors):
        cls, original = sources.classes[cid], sources.types[cid]
        data = sources.raw(cls)
        require(cls['id'] == original['id'] == cid and data.name == cls['name'] == original['name']
                and original['source_sha256'] == cls['origin']['sha256']
                and original['kind'] == (1 if cid == root['id'] else 2)
                and bool(data.access & 0x200) == (cid != root['id'])
                and len(data.methods) == len(cls['method_ids']), 'Wrong default method ancestor')
        hits = [(i, m) for i, m in enumerate(data.methods) if (m['name'], m['descriptor']) == signature]
        require(len(hits) <= 1, 'Duplicate original interface declaration')
        for index, method in hits:
            uid = cls['method_ids'][index]
            require(uid not in declarations, 'Repeated default method identity')
            declarations[uid] = dict(UID=uid, holder=cid, name=signature[0], descriptor=signature[1],
                                     access=method['access'], code=data.code(method))
    target, choice = resolver.choose(root['id'], ancestors, signature, declarations, sources.types)
    uid, cid, code = target['UID'], target['holder'], target['code']
    require(choice['kind'] == 'original-maximally-specific-interface' and target['access'] & 0x50f == 1
            and code and code['bytes'] and selected and selected.get(str(uid)) == dict(
                class_id=cid, name=signature[0], descriptor=signature[1],
                source_sha256=sources.classes[cid]['origin']['sha256'],
                code_sha256=hashlib.sha256(code['bytes']).hexdigest()),
            'Missing or changed selected default method')
    return uid


def _comparator_equals(sources, receiver, raw, interface, selected):
    """Comparator declares equals, but its generated implementations inherit Object.equals."""
    plan, typ = receiver['contract'], receiver['type']
    root = sources.lookup('bootstrap', 'java/lang/Object')
    signature = ('equals', '(Ljava/lang/Object;)Z')
    require(root and root['name'] == raw.parent == 'java/lang/Object'
            and root['id'] == typ['parent_component'] == receiver['class_mirror']['superclass']
            and interface['name'] == 'java/util/Comparator'
            and (plan['sam_name'], plan['sam_descriptor']) == ('compare', '(Ljava/lang/Object;Ljava/lang/Object;)I')
            and all(cls['origin']['loader'] == 'bootstrap' and cls['origin']['source_id'] == 'jdk:java.base'
                    and not cls['origin'].get('generated') and not cls['origin'].get('transformed')
                    for cls in (interface, root))
            and not any((m['name'], m['descriptor']) == signature for m in raw.methods + receiver['methods']),
            'Expected an unshadowed Comparator.equals with original Object superclass')
    member = T.C.source_member(sources, root, *signature)
    if 'marker_interface' in plan:
        expected = plan.get('object_equals')
    else:
        proof = plan.get('comparator_declarations', {})
        require(typ['ancestors'] == sorted({root['id'], interface['id']})
                and proof.get('equals') == T.C.source_member(sources, interface, *signature),
                'Different Comparator declaration or ancestry')
        expected = proof.get('inherited')
    require(expected == member and member['access'] == 1 and member['code_sha256']
            and selected and selected.get(str(member['method'])) == dict(
                class_id=root['id'], name=signature[0], descriptor=signature[1],
                source_sha256=member['class_sha256'], code_sha256=member['code_sha256']),
            'Missing or changed selected Object.equals')
    return member['method']


def _function_equals(sources, receiver, raw, interface, selected):
    """Check the original Guava, Java Function and Object declarations before extending equals."""
    plan, typ = receiver['contract'], receiver['type']
    FUNCTION.check_object(require, plan, receiver['object_constructor'])
    proof = plan['function_declarations']
    root = proof['inherited']
    require(FUNCTION.declarations(T.C, sources, interface, {FUNCTION.APPLY, FUNCTION.EQUALS},
                                  *FUNCTION.APPLY) == proof
            and root['class_id'] == typ['parent_component'] == receiver['class_mirror']['superclass']
            and typ['ancestors'] == sorted({m['class_id'] for m in proof.values()})
            and raw.parent == FUNCTION.OBJECT and raw.interfaces == [FUNCTION.FUNCTION]
            and not any((m['name'], m['descriptor']) == FUNCTION.EQUALS for m in raw.methods + receiver['methods']),
            'Generated Function does not inherit the original Object.equals')
    require(selected and selected.get(str(root['method'])) == dict(
                class_id=root['class_id'], name=root['name'], descriptor=root['descriptor'],
                source_sha256=root['class_sha256'], code_sha256=root['code_sha256']),
            'Missing selected Object.equals for Function')
    return root['method']


def interface_extension(sources, table, sites, records, *, selected_methods=None):
    """Reconstruct generated implementations without filtering the original receiver set."""
    owner, signature, abstract = interface_method(sources, table, sites)
    last = max((r['receiver'] for r in table['rows']), default=-1)
    inputs, rows, targets = [], [], set()
    templates = {}
    comparator = resolver = None
    for record in records:
        typ = record['type']
        cid = record['type_id']
        plan = record.get('contract', {})
        direct = plan.get('interface', {})
        declared = direct.get('class_id')
        compatible = owner in typ['ancestors']
        if declared is not None:
            require(compatible == (declared == owner or owner in sources.types[declared]['ancestors']),
                    'Interface ancestry differs from the declared functional interface')
        if not compatible:
            continue
        profile = record.get('definition_profile')
        if profile in ('ordinary-generated-named-Class-v1', 'caller-captured-reference-lambda'):
            require(abstract, 'Named and hidden default receivers require separate resolution')
            require(cid > last, 'Unordered generated receiver')
            if profile == 'caller-captured-reference-lambda':
                ref = record['definition_source']
                key = json.dumps(ref, sort_keys=True)
                if key not in templates:
                    proof, raw, refs = _captured_definition(ref)
                    templates[key] = proof, raw
                    inputs.extend(refs)
                proof, raw = templates[key]
                uid = _captured_target(sources, record, proof, raw, owner, signature, table['resolved_method'])
            else:
                uid, refs = named_interface_target(sources, table, record, signature)
                inputs.extend(refs)
            require(uid not in targets, 'Repeated generated interface target')
            rows.append(dict(receiver=cid, target=uid, error=0))
            targets.add(uid)
            last = cid
            continue
        require(declared is not None and typ['id'] == cid == record['class_id'] and cid > last
                and typ['kind'] == 1 and declared in typ['ancestors']
                and record['class_mirror']['type_id'] == cid,
                'Expected ordered generated receivers with a functional interface')
        last = cid
        resolved = sources.lookup(typ['defining_loader'], direct['name'])
        require(resolved is not None and resolved['id'] == declared and sources.raw(resolved).access & 0x200
                and resolved['origin']['sha256'] == direct['source_sha256'],
                'Generated receiver must resolve the declared interface')
        ref = record['class_file']
        blob = T.A.checked(ref).read_bytes()
        raw = T.C.I.Source(blob)
        require(typ['source_sha256'] == ref['digest']['sha256'] and raw.name == typ['name']
                and not raw.access & 0x600, 'Generated Class identity differs')
        if not abstract:
            if resolver is None:
                resolver = _load('normal-lambda-inherited-dispatch-source')
                inputs.append(T.A.artifact(resolver.__file__))
            uid = _inherited_default(sources, record, raw, signature, selected_methods, resolver)
            rows.append(dict(receiver=cid, target=uid, error=0))
            inputs.append(ref)
            continue
        if 'marker_interface' in plan or raw.interfaces != [direct['name']]:
            if comparator is None:
                comparator = _load('serializable-comparator-source')
            _serializable_comparator(sources, record, blob, comparator)
        if (signature == ('equals', '(Ljava/lang/Object;)Z') and owner == declared
                and direct['name'] == 'java/util/Comparator'):
            uid = _comparator_equals(sources, record, raw, resolved, selected_methods)
            rows.append(dict(receiver=cid, target=uid, error=0))
            inputs.append(ref)
            continue
        if 'function_declarations' in plan:
            FUNCTION.check_object(require, plan, record['object_constructor'])
            proof = plan['function_declarations']
            if signature == FUNCTION.EQUALS and owner == declared:
                uid = _function_equals(sources, record, raw, resolved, selected_methods)
                rows.append(dict(receiver=cid, target=uid, error=0))
                inputs.append(ref)
                continue
            member = proof['apply'] if owner == declared else proof['parent']
            require(signature == FUNCTION.APPLY and member['class_id'] == owner
                    and member['method'] == table['resolved_method']
                    and member == T.C.source_member(sources, sources.classes[owner], *FUNCTION.APPLY),
                    'Unexpected original Function.apply target')
        require((plan['sam_name'], plan['sam_descriptor']) == signature,
                'Generated receiver must implement the original SAM')
        matches = [m for m in record['methods'] if (m['name'], m['descriptor']) == signature]
        definitions = [m for m in raw.methods if (m['name'], m['descriptor']) == signature]
        require(len(matches) == len(definitions) == 1, 'One declared generated SAM is required')
        target, method = matches[0], definitions[0]
        code = raw.code(method)
        uid = target['id']
        require(type(uid) is int and uid >= 0 and uid not in targets and target['class_id'] == cid
                and not target['original'] and target['access'] == method['access']
                and method['access'] & 0x50f == 1 and code and code['bytes']
                and len(code['bytes']) == target['code_length']
                and hashlib.sha256(code['bytes']).hexdigest() == target['code_sha256'],
                'Generated target must be the actual concrete instance method')
        targets.add(uid)
        rows.append(dict(receiver=cid, target=uid, error=0))
        inputs.append(ref)
    return rows, inputs


def object_declaration(sources, current, root, uid):
    """Resolve the original Object declaration, including the native hash provider."""
    key = str(uid)
    code = current['selected_methods'].get(key)
    native = current.get('selected_runtime_provider_natives', {}).get(key)
    if native is None or native['class_id'] != root['id']:
        return code
    require(code is None and root['method_ids'].count(uid) == 1,
            'Ambiguous native Object declaration')
    raw = sources.raw(root)
    method = raw.methods[root['method_ids'].index(uid)]
    require(VIRTUAL._object_target(current, root, raw, method, uid),
            'Native Object array target does not match original declaration')
    return native


def project(sources, current, delta, table_owners, actual_objects, prefix, namespace):
    """Compare the exact current assembly while keeping the cache check on the original rows."""
    records = receivers(prefix, namespace)
    root = sources.lookup('bootstrap', 'java/lang/Object')
    rows_by_table = {}
    class_files = {}
    sites = delta['source_map_additions']['selected_dispatch_sites']

    def render(table):
        key = str(table['id'])
        declaration = object_declaration(sources, current, root, table['resolved_method'])
        rows = []
        if not table['interface'] and declaration and declaration['class_id'] == root['id']:
            rows = extension(table, declaration, root['id'], records)
        elif table['interface'] and declaration and declaration['class_id'] == root['id']:
            rows = interface_object_extension(sources, root, table, sites, declaration, records)
        elif table['interface'] and any(r['table'] == table['id'] and
                                        r['dispatch']['resolved_owner'] != root['id'] for r in sites.values()):
            rows, refs = interface_extension(sources, table, sites, records,
                                             selected_methods=current['selected_methods'])
            for ref in refs:
                require(class_files.setdefault(ref['path'], ref) == ref, 'Conflicting generated Class input')
        rows_by_table[key] = rows
        return T.D.table_source(dict(table, rows=table['rows'] + rows))

    run, inverse = BASE.H.project(BASE.project, [
        ('canonical = T.D.table_source(row)', 'canonical = render(row)'),
        ('complete_original_table_Source_SHA256=', 'complete_runtime_table_Source_SHA256='),
    ], dict(render=render))
    result = run(sources, current, delta, table_owners, actual_objects)
    require(set(rows_by_table) == set(table_owners), 'Incomplete retained receiver replay')
    for item in result['retained_tables']:
        original = item['original_table']
        text = T.D.table_source(original)
        prefix_text = item['canonical_section_alignment_and_export_prefix']
        require(text.startswith(prefix_text), 'Unexpected original header')
        item['complete_original_table_Source_SHA256'] = hashlib.sha256(
            text[len(prefix_text):].encode()).hexdigest()
        item['extension_rows'] = rows_by_table[str(item['table_id'])]
    result['inputs'].append(T.A.artifact(__file__))
    result['inputs'].append(T.A.artifact(VIRTUAL.__file__))
    result['inputs'].extend(class_files.values())
    return dict(result, generated_receiver_count=sum(map(len, rows_by_table.values())),
                runtime_projection_inverse=inverse, linked_receiver_check_required=True)


def runtime_table(item):
    """Materialize precisely the source rows that the linked image must contain."""
    table = item['original_table']
    require(item['table_id'] == table['id'], 'Mismatched dispatch table identity')
    result = dict(table, rows=table['rows'] + item['extension_rows'])
    text = T.D.table_source(result)
    prefix = item['canonical_section_alignment_and_export_prefix']
    require(text.startswith(prefix) and hashlib.sha256(text[len(prefix):].encode()).hexdigest()
            == item['complete_runtime_table_Source_SHA256'], 'Retained dispatch data changed')
    return result
