"""Collect unselected original Java dependencies from a verified native entry stop.

This builds an input batch for the existing compiler. It does not change Java
dispatch or grant executable status. Unresolved, polymorphic and native edges
are recorded separately and remain subject to the usual resolution checks.
"""
from collections import deque
from pathlib import Path
import hashlib
import importlib.util


def _load_reader():
    path = Path(__file__).with_name('verify-translation-ir.py')
    spec = importlib.util.spec_from_file_location('original_entry_ir', path)
    reader = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reader)
    return reader


IR = _load_reader()


def require(value, message):
    if not value:
        raise ValueError(message)


def _method(sources, cls, index, selected):
    origin = cls['origin']
    require(not origin.get('generated') and origin['loader'] in
            ('bootstrap', 'platform', 'vanilla-application'), 'Locked original class required')
    raw = sources.raw(cls)
    require(raw.name == cls['name'] and raw.access == cls['access'] and
            len(raw.methods) == len(cls['method_ids']), 'Class inventory mismatch')
    method = raw.methods[index]
    uid = cls['method_ids'][index]
    code = raw.code(method)
    require((code is None) == bool(method['access'] & 0x500), 'Invalid original Code availability')
    digest = None if code is None else hashlib.sha256(code['bytes']).hexdigest()
    already = str(uid) in selected
    if already:
        require(selected[str(uid)] == dict(class_id=cls['id'], name=method['name'],
                descriptor=method['descriptor'], code_sha256=digest, source_sha256=origin['sha256']),
                'Existing method selection differs from original Class or Code')
    item = dict(UID=uid, ClassID=cls['id'], Class=cls['name'], origin=origin,
                name=method['name'], descriptor=method['descriptor'], access=method['access'],
                Code_length=None if code is None else len(code['bytes']), Code_SHA256=digest,
                already_selected_Code=already)
    return item, raw, code


def _array_clone(sources, caller, edge):
    """Resolve the array's actual defining loader without looking for an array Class file."""
    ref = edge['member']
    descriptor = ref['owner']
    if (edge['opcode'] != 182 or ref.get('interface') is not False
            or (ref['name'], ref['descriptor']) != ('clone', '()Ljava/lang/Object;')):
        return None
    leaf = descriptor.lstrip('[')
    rank = len(descriptor) - len(leaf)
    if not 1 <= rank <= 255:
        return None
    types = getattr(sources, 'types', {})
    names = getattr(sources, 'type_names', {})
    if len(leaf) == 1 and leaf in 'BCDFIJSZ':
        loader = 'bootstrap'
        component = names.get((loader, leaf))
        if not component or component['kind'] != 0 or component['name'] != leaf:
            return None
    elif leaf.startswith('L') and leaf.endswith(';') and len(leaf) > 2:
        name = leaf[1:-1]
        if any(c in name for c in '.;[') or not all(name.split('/')):
            return None
        cls = sources.lookup(caller['origin']['loader'], name)
        if not cls or cls['origin'].get('generated'):
            return None
        loader = cls['origin']['loader']
        component = types.get(cls['id'])
        if (not component or component['kind'] not in (1, 2) or component['name'] != name
                or component['source_sha256'] != cls['origin']['sha256']):
            return None
    else:
        return None
    if component['defining_loader'] != loader or types.get(component['id']) != component:
        return None
    for depth in range(1, rank + 1):
        name = '[' * depth + leaf
        array = names.get((loader, name))
        if (not array or array['kind'] != 3 or array['name'] != name or array['defining_loader'] != loader
                or array['parent_component'] != component['id'] or types.get(array['id']) != array):
            return None
        component = array
    return dict(edge, kind='array-clone', array_type=component['id'],
                label=f"boom_batch_call_{caller['ClassID']}_{edge['constant']}_182")


def _final_receiver_default(sources, caller, classes, ref):
    """Prove a single public default after the entire class chain missed."""
    cls, receiver = classes[0]
    root, obj = classes[-1]
    loader = cls['origin']['loader']
    if (root['name'] != 'java/lang/Object' or root['origin']['loader'] != 'bootstrap'
            or getattr(obj, 'interfaces', ()) or getattr(obj, 'parent', None)
            or receiver.access & 0x611 != 0x11 or loader != caller['origin']['loader']):
        return None
    pending = []
    for owner, raw in classes[:-1]:
        bases = getattr(raw, 'interfaces', ())
        if (owner.get('interfaces') != bases or owner.get('superclass') != raw.parent
                or owner['origin'].get('transformed') or len(set(bases)) != len(bases)
                or (bases and owner['origin']['loader'] != loader)):
            return None
        pending.extend((name, False) for name in bases)

    # Diamond paths share a declaration. A second declaring interface, even
    # an abstract override, needs full method selection before direct binding.
    seen, active = {}, set()
    class_ids = {owner['id'] for owner, _ in classes}
    target = None
    while pending:
        name, leaving = pending.pop()
        if leaving:
            active.remove(name)
            continue
        if name in active:
            return None
        if name in seen:
            continue
        owner = sources.lookup(loader, name)
        if (not owner or owner['name'] != name or owner['id'] in class_ids
                or owner['origin'].get('generated') or owner['origin'].get('transformed')
                or owner['origin']['loader'] != loader or owner['access'] & 0x611 != 0x601):
            return None
        raw = sources.raw(owner)
        require(raw.name == name and raw.access == owner['access'] and len(raw.methods) == len(owner['method_ids'])
                and raw.interfaces == owner['interfaces'] and raw.parent == owner['superclass'],
                'Default interface inventory mismatch')
        if raw.parent != root['name'] or len(set(raw.interfaces)) != len(raw.interfaces):
            return None
        hits = [i for i, m in enumerate(raw.methods)
                if (m['name'], m['descriptor']) == (ref['name'], ref['descriptor'])]
        require(len(hits) <= 1, 'Multiple matching interface declarations')
        if hits:
            if target is not None or raw.methods[hits[0]]['access'] & 0x53f != 1:
                return None
            target = owner, hits, 'final_receiver'
        seen[name] = owner['id']
        active.add(name)
        pending.append((name, True))
        pending.extend((base, False) for base in raw.interfaces)
    if len(set(seen.values())) != len(seen):
        return None
    return target


def _final_receiver_parent(sources, caller, raw, cls, ref):
    """Resolve inherited methods when the receiver class or the implementation is final."""
    if (ref.get('interface') is not False or ref['name'].startswith('<') or cls['name'] != ref['owner']
            or cls['access'] & 0x200 or cls['access'] & 0x410 == 0x410):
        return None
    own = cls['id'] == caller['ClassID']
    package = caller['origin']['loader'], caller['Class'].rpartition('/')[0]
    same_package = (cls['origin']['loader'], cls['name'].rpartition('/')[0]) == package
    if own:
        if cls['origin'] != caller['origin'] or raw.name != caller['Class']:
            return None
        receiver = raw
    else:
        if not cls['access'] & 0x10 or not (cls['access'] & 1 or same_package):
            return None
        receiver = sources.raw(cls)
    if (receiver.access != cls['access'] or receiver.name != cls['name']
            or not getattr(receiver, 'parent', None) or receiver.parent == receiver.name):
        return None
    # Resolve each parent with its child's defining loader. Protected final
    # methods remain accessible through public ancestors across packages.
    # Package-private methods require the same runtime package all the way.
    loader, name = cls['origin']['loader'], receiver.parent
    seen = {cls['id']}
    classes = [(cls, receiver)]
    while name:
        parent = sources.lookup(loader, name)
        if (not parent or parent['name'] != name or parent['id'] in seen
                or parent['origin'].get('generated') or parent['access'] & 0x210):
            return None
        seen.add(parent['id'])
        loader = parent['origin']['loader']
        same_package &= (loader, name.rpartition('/')[0]) == package
        if not (parent['access'] & 1 or same_package):
            return None
        ancestor = sources.raw(parent)
        require(ancestor.name == name and ancestor.access == parent['access']
                and len(ancestor.methods) == len(parent['method_ids']), 'Superclass inventory mismatch')
        hits = [i for i, m in enumerate(ancestor.methods)
                if (m['name'], m['descriptor']) == (ref['name'], ref['descriptor'])]
        require(len(hits) <= 1, 'Multiple matching superclass declarations')
        if hits:
            # Never bypass a shadowing declaration, even if it is inaccessible.
            flags = ancestor.methods[hits[0]]['access']
            if receiver.access & 0x10 and (flags & 0x50f == 1 or same_package and flags & 0x50f in (0, 4)):
                return parent, hits, 'final_receiver'
            # A protected call on the caller's own final class cannot select
            # a subclass override, even if the declaration is in another package.
            if (own and receiver.access & 0x10 and flags & 0x53f == 4
                    and cls.get('superclass') == receiver.parent):
                return parent, hits, 'final_receiver'
            if own and flags & 0x51f == 0x14:
                return parent, hits, 'protected_final_receiver'
            if own and same_package and flags & 0x51f == 0x10:
                return parent, hits, 'package_final_receiver'
            return None
        classes.append((parent, ancestor))
        if name == 'java/lang/Object':
            return _final_receiver_default(sources, caller, classes, ref)
        name = getattr(ancestor, 'parent', None)
    return None


def _interface_get_class(sources, selected, caller, raw, op, edge):
    """Mirror the compiler's GetClass operation for an interface Methodref."""
    ref = edge['member']
    loader = caller['origin']['loader']
    host = sources.lookup(loader, caller['Class'])
    require(ref['interface'] and host and host['id'] == caller['ClassID']
            and host['method_ids'].count(caller['UID']) == 1, 'Invalid getClass caller')
    method = raw.methods[host['method_ids'].index(caller['UID'])]
    code = raw.code(method)['bytes']
    pc, cp = edge['PC'], edge['constant']
    require(op['operand']['Interface']['count'] == 1 and 0 < cp <= 65535
            and code[pc:pc+5] == b'\xb9' + cp.to_bytes(2, 'big') + b'\x01\x00',
            'Invalid invokeinterface getClass operands')
    owner = sources.lookup(loader, ref['owner'])
    require(owner and owner['name'] == ref['owner'] and owner['access'] & 0x200
            and not owner['origin'].get('generated'), 'Expected an original getClass interface')
    interface = sources.raw(owner)
    signature = ref['name'], ref['descriptor']
    require(interface.name == owner['name'] and interface.access == owner['access']
            and interface.parent == 'java/lang/Object'
            and all((m['name'], m['descriptor']) != signature for m in interface.methods),
            'Interface cannot replace Object.getClass')
    root = sources.lookup(owner['origin']['loader'], interface.parent)
    require(root and root['name'] == interface.parent and root['origin']['loader'] == 'bootstrap'
            and not root['access'] & 0x200, 'Expected bootstrap Object')
    slots = [i for i, m in enumerate(sources.raw(root).methods) if (m['name'], m['descriptor']) == signature]
    require(len(slots) == 1, 'Missing or ambiguous Object.getClass')
    target, _, body = _method(sources, root, slots[0], selected)
    require(body is None and target['access'] & 0x51f == 0x111, 'Expected public final native Object.getClass')
    return dict(edge, kind='object-get-class', symbolic_owner=owner['id'], defining_class=root['id'],
                target=target['UID'])


def _private_interface(sources, selected, caller, raw, op, edge):
    """An interface can call its own private instance methods with invokeinterface."""
    ref = edge['member']
    if ref['owner'] != caller['Class'] or not raw.access & 0x200:
        return None
    slots = [i for i, m in enumerate(raw.methods)
             if (m['name'], m['descriptor']) == (ref['name'], ref['descriptor'])]
    require(len(slots) <= 1, 'Ambiguous interface declaration')
    if not slots or not raw.methods[slots[0]]['access'] & 2:
        return None
    cls = sources.lookup(caller['origin']['loader'], ref['owner'])
    require(cls and cls['id'] == caller['ClassID'] and cls['name'] == raw.name == ref['owner']
            and cls['access'] == raw.access and cls['origin'] == caller['origin']
            and cls['method_ids'].count(caller['UID']) == 1 and ref.get('interface') is True,
            'Wrong private interface caller')
    item, _, body = _method(sources, cls, slots[0], selected)
    require(body and item['access'] & 0x53f == 2 and not item['name'].startswith('<')
            and (item['name'], item['descriptor']) == (ref['name'], ref['descriptor']),
            'Expected private interface instance Code')
    method = raw.methods[cls['method_ids'].index(caller['UID'])]
    code = raw.code(method)['bytes']
    pc, cp = op['pc'], edge['constant']
    args = IR.descriptor(ref['descriptor'])['parameters']
    count = 1 + sum(2 if arg in ('Long', 'Double') else 1 for arg in args)
    require(0 < cp <= 65535 and 0 <= pc and op['next'] == pc + 5 and count <= 255
            and op['operand']['Interface']['count'] == count
            and code[pc:pc + 5] == b'\xb9' + cp.to_bytes(2, 'big') + bytes((count, 0)),
            'Invalid private invokeinterface operands')
    selected_target = item['already_selected_Code']
    return (dict(edge, private_interface=True, defining_class=cls['id'], target=item['UID'],
                 kind='selected' if selected_target else 'original-code'),
            None if selected_target else (cls, slots[0]))


def _inherited_special(sources, caller, raw, owner, ref):
    """Resolve super.m() when the named direct superclass inherits m."""
    if (ref.get('interface') is not False or ref['name'].startswith('<')
            or raw.access & 0x220 != 0x20 or getattr(raw, 'parent', None) != ref['owner']
            or raw.name == ref['owner'] or owner['name'] != ref['owner']):
        return None
    # Keep the symbolic owner separate from the declaring class. Every parent
    # is looked up using its child's defining loader, including intermediate ones.
    package = caller['origin']['loader'], raw.name.rpartition('/')[0]
    seen = {caller.get('ClassID', caller.get('id'))}
    chain = []
    current = owner
    while current:
        if (current['id'] in seen or current['origin'].get('generated')
                or current['access'] & 0x211 != 1):
            return None
        seen.add(current['id'])
        chain.append(current['id'])
        source = sources.raw(current)
        require(source.name == current['name'] and source.access == current['access']
                and len(source.methods) == len(current['method_ids']), 'Superclass inventory mismatch')
        slots = [i for i, method in enumerate(source.methods)
                 if (method['name'], method['descriptor']) == (ref['name'], ref['descriptor'])]
        require(len(slots) <= 1, 'Multiple matching superclass declarations')
        loader = current['origin']['loader']
        if slots:
            # Never search past a shadowing declaration. A protected method is
            # admitted here only within the caller's runtime package.
            flags = source.methods[slots[0]]['access'] & 0x52f
            if len(chain) > 1 and (flags == 1 or flags == 4 and
                                  (loader, source.name.rpartition('/')[0]) == package):
                return current, slots, chain
            return None
        name = getattr(source, 'parent', None)
        if not name:
            return None
        current = sources.lookup(loader, name)
        if current is None or current['name'] != name:
            return None
    return None


def _direct_superinterface(sources, caller, raw, owner, ref, method):
    """An InterfaceMethodref can select a default declared by a direct parent."""
    if (ref.get('interface') is not True or ref['name'].startswith('<')
            or owner['access'] & 0x601 != 0x601 or method['access'] & 0x53f != 1
            or owner['name'] != ref['owner'] or owner['name'] == raw.name
            or owner['name'] not in getattr(raw, 'interfaces', ())):
        return False
    # The source reader supplies the owners from the original constant pool.
    # Confirm that the lookup class declares the same *direct* parent list.
    host = sources.lookup(caller['origin']['loader'], raw.name)
    require(host and host['id'] == caller.get('ClassID', caller.get('id'))
            and host['name'] == raw.name and host['origin'] == caller['origin']
            and host['access'] == raw.access and host['id'] != owner['id']
            and host.get('interfaces') == raw.interfaces and raw.interfaces.count(owner['name']) == 1,
            'Different direct superinterface inventory')
    return True


def inherited_static(sources, caller, symbolic, member):
    """Find the first accessible static declaration, using the defining loader at every step."""
    if (member.get('interface') is not False or member['name'].startswith('<')
            or caller['origin'].get('generated') or caller['origin'].get('transformed')):
        return None
    package = caller['origin']['loader'], caller['name'].rpartition('/')[0]
    local, visited = True, set()
    owner, expected = symbolic, member['owner']
    while owner is not None:
        origin = owner['origin']
        if (owner['id'] in visited or origin.get('generated') or origin.get('transformed')
                or owner['name'] != expected or owner['access'] & 0x200):
            return None
        local &= package == (origin['loader'], expected.rpartition('/')[0])
        if not local and not owner['access'] & 1:
            return None
        raw = sources.raw(owner)
        require(raw.name == expected and raw.access == owner['access']
                and len(raw.methods) == len(owner['method_ids']), 'Different static owner inventory')
        slots = [i for i, m in enumerate(raw.methods) if (m['name'], m['descriptor']) ==
                 (member['name'], member['descriptor'])]
        if slots:
            require(len(slots) == 1, 'Repeated static declaration')
            flags = raw.methods[slots[0]]['access']
            # Crossing a package boundary is safe for protected statics only
            # when the symbolic type is the caller itself, a proven subclass.
            access = flags & 0xf
            if (visited and not flags & 0x500 and (access == 9 or (access == 8 and local)
                    or (access == 12 and (local or symbolic['id'] == caller['id'])))):
                return owner, slots
            return None
        visited.add(owner['id'])
        expected = getattr(raw, 'parent', None)
        if not expected:
            break
        owner = sources.lookup(origin['loader'], expected)
    return None


def _polymorphic_native(sources, selected, cls, edge):
    """A signature-polymorphic call uses the call site's descriptor, not a virtual slot."""
    ref, origin = edge['member'], cls['origin']
    if (edge['opcode'] != 182 or ref.get('interface') is not False
            or ref['owner'] not in ('java/lang/invoke/MethodHandle', 'java/lang/invoke/VarHandle')
            or cls['name'] != ref['owner'] or origin['loader'] != 'bootstrap'
            or origin.get('source_id') != 'jdk:java.base' or origin.get('transformed')):
        return None
    slots = [i for i, m in enumerate(sources.raw(cls).methods)
             if m['name'] == ref['name'] and m['access'] & 0x180 == 0x180]
    if not slots:
        return None
    require(len(slots) == 1 and cls['access'] & 0x201 == 1, 'Ambiguous polymorphic declaration')
    item, _, body = _method(sources, cls, slots[0], selected)
    require(body is None and item['access'] & 0x5bf == 0x191 and not item['already_selected_Code']
            and item['descriptor'].startswith('([Ljava/lang/Object;)')
            and ref['name'] not in ('<init>', '<clinit>'),
            'Expected a public final native varargs declaration')
    # Keep the compiler's external symbol. No implementation or adapter is
    # implied by discovering the declaration.
    return dict(edge, kind='signature-polymorphic-native', target=item['UID'], defining_class=cls['id'],
                declaration_descriptor=item['descriptor'])


def _resolve(sources, selected, caller, raw, op):
    opcode = op['opcode']
    edge = dict(PC=op['pc'], opcode=opcode)
    if opcode == 186:
        return dict(edge, kind='invokedynamic', operand=op['operand']), None
    index = op['operand']['Interface']['constant'] if opcode == 185 else op['operand']['Constant']
    ref = raw.member(index)
    edge.update(constant=index, member=ref)
    if opcode == 185:
        if (ref['name'], ref['descriptor']) == ('getClass', '()Ljava/lang/Class;'):
            return _interface_get_class(sources, selected, caller, raw, op, edge), None
        direct = _private_interface(sources, selected, caller, raw, op, edge)
        if direct is not None:
            return direct
        return dict(edge, kind='interface-dispatch'), None
    if ref['owner'].startswith('['):
        clone = _array_clone(sources, caller, edge)
        return (clone or dict(edge, kind='unresolved-owner')), None
    cls = sources.lookup(caller['origin']['loader'], ref['owner'])
    if cls is None or cls['origin'].get('generated'):
        return dict(edge, kind='unresolved-owner'), None
    native = _polymorphic_native(sources, selected, cls, edge)
    if native is not None:
        return native, None
    methods = sources.raw(cls).methods
    slots = [i for i, m in enumerate(methods)
             if (m['name'], m['descriptor']) == (ref['name'], ref['descriptor'])]
    require(len(slots) <= 1, 'Multiple matching method declarations')
    if not slots and opcode == 182:
        inherited = _final_receiver_parent(sources, caller, raw, cls, ref)
        if inherited:
            parent, slots, reason = inherited
            edge[reason] = cls['id']
            if parent['access'] & 0x200:
                edge['default_interface'] = parent['id']
            cls = parent
    if not slots and opcode == 184:
        owner = dict(id=caller['ClassID'], name=caller['Class'], origin=caller['origin'])
        inherited = inherited_static(sources, owner, cls, ref)
        if inherited:
            cls, slots = inherited
    if not slots and opcode == 183:
        inherited = _inherited_special(sources, caller, raw, cls, ref)
        if inherited:
            cls, slots, chain = inherited
            edge.update(direct_superclass=chain[0], superclass_chain=chain)
    if not slots:
        return dict(edge, kind='inherited-or-special-resolution'), None
    item, _, code = _method(sources, cls, slots[0], selected)
    edge.update(target=item['UID'], defining_class=item['ClassID'])
    flags = item['access']
    if bool(flags & 8) != (opcode == 184):
        return dict(edge, kind='incompatible-invocation'), None
    if opcode == 182 and 'final_receiver' not in edge and not (flags & (2 | 16) or cls['access'] & 16):
        return dict(edge, kind='virtual-dispatch'), None
    if opcode == 183 and 'superclass_chain' not in edge and item['name'] != '<init>' and not flags & 2:
        # JVMS 6.5 invokespecial. When the direct superclass itself declares
        # the referenced instance method, lookup starts and ends there.
        # Other special calls still need a separate resolution decision.
        same_package = (caller['origin']['loader'] == cls['origin']['loader']
                        and raw.name.rpartition('/')[0] == cls['name'].rpartition('/')[0])
        if _direct_superinterface(sources, caller, raw, cls, ref, item):
            edge['direct_superinterface'] = cls['id']
        elif (raw.access & 0x20 and not (raw.access | cls['access']) & 0x200
              and ref.get('interface') is False and raw.parent == cls['name'] != raw.name
              and (flags & 5 or same_package)):
            edge['direct_superclass'] = cls['id']
        else:
            return dict(edge, kind='special-resolution'), None
    if code is None:
        return dict(edge, kind='native' if flags & 0x100 else 'abstract'), None
    if item['already_selected_Code']:
        return dict(edge, kind='selected'), None
    return dict(edge, kind='original-code'), (cls, slots[0])


def discover(sources, selection, stop, *, max_methods=None):
    """Traverse direct dependencies once per UID and preserve all original call sites."""
    require(max_methods is None or type(max_methods) is int and max_methods > 0,
            'Positive batch size required')
    require(stop.get('verified') is True and stop.get('next_is_original_Java_Code_gap') is True,
            'Verified original Java stop required')
    target = stop['target']
    uid = target['UID']
    require(type(uid) is int and uid >= 0 and stop['diagnostic']['canonical_symbol'] == 'boom_m' + str(uid),
            'Diagnostic entry and original target differ')
    return discover_roots(sources, selection, [target], max_methods=max_methods)


def enum_switch_initializer(sources, selection, target, ordinals):
    """Match a synthetic switch table and its writer from the original class files."""
    selected = selection['selected_methods']
    owner = sources.classes[target['ClassID']]
    item, reader, code = _method(sources, owner, owner['method_ids'].index(target['UID']), selected)
    require(item == target and code, 'Changed switch reader')
    ops = list(IR.stream(code['bytes']))
    # getstatic int[], aload, invokevirtual ordinal, iaload, tableswitch/lookupswitch.
    if (len(ops) < 5 or ops[0]['opcode'] != 178 or ops[1]['opcode'] not in (25, 42, 43, 44, 45)
            or [op['opcode'] for op in ops[2:4]] != [182, 46] or ops[4]['opcode'] not in (170, 171)):
        return None
    edge = next((c for c in ordinals if c['PC'] == ops[2]['pc']), None)
    field = reader.member(ops[0]['operand']['Constant'])
    if (not edge or edge['caller'] != target['UID'] or field['descriptor'] != '[I'
            or reader.member(ops[2]['operand']['Constant']) != edge['member']):
        return None
    loader = owner['origin']['loader']
    helper = sources.lookup(loader, field['owner'])
    enum = sources.lookup(loader, edge['member']['owner'])
    if (not helper or helper['origin']['loader'] != loader or helper['origin'].get('generated')
            or not helper['access'] & 0x1000 or not enum or not enum['access'] & 0x4000
            or any(r['class_id'] == helper['id'] for r in selection['selected_classes'])
            or f"boom_batch_initialize_{helper['id']}" not in selection['unprovided_diagnostic_symbols']):
        return None
    raw = sources.raw(helper)
    if len(raw.fields) != 1 or len(raw.methods) != 1:
        return None
    declared = raw.fields[0]
    if (declared['name'] != field['name'] or declared['descriptor'] != '[I'
            or declared['access'] & 0x1018 != 0x1018 or declared['constant_value'] is not None):
        return None
    init, _, body = _method(sources, helper, 0, selected)
    if (init['already_selected_Code'] or init['name'] != '<clinit>' or init['descriptor'] != '()V'
            or not init['access'] & 8 or not body):
        return None
    start = list(IR.stream(body['bytes']))[:4]
    if ([op['opcode'] for op in start] != [184, 190, 188, 179]
            or body['bytes'][start[2]['pc'] + 1] != 10
            or raw.member(start[3]['operand']['Constant']) != field):
        return None
    values = raw.member(start[0]['operand']['Constant'])
    if values != dict(owner=enum['name'], name='values', descriptor=f"()[L{enum['name']};", interface=False):
        return None
    return init, dict(class_id=helper['id'], field_index=0, field=field, enum_id=enum['id'],
                      reader=target['UID'], read_PC=ops[0]['pc'], write_PC=start[3]['pc'])


def dependency_instructions(caller, code, replay=None):
    """Keep the ordinary walk complete unless a prefetch has checked the emitted control flow."""
    ops = IR.stream(code['bytes'])
    return ops if replay is None else replay.instructions(caller, ops)


def discover_roots(sources, selection, targets, *, max_methods=None, replay=None):
    """Validate all original roots before walking shared dependencies in breadth-first order."""
    require(max_methods is None or type(max_methods) is int and max_methods > 0,
            'Positive batch size required')
    selected = selection['selected_methods']
    queue, seen = deque(), {}
    for target in targets:
        uid = target['UID']
        require(type(uid) is int and uid >= 0 and uid not in seen, 'Distinct original method IDs required')
        cls = sources.lookup(target['origin']['loader'], target['Class'])
        require(cls is not None and cls['id'] == target['ClassID'] and cls['method_ids'].count(uid) == 1,
                'Original root owner or method differs')
        start = cls['method_ids'].index(uid)
        root, _, body = _method(sources, cls, start, selected)
        require(root == target and body is not None and not root['already_selected_Code'],
                'Unselected original root identity required')
        queue.append((cls, start))
        seen[uid] = (cls['id'], start)
    require(queue, 'At least one original method required')
    roots = []
    calls = []
    while queue and (max_methods is None or len(roots) < max_methods):
        owner, slot = queue.popleft()
        item, raw, code = _method(sources, owner, slot, selected)
        roots.append(dict(item, loader=item['origin']['loader'], owner=item['Class']))
        for op in dependency_instructions(item, code, replay):
            if op['opcode'] not in (182, 183, 184, 185, 186):
                continue
            edge, next_method = _resolve(sources, selected, item, raw, op)
            calls.append(dict(edge, caller=item['UID']))
            if next_method is not None:
                dest, index = next_method
                ident = (dest['id'], index)
                if edge['target'] in seen:
                    require(seen[edge['target']] == ident, 'Ambiguous original method UID')
                else:
                    seen[edge['target']] = ident
                    queue.append(next_method)
    return dict(verified=True, original_method_roots=roots, calls=calls,
                deferred_UIDs=[owner['method_ids'][slot] for owner, slot in queue],
                source_only=True, compiled=False, linked=False, executed=False, full_game_ready=False)
