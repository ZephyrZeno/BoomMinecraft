"""Independently bind selective compiler output to original Class/Code/PCs.

The caller pins the compiler, request, nominal catalog and assembly artifacts.
This reader does not run a compiler, qualify a classpath negative, provide an
unresolved bridge, install methods or certify runtime execution.
"""
import hashlib
import importlib.util
from pathlib import Path
import re


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


RAW = load('original_method_replay_Class_reader', Path(__file__).with_name('verify-translation-ir.py'))


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def constant_index(ins):
    operand = ins['operand']
    if ins['opcode'] == 185 and isinstance(operand, dict) and 'Interface' in operand:
        return operand['Interface']['constant']
    return operand.get('Constant') if isinstance(operand, dict) else None


def dependency_path(binding, caller, classes, read_class=None):
    """Recompute a single unresolved parent edge from the original class graph.

    Class IDs in the compiler report are a claim, never a source for lookup.
    The locked built-in loaders are the only supported lookup domain. Reject
    shadowed names instead of guessing a module or a loader.
    """
    path = binding.get('resolution_path')
    if 178 <= binding['opcode'] <= 185:
        root = binding.get('resolution_owner')
    else:
        require(binding['opcode'] in (18, 19, 187, 189, 192, 193) and 'resolution_owner' not in binding,
                'Expected a class or member operand')
        root = binding['descriptor']
    require(isinstance(root, str) and root
            and isinstance(path, list) and 0 < len(path) <= 128
            and all(type(i) is int and i in classes for i in path)
            and len(set(path)) == len(path) and root != binding['protocol'],
            'Invalid missing-supertype path')
    names = {}
    for cls in classes.values():
        names.setdefault(cls['name'], []).append(cls)
    order = ('bootstrap', 'platform', 'vanilla-application')
    visiting, complete = set(), {}

    def walk(name, loader, edge, depth):
        require(loader in order and isinstance(name, str) and all(name.split('/'))
                and not any(x in name for x in '.;[\0'), 'Invalid nominal dependency')
        found = names.get(name, [])
        if not found:
            return [], name
        require(len(found) == 1 and depth < 128, 'Ambiguous loader or excessive hierarchy')
        cls, = found
        origin, access, cid = cls['origin'], cls['access'], cls['id']
        defining = origin['loader']
        require(defining in order[:order.index(loader) + 1] and not origin.get('generated')
                and not cls.get('diagnostic') and not access & 0x8000 and access & 0x410 != 0x410
                and (edge != 'class' or not access & 0x210)
                and (edge != 'interface' or access & 0x200)
                and cid not in visiting, 'Invalid original dependency or hierarchy cycle')
        if cid in complete:
            return complete[cid]
        if read_class is not None:
            blob = read_class(cls)
            require(sha(blob) == origin['sha256'] and int.from_bytes(blob[6:8], 'big') == origin['java_class_major'],
                    'Original dependency class changed')
            raw = RAW.Source(blob)
            require(raw.name == name and raw.access == access and raw.parent == (cls['superclass'] or '')
                    and raw.interfaces == cls['interfaces'], 'Original supertype declarations differ')
        visiting.add(cid)
        parent, interfaces = cls['superclass'], cls['interfaces']
        if name == 'java/lang/Object':
            require(defining == 'bootstrap' and not parent and not interfaces and not access & 0x200,
                    'Invalid root Object')
            result = None
        else:
            require(parent and len(set(interfaces)) == len(interfaces) and parent not in interfaces
                    and (not access & 0x200 or (access & 0x400 and parent == 'java/lang/Object')),
                    'Invalid superclass or repeated interface')
            failures = []
            for index, target in enumerate([parent, *interfaces]):
                cause = walk(target, defining, 'interface' if index else 'class', depth + 1)
                if cause is not None:
                    failures.append(cause)
            require(len(failures) <= 1, 'Multiple unresolved supertypes')
            result = ([cid, *failures[0][0]], failures[0][1]) if failures else None
        visiting.remove(cid)
        complete[cid] = result
        return result

    require(walk(root, caller['origin']['loader'], None, 0) == (path, binding['protocol']),
            'Unresolved supertype or original path differs')
    return [dict(class_id=cid, internal_name=classes[cid]['name'],
                 defining_loader=classes[cid]['origin']['loader'],
                 class_sha256=classes[cid]['origin']['sha256']) for cid in path]


def qualify(report, requests, classes, read_class, read_assembly):
    """Check every requested result, including failed and un-emitted methods.

    Callbacks read pinned original bytes and pinned assembly, not text copied
    from a receipt. A failed result remains explicit and contributes no Code.
    """
    require(report.get('schema') == 1 and report.get('mode') == 'original_method_replay_unlinked'
            and report.get('locked_original_inputs_rechecked') is True
            and report.get('nominal_ids_preserved') is True
            and report.get('runtime_admission_complete') is False
            and report.get('full_game_ready') is False, 'Unlinked original replay protocol required')
    require(1 <= len(requests) <= 4096 and report['requests'] == len(requests), 'Request coverage differs')
    by_id = {row['id']: row for row in classes}
    require(len(by_id) == len(classes) == report['nominal_classes']
            and sorted(by_id) == list(range(len(classes))), 'Complete dense original Class catalog required')
    all_ids = [mid for row in classes for mid in row['method_ids']]
    require(len(all_ids) == len(set(all_ids)) == report['nominal_methods']
            and sorted(all_ids) == list(range(len(all_ids))), 'Complete original method ownership required')
    wanted = {row['method_id']: row for row in requests}
    results = {row['method']['id']: row for row in report['methods']}
    require(len(wanted) == len(requests) and len(results) == len(report['methods'])
            and set(wanted) == set(results), 'Duplicate or missing original method result')
    cache, methods, missing_sites, failed = {}, [], [], []
    for uid, request in sorted(wanted.items()):
        cid = request['class_id']
        require(cid in by_id, 'Original owner absent')
        cls = by_id[cid]
        require(uid in cls['method_ids'], 'Method owner or global identity differs')
        if cid not in cache:
            blob = read_class(cls)
            require(len(blob) >= 8 and sha(blob) == cls['origin']['sha256']
                    and int.from_bytes(blob[6:8], 'big') == cls['origin']['java_class_major'],
                    'Original Class bytes or version differ')
            raw = RAW.Source(blob)
            require(raw.name == cls['name'] and raw.access == cls['access']
                    and raw.parent == (cls['superclass'] or '') and raw.interfaces == cls['interfaces']
                    and len(raw.methods) == len(cls['method_ids']), 'Original Class declarations differ')
            cache[cid] = raw
        raw = cache[cid]
        index = cls['method_ids'].index(uid)
        original = raw.methods[index]
        code = raw.code(original)
        require(code is not None and original['access'] & 0x500 == 0, 'Original Java Code required')
        code_sha = sha(code['bytes'])
        require(request['class_sha256'] == cls['origin']['sha256']
                and (request['name'], request['descriptor'], request['code_sha256']) ==
                (original['name'], original['descriptor'], code_sha), 'Requested original declaration/Code differs')
        row = results[uid]
        method = row['method']
        require((row['class_id'], row['class_sha256'], row['original_method_index'], row['original_code_bytes']) ==
                (cid, cls['origin']['sha256'], index, len(code['bytes']))
                and (method['name'], method['descriptor'], method['code_sha256']) ==
                (original['name'], original['descriptor'], code_sha), 'Compiler result identity differs')
        if method['assembly_emitted'] is False:
            require(row['assembly'] is None and isinstance(method['diagnostic'], str)
                    and method['diagnostic'], 'Un-emitted method must retain its failure')
            failed.append(dict(UID=uid, diagnostic=method['diagnostic']))
            continue
        require(method['assembly_emitted'] is True and method['operand_verified'] is True
                and method['stage'] == 'assembly_emitted_unlinked' and method['diagnostic'] is None,
                'Emitted method stage differs')
        text = read_assembly(row['assembly'])
        require(isinstance(text, str), 'Assembly text required')
        procs = re.findall(r'(?m)^(\w+) PROC\b', text)
        exports = re.findall(r'(?m)^PUBLIC (\w+)\s*$', text)
        expected = {'boom_m' + str(uid), 'boom_m' + str(uid) + '_body'}
        require(len(procs) == len(exports) == 2 and set(procs) == set(exports) == expected,
                'Original entry/body envelope differs')
        instructions = {ins['pc']: ins for ins in RAW.stream(code['bytes'])}
        label_pattern = r'(?m)^boom_m' + str(uid) + r'_body_L(\d+):\s*$'
        labels = list(re.finditer(label_pattern, text))
        require(labels and len({int(m[1]) for m in labels}) == len(labels)
                and all(int(m[1]) in instructions for m in labels), 'Assembly bytecode PC differs')
        require(all(ref['pc'] in instructions for ref in method['references']), 'Reference map PC differs')
        bindings, dependencies = {}, {}
        for binding in method['bindings']:
            if binding['kind'] != 'missing_class_resolution':
                continue
            label = binding['label']
            require(label not in bindings or bindings[label] == binding,
                    'Repeated missing-Class binding has conflicting original facts')
            bindings[label] = binding
        for label, binding in bindings.items():
            require(binding['caller_class'] == cid and binding['caller_method'] == uid
                    and binding['implemented'] is False
                    and label == f"boom_batch_missing_class_{cid}_{binding['constant']}_{binding['opcode']}",
                    'Original missing-Class binding identity differs')
            matches = [ins for ins in instructions.values() if ins['opcode'] == binding['opcode']
                       and constant_index(ins) == binding['constant']]
            require(matches, 'Missing-Class binding has no original instruction')
            if binding['opcode'] in (18, 19, 187, 189, 192, 193):
                # Literals, allocation and casts use a CONSTANT_Class directly.
                name = raw.class_name(binding['constant'])
                require(name and not name.startswith('[') and name == binding['descriptor']
                        and 'resolution_owner' not in binding,
                        'Missing class differs from original class constant')
                if 'resolution_path' in binding:
                    dependencies[label] = dependency_path(binding, cls, by_id, read_class)
                else:
                    require(name == binding['protocol'] and not any(row['name'] == name for row in classes),
                            'Direct missing class is present or differs from the class constant')
            else:
                op = binding['opcode']
                tag = raw.cp[binding['constant']][0]
                require(178 <= op <= 185 and (tag == 9 if op <= 181 else
                        tag == 10 if op == 182 else tag == 11 if op == 185 else tag in (10, 11)),
                        'Expected original field or method reference')
                member = raw.member(binding['constant'])
                require(member['descriptor'] == binding['descriptor'],
                        'Missing-Class target differs from original constant pool')
                if 'resolution_path' in binding:
                    require(member['owner'] == binding.get('resolution_owner'),
                            'Definition path must start at the original member owner')
                    dependencies[label] = dependency_path(binding, cls, by_id, read_class)
                else:
                    require('resolution_owner' not in binding and member['owner'] == binding['protocol']
                            and not any(row['name'] == member['owner'] for row in classes),
                            'Missing member owner differs from the original class inventory')
        calls = list(re.finditer(r'(?m)^\s*call (boom_batch_missing_class_\d+_\d+_\d+)\s*$', text))
        for call in calls:
            label = call[1]
            require(label in bindings and re.search(r'(?m)^EXTERN ' + re.escape(label) + r':PROC\s*$', text),
                    'Emitted missing-Class call lacks its original external contract')
            prior = [m for m in labels if m.start() < call.start()]
            require(prior, 'Missing-Class call has no original PC')
            position = prior[-1]
            pc = int(position[1])
            binding = bindings[label]
            require(instructions[pc]['opcode'] == binding['opcode']
                    and constant_index(instructions[pc]) == binding['constant'],
                    'Emitted missing-Class call moved away from its original instruction')
            block = text[position.end():call.start()]
            require(re.search(r'\bmov DWORD PTR \[rcx\+4\],\s*' + str(pc) + r'\s*$', block, re.M)
                    and re.search(r'\bmov DWORD PTR \[rcx\+8\],\s*' + str(uid) + r'\s*$', block, re.M),
                    'Resolution failure lost the original Context PC/UID')
            missing_sites.append(dict(UID=uid, Class=cid, PC=pc, label=label, binding=binding,
                                      negative_proof_qualified=False))
            if label in dependencies:
                missing_sites[-1]['definition_path'] = dependencies[label]
        methods.append(dict(UID=uid, Class=cid, declared_slot=index, access=original['access'],
                            name=original['name'], descriptor=original['descriptor'],
                            Class_SHA256=cls['origin']['sha256'], Code_SHA256=code_sha,
                            Code_hex=code['bytes'].hex(), max_stack=code['max_stack'], max_locals=code['max_locals'],
                            original_handlers=code['handlers'], emitted_PCs=[int(m[1]) for m in labels],
                            assembly_SHA256=sha(text.encode('utf8')), bindings=method['bindings'],
                            deferred_types=method.get('deferred_types', []), reference_maps=method['references']))
    require(report['assembly_emitted'] == len(methods) and report['failed_methods'] == len(failed),
            'Compiler result counts differ')
    return dict(verified=True, Source_only=True, original_methods=methods, failed_methods=failed,
                missing_class_call_sites=missing_sites, nominal_ids_unchanged=True,
                complete_classpath_negative_proven=False, unresolved_bridges_implemented=False,
                method_machine_admitted=False, actual_graph_installed=False, full_game_ready=False)
