"""Batch-select an original-JAR class family and prepare compatible AOT data.

Only Source and ignored artifacts are produced. Existing executable sources,
Java IDs, namespace, core coverage and initial definition state are preserved.
"""
import argparse
import copy
from contextlib import ExitStack
import difflib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import re
import struct
import sys
import zipfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
OLD_ARCHIVE = ROOT / '.boom/class-shared-archive-v717-a/source-a/verification.json'


def need(value, message):
    if not value:
        raise ValueError(message)


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def table_rows(text, label, width, wanted):
    selected, active, index, current = {}, False, 0, []
    for line in io.StringIO(text):
        if not active:
            active = line == label + '\n'
            continue
        cid, part = divmod(index, width)
        if cid > max(wanted):
            break
        if cid in wanted:
            current.append(line)
            if part == width - 1:
                selected[cid], current = ''.join(current), []
        index += 1
    need(set(selected) == wanted, 'Every selected actual row is present: ' + label)
    return selected


def dwords(text, label, end):
    need(text.count(label + '\n') == 1, 'Unique original DWORD directory')
    body = text.split(label + '\n', 1)[1].split(end + '\n', 1)[0]
    return [int(number) for match in re.finditer(r'^ DWORD ([0-9]+(?:,[0-9]+)*)$', body, re.M)
            for number in match[1].split(',')]


def select_family(classes, base_cid, bootstrap_cid, type_rows, lookup, *, all_in_origin=False,
                  eligibility=None, bootstrap_interfaces=None, retained_classes=None):
    """No queried-name seed. Select inheritance descendants in the base origin."""
    base = classes[base_cid]
    need(base['origin']['loader'] == 'vanilla-application' and not base['origin'].get('generated'),
         'Original application-JAR family base required')
    source_id = base['origin']['source_id']
    retained_classes = set(retained_classes or ())
    candidates, excluded, closures = [], [], {}

    def closure(cid, active=None):
        active = set() if active is None else active
        need(cid not in active, 'Cyclic original class hierarchy')
        row = classes[cid]
        origin = row['origin']
        need(not row.get('parse_error') and not origin.get('generated'), 'unprovided generated/invalid original Class')
        nameid, loader, flags, reserved = struct.unpack_from('<4I', type_rows, cid * 16)
        need(flags == 1 and reserved == 0 and nameid != 0xffffffff, 'unprovided non-named/hidden/excluded type')
        if cid == bootstrap_cid:
            need(origin['loader'] == 'bootstrap' and loader == 0 and not row['superclass']
                 and not row['interfaces'], 'Only separately qualified bootstrap Object root is admitted')
        elif bootstrap_interfaces is not None and cid in bootstrap_interfaces:
            need(origin['loader'] == 'bootstrap' and origin['source_id'] == 'jdk:java.base'
                 and loader == 0, 'Only separately qualified original java.base interfaces')
        else:
            need((origin['source_id'] == source_id or cid in retained_classes) and origin['loader'] == 'vanilla-application'
                 and loader == 2, 'unprovided dependency domain/origin: ' + str(cid))
            if eligibility is not None and cid not in retained_classes:
                need(cid in eligibility and eligibility[cid] is None, 'unprovided Code/source qualification: ' + str(cid)
                     + ': ' + str(eligibility.get(cid, 'missing Class eligibility')))
        result = {cid}
        for name in ([row['superclass']] if row['superclass'] else []) + row['interfaces']:
            parent = lookup(origin['loader'], name)
            need(parent is not None, 'unprovided unresolved direct dependency: ' + name)
            result.update(closure(parent, active | {cid}))
        return result

    for row in classes.values():
        if row['origin']['source_id'] != source_id or row['origin']['loader'] != base['origin']['loader']:
            continue
        current, seen = row['id'], set()
        while current is not None and current not in seen:
            seen.add(current)
            if all_in_origin or current == base_cid:
                candidates.append(row['id'])
                try:
                    closures[row['id']] = closure(row['id'])
                except ValueError as error:
                    excluded.append(dict(class_id=row['id'], name=row['name'], reason=str(error)))
                break
            current_row = classes[current]
            current = lookup(current_row['origin']['loader'], current_row['superclass']) if current_row['superclass'] else None
    need(base_cid in closures, 'Family base is not Source-admissible')
    selected = set().union(*closures.values()) | retained_classes
    return dict(base_ClassID=base_cid, source_id=source_id, candidates=sorted(candidates),
        admitted_family=sorted(closures), selected_with_direct_hierarchy_closure=sorted(selected),
        retained_ClassIDs=sorted(retained_classes),
        exclusions=excluded, selection=('all individually qualified original classes and complete hierarchy closure in base origin'
            if all_in_origin else 'original superclass relation to base CID in the same original immutable JAR'))


def qualify_origin_code(X, A, P, classes, raw, factory, objects, receipt_ref, *,
                        declaration_supplement=None, structural_supplement=None, namespace=None, epoch=None, origin=None):
    """One SourceV selection scan and one current/old PROC scan per Code unit.

    Qualification is per Class. A missing or changed method excludes that Class
    and subsequently every dependent selected hierarchy, without a fake body.
    """
    api = X.module('original_Source_selection_API', ROOT / 'scripts/normal-protection-domains-assembly.py')
    closure_ref, = [ref for ref in factory['inputs'] if ref['path'].endswith('bipredicate-source-v429-a\\closure.json')]
    verification_ref, = [ref for ref in factory['inputs'] if ref['path'].endswith('bipredicate-source-v429-a\\selection-verification.json')]
    methods, by_class, reasons = {}, {}, {cid: None for cid in raw}
    for cid, data in raw.items():
        source = P.Source(data)
        need(source.name == classes[cid]['name'] and len(source.methods) == len(classes[cid]['method_ids']),
             'Complete original candidate Class/method inventory')
        by_class[cid] = []
        for uid, method in zip(classes[cid]['method_ids'], source.methods):
            code = source.code(method)
            if code is None:
                continue
            by_class[cid].append(uid)
            methods[uid] = dict(class_id=cid, name=method['name'], descriptor=method['descriptor'],
                Code_SHA256=hashlib.sha256(code['bytes']).hexdigest(), Class_SHA256=classes[cid]['origin']['sha256'])
    selected = api.selected_facts(X.pin('finite_original_Source_selection', closure_ref), set(methods), set(raw))
    declarations = {}
    if declaration_supplement is not None:
        supplement = X.module('original_abstract_declaration_API', ROOT / 'scripts/class-declaration-source.py')
        X.pin('original_abstract_declaration_supplement', declaration_supplement)
        proof, declarations = supplement.validate(declaration_supplement, namespace=namespace, epoch=epoch,
            closure=closure_ref, sourcev=verification_ref, origin=origin, classes=classes, raw=raw)
        X.pin('original_abstract_declaration_records', proof['outputs']['selection'])
        for key, ref in proof['inputs'].items():
            X.pin('original_abstract_declaration_input/' + key, ref)
    structures = {}
    if structural_supplement is not None:
        structural = X.module('original_structural_selection_API', ROOT / 'scripts/class-structural-source.py')
        X.pin('original_structural_supplement', structural_supplement)
        structural_proof, structures = structural.validate(structural_supplement, namespace=namespace, epoch=epoch,
            closure=closure_ref, sourcev=verification_ref, origin=origin, classes=classes, raw=raw)
        X.pin('original_structural_records', structural_proof['outputs']['selection'])
        for key, ref in structural_proof['inputs'].items():
            X.pin('original_structural_input/' + key, ref)
    for cid in raw:
        if cid not in selected['classes']:
            # Declaration selection is a separate domain, never forged SourceV
            # membership. Any Code method still requires the original selection
            # below; whole-Class native/abstract checks live in the supplement.
            if cid not in declarations or by_class[cid]:
                reasons[cid] = 'missing original SourceV Class selection ' + str(cid)
    verification = X.read('original_SourceV', verification_ref)
    need(verification['verified'] and verification['closure_manifest_sha256'] == closure_ref['digest']['sha256'], 'Exact SourceV selection epoch')
    parallel = verification['verified_assembly_objects']['parallel_source_proof']
    need(parallel['verified'] and parallel['source_byte_preservation_verified'] and parallel['actual_COFF_verified'], 'Existing original Source/COFF proof')
    receipt = X.read('actual_Code_receipt', receipt_ref)
    owner_by_symbol = {}
    for unit in receipt['units']:
        for name in unit['exports']:
            if re.fullmatch(r'boom_m\d+(?:_body)?', name):
                need(name not in owner_by_symbol, 'Unique actual Source symbol owner')
                owner_by_symbol[name] = unit
    old_units = {Path(unit['assembly']['path']).name: unit for unit in verification['verified_assembly_objects']['units']}
    wanted_units = {}
    for uid, method in methods.items():
        cid = method['class_id']
        fact = selected['methods'].get(uid)
        if cid not in selected['classes'] or fact is None or (
            fact['class_id'], fact['code_sha256'], fact['source_sha256']) != (
            cid, method['Code_SHA256'], method['Class_SHA256']):
            reasons[cid] = 'missing/mismatched original SourceV Java Code UID ' + str(uid)
            continue
        for suffix in ('', '_body'):
            name = 'boom_m' + str(uid) + suffix
            unit = owner_by_symbol.get(name)
            if unit is None or objects.get(str(Path(unit['object']['path']).resolve()).casefold()) != unit['object']:
                reasons[cid] = 'missing current actual Code owner for ' + name
                continue
            key = unit['unit']
            wanted_units.setdefault(key, (unit, set()))[1].add(name)
    owners = {}
    for key, (unit, wanted) in sorted(wanted_units.items()):
        file = X.pin('actual_AOT_Source/' + str(key), unit['assembly'])
        owner = objects[str(Path(unit['object']['path']).resolve()).casefold()]
        X.pin('actual_AOT_COFF/' + str(key), owner)
        old_unit = old_units.get(file.name)
        need(old_unit is not None, 'Actual Code unit has a frozen original Source counterpart')
        old = X.pin('verified_original_AOT_Source/' + str(key), old_unit['assembly'])
        current, expected = A.procedures(file, wanted), A.procedures(old, wanted)
        for name in wanted:
            uid = int(re.fullmatch(r'boom_m(\d+)(?:_body)?', name)[1])
            cid = methods[uid]['class_id']
            if name not in current or name not in expected or current[name] != expected[name]:
                reasons[cid] = 'missing/changed complete original entry/body ' + name
            else:
                owners[name] = dict(Source=X.refs['actual_AOT_Source/' + str(key)], COFF=owner,
                    complete_PROC_SHA256=hashlib.sha256(current[name].encode()).hexdigest())
    for uid, method in methods.items():
        if reasons[method['class_id']] is None:
            for field, suffix in (('entry', ''), ('body', '_body')):
                name = 'boom_m' + str(uid) + suffix
                if name not in owners:
                    reasons[method['class_id']] = 'unprovided original Code ' + name
                    break
                method[field] = owners[name]
    executable_reasons = dict(reasons)
    # Loading only admits the original definition structure. Keep the original
    # Code qualification and every absent entry/body separate and unchanged.
    for cid in structures:
        reasons[cid] = None
    return reasons, methods, verification['source_closure_complete'], executable_reasons


def definition_projection(D, M, book, matcher_rows, blob, originals, type_rows, name_rows,
                          name_units, jcls, members, aliases, types, class_names, parser, bootstrap,
                          bootstrap_interfaces=None):
    """Keep interface reflection parent separate from its VM Object dependency.

    The frozen native validates Row.parent against JCLS and independently
    validates every dependency. No actual metadata is normalized or changed.
    """
    interfaces = {cid for cid, (row, _) in originals.items() if row['access'] & 0x200}
    if not interfaces:
        return D.definition_rows(matcher_book=book, matcher_rows=matcher_rows, matcher_blob=blob,
            originals=originals, type_rows=type_rows, name_rows=name_rows, name_units=name_units,
            jcls=jcls, members=members, aliases=aliases, types=types, class_names=class_names, parser=parser)
    indices = {item['class_id']: index for index, item in enumerate(book['classes'])}
    plain_indices = [index for cid, index in indices.items() if cid not in interfaces]
    plain_classes = [book['classes'][index] for index in plain_indices]
    plain_book = {**book, 'classes': plain_classes, 'row_count': len(plain_classes)}
    plain_rows = b''.join(matcher_rows[index * 40:(index + 1) * 40] for index in plain_indices)
    projected, _, _ = D.definition_rows(matcher_book=plain_book, matcher_rows=plain_rows, matcher_blob=blob,
        originals={cid: value for cid, value in originals.items() if cid not in interfaces},
        type_rows=type_rows, name_rows=name_rows, name_units=name_units, jcls=jcls, members=members,
        aliases=aliases, types=types, class_names=class_names, parser=parser)
    bycid = {row['class_id']: row for row in projected}
    for cid in sorted(interfaces):
        catalogue, raw = originals[cid]
        source, item = parser.Source(raw), book['classes'][indices[cid]]
        index = indices[cid]
        packed = struct.unpack_from('<4I3Q', matcher_rows, index * 40)
        loader = D.LOADERS[catalogue['origin']['loader']]
        need(packed == (cid, loader, len(raw), 1, M.fnv64(raw), item['offset'], 0)
             and blob[item['offset']:item['offset'] + len(raw)] == raw
             and hashlib.sha256(raw).hexdigest() == catalogue['origin']['sha256'] == item['original_sha256'],
             'Exact original interface bytes and matcher index')
        nameid, definer, flags, reserved = struct.unpack_from('<4I', type_rows, cid * 16)
        jr, mr, type_ = jcls[cid], members[cid], types[cid]
        trusted_bootstrap = loader == 0 and bootstrap_interfaces is not None and cid in bootstrap_interfaces
        need((definer, flags, reserved) == (loader, 1, 0) and (loader == 2 or trusted_bootstrap)
             and D.canonical_name(nameid, name_rows, name_units) == source.name == catalogue['name'] == item['name'],
             'Exact current named interface and complete canonical name')
        need(source.access == catalogue['access'] == mr['access'] and source.access & 0x200
             and type_['kind'] == 2 and type_['source_sha256'] == catalogue['origin']['sha256']
             and type_['defining_loader'] == catalogue['origin']['loader']
             and not jr['hidden'] and jr['defining_loader'] == mr['defining_loader'] == loader,
             'Original interface declaration, TYPE and actual loader')
        need(jr['parent'] == 0xffffffff and mr['parent'] == type_['parent_component'] == bootstrap
             and source.parent == class_names[bootstrap] == 'java/lang/Object',
             'Actual JCLS null reflective superclass; original Classfile/TYPE/MHRM Object facts remain distinct')
        direct = mr['direct_interfaces']
        need([class_names[ident] for ident in direct] == source.interfaces and len(set(direct)) == len(direct),
             'Ordered original direct superinterfaces')
        deps = [bootstrap] + direct
        need(len(set(deps)) == len(deps) and all(ident in originals and ident != cid for ident in deps),
             'Interface VM Object-superclass and direct-superinterface acquisition closure')
        for ident in deps:
            n, d, f, z = struct.unpack_from('<4I', type_rows, ident * 16)
            need((f, z) == (1, 0) and d in (0, 1, 2)
                 and D.canonical_name(n, name_rows, name_units) == class_names[ident], 'Exact named interface dependency')
        owner = aliases[cid]
        need(0 <= owner < book['type_capacity'] and aliases[owner] == owner, 'Actual immutable interface PD alias owner')
        boot_policy = bootstrap_interfaces[cid].get('definition_policy', 2) if trusted_bootstrap else 1
        need(not trusted_bootstrap or boot_policy in (2, 3), 'Qualified bootstrap interface loading policy')
        bycid[cid] = dict(class_id=cid, name=source.name, name_id=nameid, defining_loader=loader,
            module=jr['module'], policy=boot_policy, parent=0xffffffff, dependency_first=0, dependency_count=len(deps),
            dependencies=deps, matcher_index=index, PD_alias_owner=owner, runtime_package=mr['runtime_package'],
            original_Class_SHA256=catalogue['origin']['sha256'], original_Class_access=source.access,
            original_interface=True, definition_state_initialized=False,
            bootstrap_dependency_requires_actual_VM_definition=trusted_bootstrap,
            superclass_views=dict(JCLS_reflective_parent=0xffffffff, Classfile_super=bootstrap,
                TYPE_parent=bootstrap, MHRM_parent=bootstrap, VM_Object_acquisition_dependency=bootstrap,
                rule='JVMS21 5.3.5 step3; null Java reflection superclass does not remove Object loading'))
    deps = []
    for index, item in enumerate(book['classes']):
        row = bycid[item['class_id']]
        row['matcher_index'], row['dependency_first'] = index, len(deps)
        deps.extend(row['dependencies'])
    rows = sorted(bycid.values(), key=lambda row: row['class_id'])
    keys = ('class_id', 'name_id', 'defining_loader', 'module', 'policy', 'parent', 'dependency_first',
            'dependency_count', 'matcher_index', 'PD_alias_owner', 'runtime_package')
    packed = b''.join(struct.pack('<12I2Q', *[row[key] for key in keys], 0, 0, 0) for row in rows)
    return rows, packed, struct.pack('<' + str(len(deps)) + 'I', *deps)


def archive_projection(A, D, definition, book, matcher_rows, blob, classes, jar_bytes,
                       parser, type_rows, name_rows, name_units, origin_archives=None):
    if origin_archives is None and not any(row['original_interface'] for row in definition['rows']):
        return A.project_rows(definition, book, matcher_rows, blob, classes, jar_bytes, parser,
            type_rows=type_rows, name_rows=name_rows, name_units=name_units)
    # Definition projection above already checks exact Class/TYPE/JCLS/MHRM,
    # bytes, names and hierarchy. This translation preserves both parent views.
    need(definition['coverage'] == [0, 0, 0] and definition['StatePool_initial_zero']
         and book['Source_epoch'] == definition['Source_epoch'] and not book['original_classes_defined'],
         'Same-generation positive-only data; no seeded definition')
    bycid = {row['class_id']: row for row in definition['rows']}
    indices = {row['class_id']: index for index, row in enumerate(definition['rows'])}
    rows, deps, names, parsed, origins = [], [], bytearray(), {}, set()
    def add(value):
        offset = len(names) // 2
        encoded = value.encode('utf-16-le')
        names.extend(encoded)
        return offset, len(encoded) // 2
    if origin_archives is None:
        source_ids = {classes[row['class_id']]['origin']['source_id'] for row in definition['rows'] if row['defining_loader'] == 2}
        need(len(source_ids) == 1, 'Original single-origin archive profile')
        origin_archives = {source_ids.pop(): dict(index=0, raw=jar_bytes)}
    with ExitStack() as stack:
        jars = {}
        for source_id, archive in origin_archives.items():
            jar = stack.enter_context(zipfile.ZipFile(io.BytesIO(archive['raw'])))
            entries = jar.namelist()
            need(not any(name.upper().startswith('META-INF/') and
                (name.upper().endswith(('.SF', '.RSA', '.DSA', '.EC')) or name.upper().startswith('META-INF/SIG-'))
                for name in entries), 'Exact unsigned original archive profile')
            need(entries.count('META-INF/MANIFEST.MF') == 1, 'One exact Manifest per original JAR')
            manifest = jar.read('META-INF/MANIFEST.MF')
            attrs = A.manifest_attributes(manifest)
            jars[source_id] = jar, entries
        for index, item in enumerate(book['classes']):
            cid = item['class_id']; row = bycid[cid]
            if row['defining_loader'] == 0:
                need(cid == definition['bootstrap_root_ClassID'] and row['policy'] == 0 or row['policy'] in (2, 3),
                     'Only separately Source-qualified bootstrap definitions')
                continue
            need(row['matcher_index'] == index and row['policy'] == 1 and row['defining_loader'] == 2,
                 'Exact original application definition/matcher index')
            original = classes[cid]; entry = original['origin']['jar_entry']
            source_id = original['origin']['source_id']
            need(source_id in jars, 'Every original Class has its own qualified whole-JAR origin')
            jar, entries = jars[source_id]
            data = blob[item['offset']:item['offset'] + item['length']]
            need(entries.count(entry) == 1 and jar.read(entry) == data
                 and hashlib.sha256(data).hexdigest() == original['origin']['sha256'] == row['original_Class_SHA256'],
                 'Every full original archive Class byte remains exact')
            need(not any(re.fullmatch(r'META-INF/versions/(\d+)/' + re.escape(entry), name)
                 and 9 <= int(name.split('/')[2]) <= 21 for name in entries),
                 'A versioned original Class requires a separate exact runtime-image profile')
            source = parser.Source(data)
            need(D.canonical_name(row['name_id'], name_rows, name_units) == source.name == row['name']
                 and struct.unpack_from('<4I', type_rows, cid * 16) == (row['name_id'], 2, 1, 0),
                 'Full current canonical original name/definer')
            origins.add(original['origin']['source_id'])
            noff, nlen = add(source.name.replace('/', '.'))
            package = source.name.rpartition('/')[0]; poff, plen = add(package.replace('/', '.'))
            first = len(deps); deps.extend(row['dependencies'])
            rows.append(dict(loader=2, name_id=row['name_id'], class_id=cid, origin_index=origin_archives[source_id]['index'],
                parent=row['parent'], dependency_first=first, dependency_count=len(row['dependencies']),
                definition_index=indices[cid], name_offset=noff, name_length=nlen, package_offset=poff,
                package_length=plen, byte_offset=item['offset'], byte_length=item['length'], matcher_index=index,
                internal_name=source.name, package=package, original_Class_SHA256=row['original_Class_SHA256'],
                module=row['module'], runtime_package=row['runtime_package']))
            parsed[cid] = source, original
    boot_count = sum(row['defining_loader'] == 0 for row in definition['rows'])
    need(origins == set(origin_archives) and len(rows) + boot_count == len(definition['rows']),
         'Every exact application origin and separately qualified bootstrap definition is preserved')
    rows.sort(key=lambda row: (row['loader'], row['name_id'], row['class_id']))
    need(len({(row['loader'], row['name_id']) for row in rows}) == len(rows), 'Exact unique loader/name directory')
    return rows, deps, bytes(names), manifest, attrs, sorted(origins)[0], parsed


def archive_data_assembly(A, model, names):
    """Append source-qualified Manifest data, without another executable object."""
    text = A.data_assembly(model, names, model.get('Source_symbol_overrides'))
    sources = model.get('embedded_manifest_sources', [])
    if not sources:
        return text
    M = module('family_manifest_data_API', ROOT / 'scripts/class-archive-manifest-source.py')
    pools = []
    for ref in sources:
        proof = M.read(ref)
        manifest_model = M.read(proof['outputs']['model'])
        raw = M.checked(proof['manifest']).read_bytes()
        data = M.checked(proof['outputs']['data_assembly']).read_text()
        need(data == M.data_assembly(manifest_model, raw), 'Complete original Manifest data replay')
        need(data.startswith('OPTION CASEMAP:NONE\n') and data.endswith('END\n'), 'Whole Manifest data TU')
        pools.append(proof['symbols']['pool'])
        text = text.removesuffix('END\n') + '\n' + data.removeprefix('OPTION CASEMAP:NONE\n')
    need(len(set(pools)) == len(pools) and set(pools) == set(model['local_manifest_pools']),
         'Every embedded Manifest pool has exactly one complete data definition')
    return text


def wrap_data_directives(text):
    """Bound MASM numeric DWORD lines without changing their ordered bytes."""
    lines, changes = [], []
    for line in text.splitlines(keepends=True):
        if len(line.rstrip('\n')) <= 480:
            lines.append(line)
            continue
        match = re.fullmatch(r'(?P<prefix>(?:[A-Za-z_]\w* )? ?DWORD )(?P<values>\d+(?:,\d+)*)\n', line)
        need(match is not None, 'Unexpected long data directive; do not silently split syntax')
        values = match['values'].split(',')
        replacement = ''.join((match['prefix'] if index == 0 else ' DWORD ')
            + ','.join(values[index:index + 32]) + '\n' for index in range(0, len(values), 32))
        restored_values = [int(value) for part in replacement.splitlines()
            for value in part.split('DWORD ', 1)[1].split(',')]
        need(restored_values == list(map(int, values)), 'Complete ordered DWORD stream equality')
        changes.append(dict(old=line, new=replacement, DWORD_count=len(values),
            DWORD_stream_SHA256=hashlib.sha256(struct.pack('<' + str(len(values)) + 'I', *restored_values)).hexdigest()))
        lines.append(replacement)
    wrapped = ''.join(lines)
    inverse = wrapped
    for change in reversed(changes):
        need(inverse.count(change['new']) == 1, 'Unique complete data-line replacement')
        inverse = inverse.replace(change['new'], change['old'], 1)
    need(inverse == text and max(map(len, wrapped.splitlines()), default=0) <= 480,
         'Complete data-line inverse and assembler line bound')
    return wrapped, dict(complete_Source_inverse_equal=True, ordered_DWORD_stream_equal=True, changes=changes)


def rewrap_qualified(args):
    """Reuse a completed qualification; only fix the two textual data emitters."""
    A = module('rewrap_archive_API', ROOT / 'scripts/class-shared-archive-source.py')
    D = module('rewrap_definition_API', ROOT / 'scripts/class-define-builtin-source.py')
    X = A.Inputs()
    old = X.read('qualified_Source', args.rewrap_qualified_source)
    need(old['schema'] == 'class_archive_family_Source_v1' and old['verified'] and old['Source_only']
         and old['coverage'] == [0, 0, 0] and old['inputs_before_after_equal'], 'Completed immutable family qualification')
    retained = X.pin('retained_qualified_selector', args.retained_qualified_selector)
    old_selector = old['inputs']['family_Source_API']
    need(A.artifact(retained)['digest'] == old_selector['digest'], 'Exact qualified selector bytes retained')
    relocation = dict(original=old_selector, retained=X.refs['retained_qualified_selector'])
    live = {}
    for key, ref in old['inputs'].items():
        actual = relocation['retained'] if ref == old_selector else ref
        X.pin('qualification_input/' + key, actual)
        live[key] = actual
    current = A.artifact(__file__)
    live.update(family_Source_API=current, retained_qualified_selector=X.refs['retained_qualified_selector'],
                qualified_Source=X.refs['qualified_Source'])
    matcher = X.read('qualified_matcher', old['matcher_Source'])
    definition = X.read('qualified_definition', old['definition_Source'])
    archive = X.read('qualified_archive', old['archive_Source'])
    dm = X.read('definition_model', definition['outputs']['model'])
    am = X.read('archive_model', archive['outputs']['model'])
    book = X.read('matcher_book', matcher['book'])
    rows = X.pin('matcher_rows', book['rows']).read_bytes()
    blob = X.pin('matcher_blob', book['blob']).read_bytes()
    names = X.pin('archive_names', archive['outputs']['names']).read_bytes()
    old_d = X.pin('old_definition_data', definition['outputs']['data_assembly']).read_bytes()
    old_a = X.pin('old_archive_data', archive['outputs']['data_assembly']).read_bytes()
    need(old_d == D.data_assembly(dm, rows, blob, add_class_entry=dm['original_addClass_entry']).encode()
         and old_a == A.data_assembly(am, names).encode(), 'Whole previously qualified data TU replay')
    new_d, dinverse = wrap_data_directives(old_d.decode())
    new_a, ainverse = wrap_data_directives(old_a.decode())
    before, after = retained.read_bytes().splitlines(keepends=True), Path(__file__).read_bytes().splitlines(keepends=True)
    source_changes = [dict(old_start=a0, old_end=a1, new_start=b0, new_end=b1,
        old=b''.join(before[a0:a1]).decode(), new=b''.join(after[b0:b1]).decode())
        for tag, a0, a1, b0, b1 in difflib.SequenceMatcher(None, before, after, autojunk=False).get_opcodes() if tag != 'equal']
    restored = list(after)
    for change in reversed(source_changes):
        restored[change['new_start']:change['new_end']] = change['old'].encode().splitlines(keepends=True)
    need(restored == before, 'Whole selector Source inverse before emitter repair')
    output = args.output.resolve()
    need(output.is_relative_to(ROOT / '.boom') and not output.exists(), 'Fresh ignored emitter recovery output')
    output.mkdir(parents=True)
    for folder in ('matcher-source', 'definition-source', 'archive-source'):
        (output / folder).mkdir()
    dref = A.save(output / 'definition-source/definition-data.asm', new_d)
    aref = A.save(output / 'archive-source/archive-data.asm', new_a)
    inverse = A.save(output / 'data-linewrap-inverse.json', dict(schema='class_archive_data_linewrap_Source_inverse_v1',
        verified=True, Source_only=True, qualified_Source=X.refs['qualified_Source'], Source_input_relocation=relocation,
        emitter_Source=current, definition=dinverse, archive=ainverse, no_data_or_symbol_offset_change=True,
        emitter_Source_inverse=dict(complete_Source_inverse_equal=True, changes=source_changes),
        old_Source_b_and_failed_ML_artifacts_modified=False, ML_LINK_Native_executed=False))
    new_matcher = {**matcher, 'inputs': [relocation['retained'] if ref == old_selector else ref for ref in matcher['inputs']],
        'qualification_Source_relocation': relocation}
    mref = A.save(output / 'matcher-source/verification.json', new_matcher)
    di = {key: (relocation['retained'] if ref == old_selector else ref) for key, ref in definition['inputs'].items()}
    di.update(family_Source_API=current, retained_qualified_selector=relocation['retained'],
              matcher_Source=mref, data_linewrap_inverse=inverse)
    dproof = A.save(output / 'definition-source/verification.json', {**definition,
        'outputs': {**definition['outputs'], 'data_assembly': dref}, 'inputs': di,
        'data_emitter_recovery_only': True, 'qualification_Source_relocation': relocation})
    previous_bridge = X.read('qualified_cohort_bridge', old['Source_cohort_bridge'])
    bridge = A.save(output / 'Source-cohort-bridge.json', {**previous_bridge,
        'old_archive_Source': old['archive_Source'], 'old_definition_Source': old['definition_Source'],
        'new_definition_Source': dproof, 'old_ClassIDs': previous_bridge['new_ClassIDs'],
        'additional_ClassIDs': [], 'qualified_parent_bridge': X.refs['qualified_cohort_bridge'],
        'data_linewrap_inverse': inverse, 'selector_Source_relocation': relocation,
        'mutable_tables': 'Ordered data values, dimensions, alignment and symbols unchanged; only bounded textual DWORD line wrapping',
        'actual_old_machine_inputs_still_equal_claimed': False})
    amref = A.save(output / 'archive-source/model.json', {**am,
        'Manifest_factory_definition_Source_bridge': bridge, 'data_linewrap_inverse': inverse})
    ai = {key: (relocation['retained'] if ref == old_selector else ref) for key, ref in archive['inputs'].items()}
    ai.update(family_Source_API=current, retained_qualified_selector=relocation['retained'],
              definition_Source=dproof, definition_data=dref, data_linewrap_inverse=inverse,
              Source_cohort_bridge=bridge)
    aproof = A.save(output / 'archive-source/verification.json', {**archive,
        'outputs': {**archive['outputs'], 'model': amref, 'data_assembly': aref}, 'inputs': ai,
        'data_emitter_recovery_only': True, 'qualification_Source_relocation': relocation})
    X.unchanged()
    return A.save(output / 'verification.json', {**old, 'matcher_Source': mref, 'definition_Source': dproof,
        'archive_Source': aproof, 'inputs': live, 'qualified_Source_before_emitter_fix': X.refs['qualified_Source'],
        'Source_input_relocation': relocation, 'data_linewrap_inverse': inverse,
        'Source_cohort_bridge': bridge, 'data_emitter_recovery_only': True, 'large_Code_projection_scans_repeated': False,
        'new_Java_IDs': 0, 'state_seeded': False, 'ML_LINK_Native_JVM_Git_executed': False})


def validate(source_ref):
    """Validate this producer's complete bounded data Source, including wrapping."""
    A = module('family_validate_archive', ROOT / 'scripts/class-shared-archive-source.py')
    D = module('family_validate_definition', ROOT / 'scripts/class-define-builtin-source.py')
    X = A.Inputs(); proof = X.read('family_Source', source_ref)
    need(proof['schema'] == 'class_archive_family_Source_v1' and proof['verified'] and proof['Source_only']
         and proof['coverage'] == [0, 0, 0] and not proof['state_seeded'], 'Source-only family cohort')
    for key, ref in proof['inputs'].items():
        X.pin('input/' + key, ref)
    d = X.read('definition_Source', proof['definition_Source'])
    a = X.read('archive_Source', proof['archive_Source'])
    m = X.read('matcher_Source', proof['matcher_Source'])
    book = X.read('matcher_book', m['book'])
    dm = X.read('definition_model', d['outputs']['model'])
    am = X.read('archive_model', a['outputs']['model'])
    rows = X.pin('matcher_rows', book['rows']).read_bytes()
    blob = X.pin('matcher_blob', book['blob']).read_bytes()
    names = X.pin('archive_names', a['outputs']['names']).read_bytes()
    expected_d = wrap_data_directives(D.data_assembly(dm, rows, blob, add_class_entry=dm['original_addClass_entry']))[0].encode()
    expected_a = wrap_data_directives(archive_data_assembly(A, am, names))[0].encode()
    need(X.pin('definition_data', d['outputs']['data_assembly']).read_bytes() == expected_d
         and X.pin('archive_data', a['outputs']['data_assembly']).read_bytes() == expected_a,
         'Whole bounded two-data-TU Source replay')
    selected = {row['class_id'] for row in dm['rows']}
    need(all(set(row['dependencies']) <= selected for row in dm['rows']), 'No excluded dependency can re-enter the selected graph')
    return proof, dm, am


def prepare(args):
    A = module('family_archive_API', ROOT / 'scripts/class-shared-archive-source.py')
    X = A.Inputs()
    X.pin('family_Source_API', __file__)
    X.pin('archive_Source_API', A.__file__)
    old_archive = X.read('old_archive_Source', args.archive_source)
    need(old_archive['verified'] and old_archive['Source_only'] and old_archive['coverage'] == [0, 0, 0], 'Frozen positive-only original archive Source')
    old_archive_model = X.read('old_archive_model', old_archive['outputs']['model'])
    selector_revision = None
    previous_selector = old_archive['inputs'].get('family_Source_API')
    if previous_selector and previous_selector != X.refs['family_Source_API']:
        retained = X.pin('retained_parent_selector_Source', args.retained_parent_selector)
        need(X.refs['retained_parent_selector_Source']['digest'] == previous_selector['digest'], 'Exact old selector bytes are retained before a Source upgrade')
        before, after = retained.read_bytes().splitlines(keepends=True), Path(__file__).read_bytes().splitlines(keepends=True)
        changes = [dict(old_start=a0, old_end=a1, new_start=b0, new_end=b1,
            old=b''.join(before[a0:a1]).decode(), new=b''.join(after[b0:b1]).decode())
            for tag, a0, a1, b0, b1 in difflib.SequenceMatcher(None, before, after, autojunk=False).get_opcodes() if tag != 'equal']
        restored = list(after)
        for change in reversed(changes):
            restored[change['new_start']:change['new_end']] = change['old'].encode().splitlines(keepends=True)
        need(restored == before, 'Complete new-to-old selector Source inverse')
        selector_revision = dict(old_Source=previous_selector, retained_old_Source=X.refs['retained_parent_selector_Source'],
            current_Source=X.refs['family_Source_API'], complete_Source_inverse_equal=True, changes=changes,
            old_outputs_or_machine_inputs_modified=False)
    old_proof = X.read('old_definition_Source', old_archive['inputs']['definition_Source'])
    old_definition = X.read('old_definition_model', old_proof['outputs']['model'])
    old_matcher = X.read('old_matcher_Source', old_proof['inputs']['matcher_Source'])
    old_book = X.read('old_matcher_book', old_proof['inputs']['matcher_book'])
    protocol = X.read('original_Java_protocol', old_proof['inputs']['original_defineClass1_protocol'])
    targets = X.read('old_target_joins', old_proof['inputs']['target_joins'])
    parent = X.read('actual_parent', old_proof['actual_parent'])
    composition = X.read('actual_composition', parent['composition'])
    objects = {str(Path(ref['path']).resolve()).casefold(): ref for ref in composition['actual_linked_objects']}
    summary = X.read('original_source_summary', old_proof['inputs']['original_Source_summary'])
    factory = X.read('PD_factory_model', protocol['Json_factory']['PD_factory_model'])
    namespace = X.read('namespace', old_proof['inputs']['namespace'])
    D = X.module('definition_API', old_proof['inputs']['Source_API'])
    M = X.module('matcher_API', ROOT / 'scripts/class-bytes-match-source.py')
    P = X.module('original_Class_parser', ROOT / 'scripts/verify-translation-ir.py')
    H = X.module('original_hierarchy_API', ROOT / 'scripts/verify-batch-metadata.py')
    with X.pin('original_Class_catalogue', protocol['original_Source_Class_plan']).open(encoding='utf8') as stream:
        classes = {row['id']: row for row in map(json.loads, stream)}
    need(classes.keys() == set(range(len(classes))), 'Complete dense original catalogue')
    lookup, _, parents, omitted = H.source_model(list(classes.values()))
    type_rows = X.pin('current_TypeRows', old_proof['inputs']['registry_table/type_rows']).read_bytes()
    name_rows = X.pin('current_NameRows', old_proof['inputs']['registry_table/name_rows']).read_bytes()
    name_units = X.pin('current_NameUTF16', old_proof['inputs']['registry_table/name_units']).read_bytes()
    source_id = classes[args.base_class]['origin']['source_id']
    multiple_origins = args.original_jar is not None
    old_class_ids = {row['class_id'] for row in old_definition['rows']}
    origin_archives, expanded_origins = None, copy.deepcopy(old_archive_model['origins'])
    if multiple_origins:
        need(args.all_admissible_in_origin and args.structural_supplement is not None
             and args.manifest_source is not None, 'Another original JAR requires complete structural and Manifest qualification')
        need(source_id not in {origin['source_id'] for origin in expanded_origins}, 'New original JAR expansion only')
        structural_proof = X.read('new_origin_structural_Source', args.structural_supplement)
        selected_structure = X.read('new_origin_structural_records', structural_proof['outputs']['selection'])
        binding = selected_structure['original_origin_binding']
        need(binding['source_id'] == source_id
             and Path(binding['original_JAR']['path']).resolve() == args.original_jar.resolve(),
             'New JAR is the exact server-locked structural source, not a loose Class collection')
        X.pin('new_origin_server_lock', binding['original_server_lock'])
        jar_ref = binding['original_JAR']
        domain = binding['source_PD_domain_index']
        group = factory['groups'][domain]
        need(group['domain_index'] == domain and group['loader'] == 'vanilla-application'
             and source_id in group['source_ids']
             and Path(group['code_source']['archive']['path']).resolve() == Path(jar_ref['path']).resolve()
             and all(group['code_source']['archive']['digest'][key] == jar_ref['digest'][key] for key in ('size', 'sha256')),
             'New original JAR retains its existing CodeSource and ProtectionDomain recipe')
        new_manifest = X.read('new_origin_Manifest_Source', args.manifest_source)
        manifest_api = X.module('per_origin_Manifest_Source_API', ROOT / 'scripts/class-archive-manifest-source.py')
        verified_manifest, _ = manifest_api.validate(args.manifest_source)
        need(verified_manifest == new_manifest, 'Per-origin Manifest Source is fully replayed from original inputs')
        manifest_model = X.read('new_origin_Manifest_model', new_manifest['outputs']['model'])
        need(new_manifest['schema'] == 'class_archive_manifest_Source_v1' and new_manifest['verified']
             and new_manifest['Source_only'] and new_manifest['inputs_before_after_equal']
             and new_manifest['Source_epoch'] == old_definition['Source_epoch']
             and new_manifest['source_archive'] == jar_ref and manifest_model['domain_index'] == domain
             and new_manifest['root_cells'] == 0 and new_manifest['root_slot_indices'] == [1, 2, 3],
             'Exact per-origin Manifest, same generation and registered frame roots')
        old_manifest = X.read('Manifest_Source', old_archive['inputs']['Manifest_Source'])
        old_manifest_model = X.read('old_Manifest_model', old_manifest['outputs']['model'])
        for role in ('stream', 'manifest'):
            need(manifest_model['constructors'][role] == old_manifest_model['constructors'][role],
                 'Manifest data reuses the same original Java constructors')
        need(X.pin('new_Manifest_service', new_manifest['outputs']['service_assembly']).read_bytes()
             == X.pin('retained_Manifest_service', old_manifest['outputs']['service_assembly']).read_bytes(),
             'Per-origin data does not replace the original Manifest factory executable')
        for key, ref in new_manifest['inputs'].items():
            X.pin('new_Manifest_input/' + key, ref)
        X.pin('new_Manifest_data', new_manifest['outputs']['data_assembly'])
        manifest_bytes = X.pin('new_Manifest_bytes', new_manifest['manifest']).read_bytes()
        need(new_manifest['manifest']['digest']['size'] == binding['original_Manifest']['size']
             and new_manifest['manifest']['digest']['sha256'] == binding['original_Manifest']['sha256']
             and manifest_bytes.hex() == binding['original_Manifest']['original_bytes_hex'],
             'Manifest factory consumes the complete exact server-locked original JAR Manifest')
        counts = factory['domain_count'], factory['scratch_cells_per_domain'], factory['registered_root_cells']
        need(counts[1] == 16 and counts[2] == counts[0] * 17 and 0 <= domain < counts[0],
             'Existing complete startup PD root bank')
        roots = dict(URL_root=domain * 16 + 2, CodeSource_root=domain * 16 + 4,
            PD_root=counts[0] * 16 + domain, loader_root=domain * 16 + 3)
        need(new_manifest['symbols']['pool'] not in {A.SYMBOLS['manifest_pool']}
             | {origin.get('manifest_pool_symbol') for origin in expanded_origins}, 'Unique per-origin Manifest pool')
        expanded_origins.append(dict(index=len(expanded_origins), loader=2, PD_domain=domain, flags=1, **roots,
            manifest_bytes=new_manifest['manifest']['digest']['size'], source_id=source_id,
            JAR_SHA256=jar_ref['digest']['sha256'], manifest_SHA256=new_manifest['manifest']['digest']['sha256'],
            Source_ID_SHA256=hashlib.sha256(source_id.encode()).hexdigest(),
            manifest_pool_symbol=new_manifest['symbols']['pool'], original_JAR=jar_ref,
            Manifest_Source=X.refs['new_origin_Manifest_Source']))
        origin_archives = {}
        for origin in expanded_origins:
            ref = factory['groups'][origin['PD_domain']]['code_source']['archive']
            need(ref['digest']['sha256'] == origin['JAR_SHA256'], 'Retained whole-JAR identity remains exact')
            data = X.pin('original_origin_JAR/' + str(origin['index']), ref).read_bytes()
            origin_archives[origin['source_id']] = dict(index=origin['index'], raw=data)
    else:
        need(args.manifest_source is None, 'A separate Manifest belongs to a new original JAR')
        jar_ref = protocol['Json_factory']['CodeSource_archive']
    jar_bytes = X.pin('original_JAR', jar_ref).read_bytes()
    bootstrap_interfaces = {}
    if args.bootstrap_interfaces is not None:
        B = X.module('bootstrap_interface_Source_API', ROOT / 'scripts/class-bootstrap-interface-source.py')
        X.pin('bootstrap_interface_Source', args.bootstrap_interfaces)
        bproof, bootstrap_interfaces = B.validate(args.bootstrap_interfaces,
            namespace=old_proof['inputs']['namespace'], epoch=old_definition['Source_epoch'], actual_parent=old_proof['actual_parent'])
        X.pin('bootstrap_interface_records', bproof['outputs']['selection'])
        for key, ref in bproof['inputs'].items():
            X.pin('bootstrap_interface_input/' + key, ref)
    eligibility, origin_methods, global_SourceV = None, None, None
    origin_raw = {}
    if args.all_admissible_in_origin:
        source_id = classes[args.base_class]['origin']['source_id']
        preliminary = {}
        with zipfile.ZipFile(io.BytesIO(jar_bytes)) as jar:
            names = jar.namelist()
            signatures = [name for name in names if name.upper().startswith('META-INF/') and
                (name.upper().endswith(('.SF', '.RSA', '.DSA', '.EC')) or name.upper().startswith('META-INF/SIG-'))]
            for cid, row in classes.items():
                if row['origin']['source_id'] != source_id or row['origin']['loader'] != 'vanilla-application':
                    continue
                reason = None
                entry = row['origin']['jar_entry']
                if signatures:
                    reason = 'unprovided signed original archive profile'
                elif row.get('parse_error') or row['origin'].get('generated'):
                    reason = 'unprovided generated/invalid original Class'
                elif names.count(entry) != 1:
                    reason = 'missing/ambiguous original archive entry'
                elif any(re.fullmatch(r'META-INF/versions/(\d+)/' + re.escape(entry), name)
                    and 9 <= int(name.split('/')[2]) <= 21 for name in names):
                    reason = 'unprovided versioned original Class override'
                else:
                    data = jar.read(entry)
                    if hashlib.sha256(data).hexdigest() != row['origin']['sha256']:
                        reason = 'original archive/Class digest mismatch'
                    else:
                        origin_raw[cid] = data
                preliminary[cid] = reason
        manifest_source = X.read('Manifest_Source', old_archive['inputs']['Manifest_Source'])
        reasons, origin_methods, global_SourceV, execution_reasons = qualify_origin_code(X, A, P, classes, origin_raw,
            factory, objects, manifest_source['inputs']['actual_Code_receipt'],
            declaration_supplement=args.declaration_supplement, structural_supplement=args.structural_supplement,
            namespace=old_proof['inputs']['namespace'],
            epoch=old_definition['Source_epoch'], origin=source_id)
        eligibility = {cid: (preliminary[cid] or reasons.get(cid, 'missing original Code qualification')) for cid in preliminary}
    selection = select_family(classes, args.base_class, old_definition['bootstrap_root_ClassID'], type_rows, lookup,
        all_in_origin=args.all_admissible_in_origin, eligibility=eligibility, bootstrap_interfaces=bootstrap_interfaces,
        retained_classes=old_class_ids if multiple_origins else None)
    if bootstrap_interfaces:
        selection['bootstrap_interface_Source'] = X.refs['bootstrap_interface_Source']
    if args.declaration_supplement is not None:
        need(args.all_admissible_in_origin, 'Declaration supplement belongs to individual all-origin qualification')
        selection['original_abstract_declaration_supplement'] = X.refs['original_abstract_declaration_supplement']
        selection['executable_SourceV_selection_unchanged'] = True
    if args.structural_supplement is not None:
        need(args.all_admissible_in_origin, 'Structural selection belongs to all-origin definition qualification')
        selection['original_structural_supplement'] = X.refs['original_structural_supplement']
        selection['definition_structure_is_not_executable_Code_admission'] = True
        selection['executable_SourceV_selection_unchanged'] = True
    wanted = set(selection['selected_with_direct_hierarchy_closure'])
    need({row['class_id'] for row in old_definition['rows']} <= wanted,
         'A family expansion must preserve every already qualified original definition row')
    need(not wanted.intersection(omitted) and namespace['type_capacity'] == old_definition['type_capacity'],
         'One unchanged namespace and Source-complete original hierarchy')
    output = args.output.resolve()
    need(output.is_relative_to(ROOT / '.boom') and not output.exists(), 'Fresh ignored Source output')
    raw, raw_refs = {}, {}
    with zipfile.ZipFile(io.BytesIO(jar_bytes)) as jar:
        names = jar.namelist()
        for cid in sorted(wanted):
            row = classes[cid]
            if cid == old_definition['bootstrap_root_ClassID']:
                ref = old_proof['inputs']['original_Class/' + str(cid)]
                raw[cid] = X.pin('original_Class/' + str(cid), ref).read_bytes()
                raw_refs[cid] = X.refs['original_Class/' + str(cid)]
            elif cid in bootstrap_interfaces:
                ref = bootstrap_interfaces[cid]['original_Class']
                raw[cid] = X.pin('original_Class/' + str(cid), ref).read_bytes()
                raw_refs[cid] = X.refs['original_Class/' + str(cid)]
            elif multiple_origins and cid in old_class_ids:
                ref = old_proof['inputs']['original_Class/' + str(cid)]
                raw[cid] = X.pin('original_Class/' + str(cid), ref).read_bytes()
                raw_refs[cid] = X.refs['original_Class/' + str(cid)]
            else:
                need(row['origin']['source_id'] == selection['source_id'] and names.count(row['origin']['jar_entry']) == 1,
                     'Exact original family JAR entry')
                raw[cid] = origin_raw[cid] if args.all_admissible_in_origin else jar.read(row['origin']['jar_entry'])
            need(hashlib.sha256(raw[cid]).hexdigest() == row['origin']['sha256'], 'Entire original family Class bytes')
    original = {cid: (classes[cid], raw[cid]) for cid in wanted}
    # One batched parse of each actual identity/member/access table.
    jtext = X.pin('actual_JCLS_Source', targets['actual_JCLS_assembly']).read_text()
    mtext = X.pin('actual_MHRM_Source', targets['actual_MHRM_assembly']).read_text()
    atext = X.pin('actual_Access_Source', protocol['Json_factory']['actual_access_Source']).read_text()
    jsource = table_rows(jtext, 'boom_java_class_records LABEL BYTE', 3, wanted)
    msource = table_rows(mtext, 'mhmm_classes LABEL BYTE', 4, wanted)
    holders = dwords(mtext, 'mhmm_interface_holders LABEL DWORD', 'mhmm_class_method_ranges LABEL DWORD')
    aliases = dwords(atext, 'provider_access_domain_aliases LABEL DWORD', '.code')
    bound = dwords(atext, 'boom_provider_access_domain_bound LABEL DWORD', '.data?')
    need(len(aliases) == len(bound) == namespace['type_capacity'], 'Whole existing Access alias/bound tables')
    del jtext, mtext, atext
    index = X.pin('original_TYPE_index', targets['original_TYPE_index'])
    with zipfile.ZipFile(index) as archive:
        types = {row['id']: row for row in map(json.loads, archive.open('types.jsonl')) if row['id'] in wanted}
        runtimes = {row['type_id']: row for row in map(json.loads, archive.open('runtime.jsonl')) if row['type_id'] in wanted}
    with X.pin('original_layout_table', summary['layouts']).open(encoding='utf8') as stream:
        layouts = {row['class_id']: row for row in map(json.loads, stream) if row['class_id'] in wanted}
    need(set(types) == set(layouts) == wanted and set(runtimes) <= wanted
         and all(cid in runtimes or (types[cid]['kind'] == 2 and classes[cid]['access'] & 0x200) for cid in wanted),
         'Complete original TYPE/layout and actual instance RTYP; only declared interfaces may have no instance row')
    metadata = X.read('actual_metadata', parent['metadata_candidate'])
    runtime_unit, = [unit for unit in metadata['units'] if unit['role'] == 'runtime-rows']
    rtext = X.pin('actual_RTYP_Source', runtime_unit['assembly']).read_text()
    need(objects.get(str(Path(runtime_unit['object']['path']).resolve()).casefold()) == runtime_unit['object'], 'Actual RTYP owner retained')
    rsource, tsource = {}, {}
    rblocks = {int(match[1]): match[0] for match in re.finditer(
        r'^ QWORD OFFSET boom_layout(\d+),OFFSET boom_t\d+\n[^\n]*\n[^\n]*\n[^\n]*\n', rtext, re.M)
        if int(match[1]) in wanted}
    for cid in wanted:
        if cid not in runtimes:
            continue
        row = runtimes[cid]
        expected = (f" QWORD OFFSET {row['tag_symbol']},OFFSET boom_t{cid}\n DWORD {cid},{row['kind']}\n"
                    f" QWORD {row['payload_bytes']}\n DWORD {row['reference_prefix']},{row['shift']}\n")
        need(rblocks.get(cid) == expected, 'Entire actual RTYP row matches original layout')
        rsource[cid] = expected
    del rtext
    remaining = set(wanted)
    type_owners = {}
    for unit in summary['runtime_metadata']['units']:
        if not remaining:
            break
        path = Path(unit['assembly']['path'])
        text = path.read_text()
        matches = {int(match[1]): match for match in re.finditer(r'^boom_t(\d+) DWORD[^\n]*\n[^\n]*\n[^\n]*\n', text, re.M)
            if int(match[1]) in remaining}
        found = set(matches)
        if not found:
            continue
        owner = objects.get(str(path.with_suffix('.obj').resolve()).casefold())
        need(owner is not None, 'Actual finite TYPE owner retained in current graph')
        X.pin('actual_TYPE_Source/' + path.name, unit['assembly'])
        X.pin('actual_TYPE_COFF/' + path.name, owner)
        for cid in found:
            row = types[cid]
            parent_symbol = '0' if row['parent_component'] is None else 'OFFSET boom_t' + str(row['parent_component'])
            ancestors = row['ancestors']
            ancestors_symbol = 'OFFSET boom_ancestors' + str(cid) if ancestors else '0'
            expected = (f"boom_t{cid} DWORD 054595045h,1,{row['kind']},{row['marker_flags']}\n"
                        f" QWORD {parent_symbol},{ancestors_symbol}\n DWORD {len(ancestors)},0\n")
            if ancestors:
                expected += f'boom_ancestors{cid} LABEL QWORD\n' + ''.join(' QWORD OFFSET boom_t' + str(ancestor) + '\n' for ancestor in ancestors)
            need(text[matches[cid].start():matches[cid].start() + len(expected)] == expected, 'Complete actual TYPE and ancestor identity')
            tsource[cid], type_owners[cid] = expected, dict(Source=X.refs['actual_TYPE_Source/' + path.name], COFF=owner)
        remaining -= found
    need(not remaining, 'All finite actual TYPE owners located')
    jcls, members, actual_rows, target_rows = {}, {}, [], []
    bindings = {row['class_id']: row['domain_index'] for row in factory['bindings']}
    for cid in sorted(wanted):
        source = P.Source(raw[cid])
        jl, ml = jsource[cid].splitlines(), msource[cid].splitlines()
        jvalues, mvalues = [int(value) for value in jl[1].strip()[6:].split(',')], [int(value) for value in ml[0].strip()[6:].split(',')]
        direct = [lookup(classes[cid]['origin']['loader'], name) for name in source.interfaces]
        actual_ifaces = holders[mvalues[6]:mvalues[6] + mvalues[7]]
        need(None not in direct and all(value in actual_ifaces for value in direct), 'Exact original direct-interface holders')
        if source.access & 0x200:
            need(types[cid]['kind'] == 2 and jvalues[1] == 0xffffffff
                 and parents[cid] == mvalues[0] == types[cid]['parent_component'] == old_definition['bootstrap_root_ClassID'],
                 'Original interface VM Object superclass and actual JCLS null reflection parent')
        else:
            need(parents[cid] == (None if jvalues[1] == 0xffffffff else jvalues[1]), 'Exact original class superclass')
        jcls[cid] = dict(parent=jvalues[1], defining_loader=jvalues[2], module=jvalues[3], hidden=bool(jvalues[4] & 2))
        members[cid] = dict(parent=mvalues[0], access=mvalues[1], defining_loader=mvalues[2], runtime_package=mvalues[3], direct_interfaces=direct)
        domain = None if cid == old_definition['bootstrap_root_ClassID'] or cid in bootstrap_interfaces else bindings[cid]
        origin_domain = {origin['source_id']: origin['PD_domain'] for origin in expanded_origins}
        need(domain is None or domain == origin_domain.get(classes[cid]['origin']['source_id']),
             'Each original Class retains its own qualified whole-JAR ProtectionDomain')
        target_rows.append(dict(class_id=cid, name=source.name, package=source.name.rpartition('/')[0],
            JCLS_Row48_Source=jsource[cid], MHRM_ClassRows64_Source=msource[cid], parent=jvalues[1],
            defining_loader=jvalues[2], runtime_package_ID=mvalues[3], module_ID=jvalues[3], hidden=bool(jvalues[4] & 2),
            source_PD_domain_index=domain, original_Class_SHA256=classes[cid]['origin']['sha256'],
            TYPE=types[cid], actual_TYPE=type_owners[cid], actual_TYPE_Source=tsource[cid],
            RTYP=runtimes.get(cid), actual_RTYP_Source=rsource.get(cid), original_packed_layout=layouts[cid],
            actual_RTYP_absent_interface_only=cid not in runtimes,
            interface_definition_does_not_admit_instance_allocation=bool(source.access & 0x200),
            actual_Access_alias_owner=aliases[cid], actual_Access_owner_initial_bound=bound[aliases[cid]],
            direct_interfaces=direct, actual_interface_holders=actual_ifaces))
        actual_rows.append(dict(class_id=cid, JCLS=jsource[cid], MHRM=msource[cid], original_direct_interfaces=direct,
            actual_interface_holders=actual_ifaces, source_PD_domain_index=domain))
    records, matcher_rows, matcher_blob = M.project([original[cid] for cid in sorted(wanted)], type_rows, namespace['type_capacity'])
    # No old API/helper changes. Only these two metadata translation units vary.
    output.mkdir(parents=True)
    for folder in ('original-Classes', 'matcher-source', 'definition-source', 'archive-source'):
        (output / folder).mkdir()
    for cid in sorted(wanted):
        if cid not in raw_refs:
            raw_refs[cid] = A.save(output / 'original-Classes' / (str(cid) + '.class'), raw[cid])
    selectors = A.save(output / 'class-selectors.json', dict(selection=selection,
        original_Class_refs={str(cid): raw_refs[cid] for cid in sorted(wanted)},
        class_arguments=[str(cid) + '=' + raw_refs[cid]['path'] for cid in sorted(wanted)],
        TypeRows_source=old_proof['inputs']['registry_table/type_rows'], JavaIDs_added=0, loaded_state_seeded=False))
    matcher_dir = output / 'matcher-source'
    matcher_book = dict(schema='source_original_class_bytes_book_v1', Source_only=True, Source_epoch=old_book['Source_epoch'],
        type_capacity=old_book['type_capacity'], row_count=len(records), rows=A.save(matcher_dir / 'rows.bin', matcher_rows),
        blob=A.save(matcher_dir / 'classes.bin', matcher_blob), classes=records, Source_Class_byte_recognition_only=True,
        original_classes_defined=False, coverage=[0, 0, 0])
    book_ref = A.save(matcher_dir / 'book.json', matcher_book)
    matcher_asm = X.pin('old_matcher_assembly', old_matcher['assembly']).read_bytes()
    need(matcher_asm == ('option casemap:none\n' + M.KERNEL.read_text() + '\nEND\n').encode(), 'Complete matcher executable Source is byte-identical')
    matcher_inputs = [old_proof['inputs']['registry_data'], old_proof['inputs']['registry_provenance'],
        protocol['original_Source_Class_plan'], old_proof['inputs']['namespace'], old_proof['inputs']['registry_table/type_rows'],
        A.artifact(M.__file__), A.artifact(M.KERNEL), A.artifact(M.ABI), A.artifact(M.PARSER), *raw_refs.values(), selectors, X.refs['family_Source_API']]
    matcher_proof = A.save(matcher_dir / 'verification.json', dict(verified=True, Source_only=True, book=book_ref,
        assembly=old_matcher['assembly'], inputs=matcher_inputs, inputs_before_after_equal=True,
        native_method_admitted=False, definition_or_loading_executed=False, ML_LINK_Native_JVM_GPU_executed=False,
        full_game_ready=False, family_batch_projection=True))
    expanded_targets = {**targets, 'rows': target_rows, 'family_selection': selection,
        'actual_RTYP_assembly': runtime_unit['assembly'], 'actual_RTYP_object': runtime_unit['object'],
        'actual_Access_assembly': protocol['Json_factory']['actual_access_Source'],
        'actual_TYPE_owners_complete': True, 'new_Java_IDs': 0, 'loaded_state_seeded': False}
    target_ref = A.save(output / 'target-joins.json', expanded_targets)
    rows, packed_rows, packed_deps = definition_projection(D, M, matcher_book, matcher_rows, matcher_blob,
        original, type_rows, name_rows, name_units, jcls, members, aliases, types,
        {cid: row['name'] for cid, row in classes.items()}, P, old_definition['bootstrap_root_ClassID'],
        bootstrap_interfaces=bootstrap_interfaces)
    definition = {**old_definition, 'rows': rows, 'dependencies': list(struct.unpack('<' + str(len(packed_deps) // 4) + 'I', packed_deps)),
        'actual_row_evidence': actual_rows, 'family_selection': selection}
    definition_dir = output / 'definition-source'
    definition_outputs = {**old_proof['outputs'], 'model': A.save(definition_dir / 'model.json', definition),
        'rows': A.save(definition_dir / 'rows.bin', packed_rows), 'dependencies': A.save(definition_dir / 'dependencies.bin', packed_deps),
        'data_assembly': A.save(definition_dir / 'definition-data.asm', wrap_data_directives(D.data_assembly(definition, matcher_rows, matcher_blob, add_class_entry=definition['original_addClass_entry']))[0])}
    retained_executable = {}
    for key in ('native_assembly', 'service_assembly', 'query_validators'):
        old = X.pin('retained_' + key, old_proof['outputs'][key]).read_bytes()
        need(old == Path(definition_outputs[key]['path']).read_bytes(), 'Complete retained executable Source equality')
        retained_executable[key] = old_proof['outputs'][key]
    definition_inputs = {**old_proof['inputs'], 'matcher_Source': matcher_proof, 'matcher_book': book_ref,
        'matcher_rows': matcher_book['rows'], 'matcher_blob': matcher_book['blob'], 'target_joins': target_ref,
        'family_Source_API': X.refs['family_Source_API'], 'family_selection': selectors, 'old_definition_Source': X.refs['old_definition_Source']}
    definition_inputs.update({'original_Class/' + str(cid): ref for cid, ref in raw_refs.items()})
    definition_proof = A.save(definition_dir / 'verification.json', {**old_proof, 'outputs': definition_outputs,
        'inputs': definition_inputs, 'row_count': len(rows), 'dependency_count': len(packed_deps) // 4,
        'family_batch_projection': True, 'retained_executable_Source_refs': retained_executable})
    ar, ad, an, mf, attrs, sid, parsed = archive_projection(A, D, definition, matcher_book,
        matcher_rows, matcher_blob, classes, jar_bytes, P, type_rows, name_rows, name_units, origin_archives=origin_archives)
    if args.all_admissible_in_origin:
        unavailable = {uid: dict(class_id=method['class_id'], name=method['name'], descriptor=method['descriptor'],
                reason=execution_reasons[method['class_id']]) for uid, method in origin_methods.items()
            if method['class_id'] in parsed and not ('entry' in method and 'body' in method)}
        selected_methods = {uid: method for uid, method in origin_methods.items()
            if method['class_id'] in parsed and 'entry' in method and 'body' in method}
        need(args.structural_supplement is not None or not unavailable, 'Original executable-only selection still requires every Code body')
        need(all('entry' in method and 'body' in method for method in selected_methods.values()), 'Every admitted original Java body has actual Source/COFF ownership')
        code = dict(methods=selected_methods, count=len(selected_methods), complete_finite_original_Code_current_linked=not unavailable,
            unadmitted_original_Code=unavailable, structural_selection_does_not_admit_unavailable_Code=bool(unavailable),
            original_SourceV_global_closure_complete=global_SourceV,
            scope='Only individually qualified same-origin original Class Java bodies; no global execution/completion claim')
        if multiple_origins:
            previous_code = old_archive_model['AOT_Java_Code']
            overlap = set(map(int, previous_code['methods'])) & set(selected_methods)
            need(not overlap, 'New original-JAR method identities do not replace retained Code')
            code['methods'] = {**previous_code['methods'], **selected_methods}
            code['unadmitted_original_Code'] = {**previous_code.get('unadmitted_original_Code', {}), **unavailable}
            code['count'] = len(code['methods'])
            code['complete_finite_original_Code_current_linked'] = not code['unadmitted_original_Code']
            code['structural_selection_does_not_admit_unavailable_Code'] = bool(code['unadmitted_original_Code'])
            code['retained_original_Code_Source'] = X.refs['old_archive_model']
            code['scope'] = 'Source-qualified original bodies retained per immutable JAR; structural loading does not admit absent Code'
    else:
        code = A.qualify_code(X, parsed, factory, objects, A.CODES)
    manifest_proof = X.read('Manifest_Source', old_archive['inputs']['Manifest_Source'])
    manifest_ancestry = None
    if manifest_proof['inputs']['definition_Source'] != X.refs['old_definition_Source']:
        ancestor_ref = old_archive_model.get('Manifest_factory_definition_Source_bridge')
        need(ancestor_ref is not None, 'An accumulated definition cohort needs its explicit original Manifest bridge')
        ancestor = X.read('Manifest_reuse_ancestry', ancestor_ref)
        need(ancestor['verified'] and ancestor['Source_only']
             and ancestor['new_definition_Source'] == X.refs['old_definition_Source']
             and ancestor['existing_Manifest_Source'] == X.refs['Manifest_Source'],
             'Exact existing Manifest reuse ancestry, without changing its frozen original input')
        manifest_ancestry = X.refs['Manifest_reuse_ancestry']
    need(manifest_proof['Source_epoch'] == definition['Source_epoch']
         and definition['type_capacity'] == old_definition['type_capacity']
         and definition['native'] == old_definition['native']
         and definition['bootstrap_root_profile'] == old_definition['bootstrap_root_profile']
         and definition['loader_module_binding_Source'] == old_definition['loader_module_binding_Source'],
         'Manifest/definition executable reuse is explicit and same-generation, not a future Source reference')
    bridge = A.save(output / 'Source-cohort-bridge.json', dict(schema='class_archive_family_Source_cohort_bridge_v1',
        verified=True, Source_only=True, old_archive_Source=X.refs['old_archive_Source'], old_definition_Source=X.refs['old_definition_Source'],
        new_definition_Source=definition_proof, existing_Manifest_Source=X.refs['Manifest_Source'],
        namespace=old_proof['inputs']['namespace'], Source_epoch=definition['Source_epoch'],
        old_ClassIDs=sorted(row['class_id'] for row in old_definition['rows']), new_ClassIDs=sorted(wanted),
        additional_ClassIDs=sorted(wanted - {row['class_id'] for row in old_definition['rows']}),
        matcher_assembly=old_matcher['assembly'], unchanged_definition_executable=retained_executable,
        selector_Source_revision=selector_revision,
        Manifest_reuse_ancestry=manifest_ancestry,
        Manifest_unchanged_fields=['namespace', 'Source_epoch', 'type_capacity', 'bootstrap_root_profile', 'native', 'loader_module_binding_Source'],
        mutable_tables='Only exact byte/definition/archive data expand; state and Core start zero, with the same dimensions and lifetime contract',
        interface_parent_contract='Actual JCLS/Row reflective parent remains FFFFFFFF; original Classfile/TYPE/MHRM Object superclass is separately validated and retained as the first actual VM acquisition dependency, followed by direct superinterfaces. No RTYP instance row is fabricated for an interface.',
        actual_old_machine_inputs_still_equal_claimed=False,
        Source_only_reuse_eligibility_not_new_machine_admission=True, ML_LINK_Native_executed=False))
    archive = {**old_archive_model, 'rows': ar, 'origins': expanded_origins, 'dependencies': ad, 'UTF16_units': len(an) // 2,
        'actual_row_evidence': actual_rows, 'AOT_Java_Code': code, 'family_selection': selection,
        'Manifest_factory_definition_Source_bridge': bridge}
    if multiple_origins:
        archive['embedded_manifest_sources'] = [*old_archive_model.get('embedded_manifest_sources', []),
            X.refs['new_origin_Manifest_Source']]
        archive['local_manifest_pools'] = [*old_archive_model.get('local_manifest_pools', []), new_manifest['symbols']['pool']]
        archive['per_origin_manifest_attributes'] = {**old_archive_model.get('per_origin_manifest_attributes', {}),
            source_id: manifest_model['expectations']}
    if bootstrap_interfaces:
        archive['Source_symbol_overrides'] = dict(bootstrap='boom_class_define_bootstrap_named')
        archive['bootstrap_interface_Source'] = X.refs['bootstrap_interface_Source']
    archive_dir = output / 'archive-source'
    archive_outputs = dict(model=A.save(archive_dir / 'model.json', archive), names=A.save(archive_dir / 'names-utf16.bin', an),
        dependencies=A.save(archive_dir / 'dependencies.bin', struct.pack('<' + str(len(ad)) + 'I', *ad)),
        data_assembly=A.save(archive_dir / 'archive-data.asm', wrap_data_directives(archive_data_assembly(A, archive, an))[0]))
    archive_inputs = {**old_archive['inputs'], **X.refs, 'definition_Source': definition_proof,
        'definition_model': definition_outputs['model'], 'definition_rows': definition_outputs['rows'],
        'definition_dependencies': definition_outputs['dependencies'], 'definition_data': definition_outputs['data_assembly'],
        'target_joins': target_ref, 'original_ByteBook': book_ref, 'original_matcher_rows': matcher_book['rows'],
        'original_Class_blob': matcher_book['blob'], 'Source_cohort_bridge': bridge}
    archive_proof = A.save(archive_dir / 'verification.json', {**old_archive, 'outputs': archive_outputs,
        'inputs': archive_inputs, 'row_count': len(ar), 'origin_count': len(expanded_origins), 'family_batch_projection': True})
    X.unchanged()
    return A.save(output / 'verification.json', dict(schema='class_archive_family_Source_v1', verified=True, Source_only=True,
        actual_parent=old_proof['actual_parent'], Source_epoch=definition['Source_epoch'], namespace=old_proof['inputs']['namespace'],
        selection=selection, selectors=selectors, target_joins=target_ref, matcher_Source=matcher_proof,
        definition_Source=definition_proof, archive_Source=archive_proof, Source_cohort_bridge=bridge,
        old_actual_machine_inputs_remain_equal_claimed=False, retained_executable_Source=retained_executable,
        changed_machine_roles_required=['definition-data', 'archive-data'],
        table_projection_reads=dict(original_catalogue=1, JCLS=1, MHRM=1, Access=1, TYPE_index=1, original_layout=1, actual_RTYP=1),
        hashing_boundaries_separate_from_table_projection=True, inputs=X.refs, inputs_before_after_equal=True,
        new_Java_IDs=0, state_seeded=False, coverage=[0, 0, 0], ML_LINK_Native_JVM_Git_executed=False, full_game_ready=False))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base-class', type=int)
    parser.add_argument('--all-admissible-in-origin', action='store_true')
    parser.add_argument('--declaration-supplement', type=Path)
    parser.add_argument('--structural-supplement', type=Path)
    parser.add_argument('--original-jar', type=Path, help='Expand with one separately server-locked original JAR')
    parser.add_argument('--manifest-source', type=Path, help='Exact same-origin original Java Manifest factory data')
    parser.add_argument('--bootstrap-interfaces', type=Path)
    parser.add_argument('--retained-parent-selector', type=Path,
        default=ROOT / '.boom/class-archive-family-v719-a/selector-upgrade-a/class-archive-family-source-before.py')
    parser.add_argument('--rewrap-qualified-source', type=Path)
    parser.add_argument('--retained-qualified-selector', type=Path,
        default=ROOT / '.boom/class-archive-family-v720-a/selector-linewrap-a/class-archive-family-source-before.py')
    parser.add_argument('--archive-source', type=Path, default=OLD_ARCHIVE)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    need(args.rewrap_qualified_source is not None or args.base_class is not None, 'Source qualification input or base ClassID required')
    print(json.dumps(rewrap_qualified(args) if args.rewrap_qualified_source else prepare(args)), flush=True)
