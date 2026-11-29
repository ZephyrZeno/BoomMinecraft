"""Plan original loader/CodeSource domains; never construct or bind Java objects.

project() checks the locked plan, every used archive/Class, optional generated
Classes and their explicit original hosts. Signed entries need a separately
SHA-pinned JarFile verification receipt; a content lock is not signature proof.
Certificate trust is deliberately separate from signature integrity and grants
no permissions here. JDK modules retain their locked jrt/module/loader identity.

The output is a source recipe, not runtime admission: an original Java loader
must still construct permissions/ProtectionDomains, publish them at quiescence,
root them, and prove physical bindings. Existing bootstrap-null inheritance is
an explicit VM obligation, never a request to bind an unbound class to null.
Changing a loader, source location, signer set, Class, transform or expansion
invalidates the corresponding recipe. No Sources constructor/process is used.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path, PurePosixPath
import zipfile

ROOT = Path(__file__).resolve().parents[1]
RULE = 'normal-protection-domain-source-v1'
LOADERS = frozenset(('bootstrap', 'platform', 'vanilla-application'))


def require(value, message):
    if not value:
        raise ValueError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')


def artifact(path, *, sha1=False):
    path = Path(path).resolve()
    h = hashlib.sha256()
    old = hashlib.sha1() if sha1 else None
    size = 0
    with path.open('rb') as stream:
        for data in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(data)
            if old is not None:
                old.update(data)
            size += len(data)
    digest = dict(size=size, sha256=h.hexdigest())
    if old is not None:
        digest['sha1'] = old.hexdigest()
    return dict(path=str(path), digest=digest)


class Inputs:
    def __init__(self):
        self.refs = {}

    def expect(self, ref):
        require(isinstance(ref, dict) and set(ref) == {'path', 'digest'}, 'Artifact reference shape differs')
        digest = ref['digest']
        require(set(digest) in ({'size', 'sha256'}, {'size', 'sha256', 'sha1'}), 'Unknown artifact digest')
        actual = artifact(ref['path'], sha1='sha1' in digest)
        require(actual['digest'] == digest, 'Input digest changed: ' + str(ref['path']))
        key = str(Path(actual['path'])).casefold()
        if key in self.refs:
            previous = self.refs[key]
            require(all(previous['digest'][k] == v for k, v in digest.items() if k in previous['digest']),
                    'Conflicting artifact identities')
            if len(digest) < len(previous['digest']):
                return previous
        self.refs[key] = actual
        return actual

    def pin(self, path):
        return self.expect(artifact(path))

    def read(self, path):
        ref = self.pin(path)
        return json.loads(Path(ref['path']).read_bytes()), ref

    def finish(self):
        refs = sorted(self.refs.values(), key=lambda r: r['path'].casefold())
        for ref in refs:
            require(artifact(ref['path'], sha1='sha1' in ref['digest']) == ref,
                    'Input changed during domain planning: ' + ref['path'])
        return refs


def lock_identity(lock):
    files = sorted([[r['id'], r['role'], r['digest']] for r in lock['files']], key=lambda r: r[0])
    value = dict(schema=lock['schema'], tool=lock['tool_version'], game=lock['game_version'],
                 side=lock['side'], target=lock['target'], java_major=lock['java']['major'],
                 java_version=lock['java']['version'], java_runtime=[r['digest'] for r in lock['java']['runtime_files']],
                 files=files, classpath=lock['classpath'], main_class=lock['main_class'])
    return hashlib.sha256(canonical(value)).hexdigest()


def _parser(inputs):
    ref = inputs.pin(ROOT / 'scripts/verify-translation-ir.py')
    spec = importlib.util.spec_from_file_location('protection_domain_original_Class', ref['path'])
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.Source


def _entry_name(name):
    require(isinstance(name, str) and name and '\\' not in name and
            not PurePosixPath(name).is_absolute() and '..' not in PurePosixPath(name).parts,
            'Unsafe archive entry')
    return name


def _signature_files(names):
    result = []
    for name in names:
        upper = name.upper()
        if upper.startswith('META-INF/') and '/' not in upper[9:]:
            leaf = upper[9:]
            if leaf.endswith(('.SF', '.RSA', '.DSA', '.EC')) or leaf.startswith('SIG-'):
                result.append(name)
    return sorted(result)


def _signature_receipts(refs, inputs):
    result = {}
    for ref in refs:
        inputs.expect(ref)
        data = json.loads(Path(ref['path']).read_bytes())
        require(data.get('schema') == 'offline-JarFile-verified-signers-v1' and data.get('verified_crypto_entry_contents') is True and
                data.get('trust_validation_performed') is False,
                'Explicit entry cryptography verification receipt required')
        archive = inputs.expect(data['archive'])
        key = archive['digest']['sha256']
        require(key not in result, 'Duplicate archive signer receipt')
        inputs.expect(data['verifier_source'])
        require(data.get('signed_status_is_per_entry') is True and
                data.get('all_inputs_unchanged_after_verification') is True,
                'Complete unchanged per-entry signature verification required')
        for tool in data['verifier_tools'].values():
            inputs.expect(tool)
        for source in data['inputs']:
            inputs.expect(source)
        signers = data['signers']
        require(isinstance(signers, dict), 'Signer dictionary required')
        for ident, signer in signers.items():
            chain = signer['certificate_chain']
            require(isinstance(chain, list) and chain, 'Empty signer certificate chain')
            checked = [inputs.expect(c) for c in chain]
            timestamp = signer['timestamp']
            stamp_identity = None
            if timestamp is not None:
                tsa = [inputs.expect(c) for c in timestamp['certificate_chain']]
                require(tsa, 'Empty timestamp certificate chain')
                stamp_identity = dict(instant=timestamp['instant'], certificate_path_type=timestamp['certificate_path_type'],
                                      chain_sha256=[c['digest']['sha256'] for c in tsa])
            identity = dict(schema='java-CodeSigner-DER-and-timestamp-v1',
                            certificate_path_type=signer['certificate_path_type'],
                            chain_sha256=[c['digest']['sha256'] for c in checked], timestamp=stamp_identity)
            require(signer['identity'] == identity and ident == 'codesigner-sha256:' + hashlib.sha256(
                    json.dumps(identity, separators=(',', ':'), ensure_ascii=False).encode()).hexdigest(),
                    'Signer ID differs from ordered DER chain and timestamp')
        entries = {}
        for entry in data['entries']:
            name = _entry_name(entry['name'])
            require(name not in entries, 'Duplicate verified signer entry')
            ids = entry['signer_ids']
            require(isinstance(ids, list) and ids == sorted(set(ids)) and set(ids) <= set(signers),
                    'Unknown or duplicate entry signer')
            entries[name] = entry
        result[key] = dict(reference=ref, archive=archive, entries=entries, signers=signers)
    return result


def project(plan_file, lock_file, *, system_catalog_file=None, expansion_file=None,
            expansion_verification_file=None, signature_receipts=()):
    """Return a checked source-only plan. Signed unresolved groups stay pending."""
    inputs = Inputs()
    inputs.pin(__file__)
    plan, plan_ref = inputs.read(plan_file)
    lock, lock_ref = inputs.read(lock_file)
    require(lock.get('schema') == 1 and lock.get('fingerprint') == lock_identity(lock), 'Input lock identity differs')
    require(plan.get('input_fingerprint') == lock['fingerprint'] and plan.get('game_version') == lock['game_version']
            and plan.get('side') == lock['side'], 'Plan/input lock namespace differs')
    classes_ref = inputs.expect(plan['artifacts']['classes'])
    classes = [json.loads(line) for line in Path(classes_ref['path']).read_text(encoding='utf-8').splitlines()]
    require(len(classes) == plan['classes'] and len({c['id'] for c in classes}) == len(classes),
            'Original Class count or IDs differ')
    by_id = {c['id']: c for c in classes}
    require(all(isinstance(c['id'], int) and c['id'] >= 0 and c.get('parse_error') is None and
                c['origin']['loader'] in LOADERS and not c['origin'].get('generated') for c in classes),
            'Unknown loader, generated original, or malformed original Class')
    require(all(c['origin']['loader'] != 'bootstrap' or c['origin']['source_id'].startswith('jdk:') for c in classes),
            'Only locked JDK sources may claim the bootstrap loader')
    files = {f['id']: f for f in lock['files']}
    require(len(files) == len(lock['files']) and len(set(lock['classpath'])) == len(lock['classpath']) and
            set(lock['classpath']) <= set(files), 'Duplicate/missing locked source')
    receipts = _signature_receipts(signature_receipts, inputs)
    Source = _parser(inputs)
    catalog = modules = None
    if system_catalog_file is not None:
        catalog, catalog_ref = inputs.read(system_catalog_file)
        require(catalog['input_fingerprint'] == lock['fingerprint'] and
                catalog['fingerprint'] == plan['jdk_fingerprint'], 'System catalog/plan identity differs')
        require(catalog['image'] in lock['java']['runtime_files'], 'System image is not a locked runtime input')
        inputs.expect(catalog['image'])
        modules_ref = inputs.expect(catalog['module_snapshot'])
        modules = json.loads(Path(modules_ref['path']).read_bytes())
        require(modules['input_fingerprint'] == lock['fingerprint'] and modules['image'] == catalog['image'] and
                modules['fingerprint'] == catalog['module_snapshot_fingerprint'], 'Module snapshot namespace differs')
    archives, checked_classes, groups, inheritance = {}, {}, {}, []

    def archive(ref):
        key = str(Path(ref['path']).resolve())
        if key not in archives:
            inputs.expect(dict(path=ref['path'], digest=ref['digest']))
            z = zipfile.ZipFile(key)
            names = z.namelist()
            require(len(names) == len(set(names)), 'Duplicate archive entries')
            archives[key] = (z, _signature_files(names))
        return archives[key]

    def check_class(c):
        if c['id'] in checked_classes:
            return checked_classes[c['id']]
        o = c['origin']
        require(o['binary_name'] == c['name'].replace('/', '.') and o['loader'] in LOADERS,
                'Original Class name/loader differs')
        entry = _entry_name(o['jar_entry'])
        loader, source = o['loader'], o['source_id']
        if source.startswith('jdk:'):
            require(catalog is not None, 'Locked system catalog required for JDK-loader domains')
            require(catalog['classes'].get(o['binary_name']) == o, 'Class differs from locked system catalog')
            module = source[4:]
            require(module in modules['modules'] and
                    {'application': 'vanilla-application', 'platform': 'platform', 'bootstrap': 'bootstrap'}.get(
                        modules['graph']['resolved'][module]['loader']) == loader,
                    'JDK module loader differs')
            require(entry.startswith(module + '/'), 'Module Class entry differs')
            path = Path(catalog['image']['path']).parent.parent / 'jmods' / (module + '.jmod')
            if path.is_file():
                key = str(path.resolve())
                z, ignored = archives[key] if key in archives else archive(artifact(path))
                try:
                    raw = z.read('classes/' + entry[len(module) + 1:])
                except KeyError:
                    raw = None
            else:
                raw = None
            if raw is None or hashlib.sha256(raw).hexdigest() != o['sha256']:
                path = Path(system_catalog_file).resolve().parent / 'image' / entry
                ref = inputs.pin(path)
                raw = Path(ref['path']).read_bytes()
            code_source = dict(kind='runtime_module', location='jrt:/' + module, module=module,
                               runtime_image=catalog['image'], signer_ids=[], signer_state='locked_runtime_image')
            status = 'existing_bootstrap_domain' if loader == 'bootstrap' else 'normal_loader_domain_recipe'
            signer_input = None
        else:
            require(loader == 'vanilla-application' and source in lock['classpath'],
                    'Non-JDK source must be a locked application classpath archive')
            ref = files[source]
            z, signatures = archive(ref)
            raw = z.read(entry)
            signer_input = receipts.get(ref['digest']['sha256'])
            ids, state = [], 'unsigned_archive_no_signature_files'
            if signatures:
                state = 'signature_verification_required'
                if signer_input is not None:
                    require(Path(signer_input['archive']['path']).resolve() == Path(ref['path']).resolve(),
                            'Signer receipt archive location differs')
                    signed_entry = signer_input['entries'].get(entry)
                    require(signed_entry is not None and signed_entry['sha256'] == o['sha256'] and
                            signed_entry['size'] == len(raw), 'Verified signed Class entry differs')
                    ids, state = signed_entry['signer_ids'], 'entry_signatures_verified_trust_not_evaluated'
            elif signer_input is not None:
                require(all(not e['signer_ids'] for e in signer_input['entries'].values()),
                        'Signer claims on an unsigned archive')
            code_source = dict(kind='original_jar', location=Path(ref['path']).resolve().as_uri(),
                               archive=dict(path=ref['path'], digest=ref['digest']),
                               signer_ids=ids if state != 'signature_verification_required' else None,
                               signer_state=state, signature_files=signatures)
            status = 'signature_verification_required' if state == 'signature_verification_required' else 'normal_loader_domain_recipe'
        require(hashlib.sha256(raw).hexdigest() == o['sha256'], 'Original Class content changed: ' + c['name'])
        parsed = Source(raw)
        require(parsed.name == c['name'] and int.from_bytes(raw[6:8], 'big') == o['java_class_major'],
                'Original Class binary identity differs')
        key = hashlib.sha256(canonical(dict(loader=loader, code_source=code_source))).hexdigest()
        if key not in groups:
            groups[key] = dict(domain_id=key, loader=loader, code_source=code_source, status=status,
                               signer_receipt=signer_input['reference'] if signer_input else None,
                               source_ids=[],
                               original_class_ids=[], generated_class_ids=[],
                               runtime_PD_constructed=False, runtime_domain_bound=False,
                               grants_permissions=False, default_null_binding_allowed=False)
        if source not in groups[key]['source_ids']:
            groups[key]['source_ids'].append(source)
        checked_classes[c['id']] = key
        return key

    try:
        for c in classes:
            if c['origin']['loader'] != 'bootstrap':
                key = check_class(c)
                groups[key]['original_class_ids'].append(c['id'])
        expansion_ref = proof_ref = None
        if expansion_file is not None:
            require(expansion_verification_file is not None, 'Generated expansion requires independent source proof')
            exp, expansion_ref = inputs.read(expansion_file)
            proof, proof_ref = inputs.read(expansion_verification_file)
            require(proof.get('verified') is True and proof.get('expansion') == expansion_ref,
                    'Generated expansion proof differs')
            generated_base = inputs.expect(exp['base']['source_classes'])
            require(Path(generated_base['path']) == Path(classes_ref['path']) and
                    all(classes_ref['digest'][k] == v for k, v in generated_base['digest'].items()) and
                    exp['base']['input_fingerprint'] == lock['fingerprint'], 'Generated/base Class namespace differs')
            batch_ref = inputs.expect(exp['base']['batch_summary'])
            batch = json.loads(Path(batch_ref['path']).read_bytes())
            require(batch['input_fingerprint'] == lock['fingerprint'], 'Generated batch input namespace differs')
            loader_keys = batch['class_literals']['loader_keys']
            require(isinstance(loader_keys, list) and len(set(loader_keys)) == len(loader_keys) and
                    set(loader_keys) == LOADERS, 'Unknown generated loader-key namespace')
            require(exp['original_ranges']['classes'] == len(classes), 'Generated original Class boundary differs')
            seen = set(by_id)
            for g in exp['generated']:
                ident, host, origin = g['class_id'], g['contract']['host'], g['origin']
                require(ident == g['type_id'] and ident not in seen and ident >= exp['original_ranges']['types'],
                        'Duplicate or overlapping generated ID')
                seen.add(ident)
                c = by_id.get(host['class_id'])
                require(c is not None and host['name'] == c['name'] and host['origin'] == c['origin'],
                        'Generated original host is missing or changed')
                h, o = origin['generated'], c['origin']
                require(h['host_loader'] == o['loader'] == origin['loader'] == g['type']['defining_loader'] and
                        h['host_class'] == c['name'] and h['host_source_id'] == o['source_id'] and
                        h['host_sha256'] == o['sha256'], 'Generated host source or loader differs')
                require(h['abi'] == 1 and isinstance(h['generator'], str) and h['generator'] and
                        origin['source_id'] == 'boom:' + h['generator'] and
                        g['type']['id'] == ident == g['class_mirror']['type_id'] and
                        g['class_mirror']['loader'] == loader_keys.index(o['loader']),
                        'Generated type/mirror/loader/generator identity differs')
                ref = inputs.expect(g['class_file'])
                raw = Path(ref['path']).read_bytes()
                require(ref['digest']['sha256'] == origin['sha256'] == g['type']['source_sha256'] and
                        Source(raw).name.replace('/', '.') == origin['binary_name'], 'Generated Class content/name differs')
                key = check_class(c)
                groups[key]['generated_class_ids'].append(ident)
                inheritance.append(dict(class_id=ident, host_class_id=c['id'], domain_id=key,
                                        generated_Class_sha256=origin['sha256'], original_host_sha256=o['sha256']))
        else:
            require(expansion_verification_file is None, 'Orphan generated verification')
    finally:
        for z, ignored in archives.values():
            z.close()
    output_groups = [groups[k] for k in sorted(groups)]
    bindings, bootstrap_inheritance = [], []
    domain_index = 0
    for group in output_groups:
        group['original_class_ids'].sort()
        group['generated_class_ids'].sort()
        group['source_ids'].sort()
        group['source_key'] = group['code_source']['location']
        bootstrap = group['status'] == 'existing_bootstrap_domain'
        group['loader_key'] = group['loader']
        group['binding_action'] = 'inherit_prebound_host' if bootstrap else 'materialize_nonnull_domain'
        group['domain_index'] = None if bootstrap else domain_index
        group['execution_admission_complete'] = False
        if not bootstrap:
            for ident in group['original_class_ids'] + group['generated_class_ids']:
                bindings.append(dict(class_id=ident, domain_index=domain_index))
            domain_index += 1
        else:
            bootstrap_inheritance.extend(r for r in inheritance if r['domain_id'] == group['domain_id'])
    apps = [c for c in classes if c['origin']['loader'] == 'vanilla-application']
    require(sum(len(g['original_class_ids']) for g in output_groups if g['loader'] == 'vanilla-application') == len(apps),
            'Application Class domain coverage is incomplete')
    return dict(schema=1, rule=RULE, scope='source_only_original_loader_CodeSource_domain_plan',
                plan=plan_ref, input_lock=lock_ref, source_classes=classes_ref,
                expansion=expansion_ref, expansion_verification=proof_ref,
                original_application_classes=len(apps),
                original_application_JAR_classes=sum(not c['origin']['source_id'].startswith('jdk:') for c in apps),
                original_application_runtime_module_classes=sum(c['origin']['source_id'].startswith('jdk:') for c in apps),
                generated_classes=len(inheritance), domain_groups=output_groups, generated_inheritance=inheritance,
                nonnull_domain_count=domain_index, bind_rows=sorted(bindings, key=lambda r: r['class_id']),
                generated_bootstrap_inheritance=bootstrap_inheritance,
                generated_bootstrap_inheritance_runtime_supported=False,
                pending_signature_groups=sum(g['status'] == 'signature_verification_required' for g in output_groups),
                source_coverage_complete=True, runtime_admission_complete=False,
                runtime_PD_constructed=False, runtime_domain_bound=False, permissions_granted=False,
                required_runtime_steps=['original_loader_CodeSource_and_signer_construction',
                    'original_loader_getPermissions_and_ProtectionDomain_construction',
                    'quiescent_immutable_VM_domain_binding_and_roots',
                    'explicit_generated_host_domain_inheritance_including_bootstrap',
                    'independent_physical_and_execution_verification'], inputs=inputs.finish())


def output_target(path):
    target = Path(path).resolve()
    require(any(target.is_relative_to(ROOT / d) for d in ('.boom', 'target', 'dist')),
            'Output must stay in ignored project outputs')
    require(not target.exists() and target.parent.is_dir(), 'Fresh output with existing parent required')
    return target


def main(args):
    target = output_target(args.output)  # Reject before reading any source inputs.
    require(len(args.signature_receipt) == len(args.signature_receipt_sha256), 'Signer receipt SHA pins required')
    refs = []
    for path, digest in zip(args.signature_receipt, args.signature_receipt_sha256):
        ref = artifact(path)
        require(ref['digest']['sha256'] == digest, 'Signature receipt SHA pin differs')
        refs.append(ref)
    result = project(args.plan, args.lock, system_catalog_file=args.system_catalog,
                     expansion_file=args.expansion, expansion_verification_file=args.expansion_verification,
                     signature_receipts=refs)
    with target.open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(result, stream, indent=2, ensure_ascii=False)
        stream.write('\n')
    print(json.dumps(dict(output=str(target), original_application_classes=result['original_application_classes'],
                          generated_classes=result['generated_classes'], pending_signature_groups=result['pending_signature_groups'],
                          source_coverage_complete=True, runtime_admission_complete=False)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('plan', 'lock', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('system-catalog', 'expansion', 'expansion-verification'):
        parser.add_argument('--' + name, type=Path)
    parser.add_argument('--signature-receipt', type=Path, action='append', default=[])
    parser.add_argument('--signature-receipt-sha256', action='append', default=[])
    main(parser.parse_args())
