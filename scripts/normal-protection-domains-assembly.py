"""Source-bound ASM factories for normal loader/CodeSource protection domains.

Factories use original URI, URL, CodeSource and SecureClassLoader Java entries.
An explicit runtime index enables verified DER/X509/CertPath/CodeSigner source
generation; without it signed factories remain external, never null signers.
Source/ASM preparation is separate from actual Java execution and admission.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import tomllib
from urllib.parse import urlsplit
import zipfile

SCRATCH_CELLS = 16
REQUIRED_METHODS = {
    'uri_ctor': ('java/net/URI', '<init>', '(Ljava/lang/String;)V'),
    'uri_to_url': ('java/net/URI', 'toURL', '()Ljava/net/URL;'),
    'code_source_ctor': ('java/security/CodeSource', '<init>', '(Ljava/net/URL;[Ljava/security/CodeSigner;)V'),
    'get_pd': ('java/security/SecureClassLoader', 'getProtectionDomain', '(Ljava/security/CodeSource;)Ljava/security/ProtectionDomain;'),
}
SIGNED_METHODS = {
    'x509_ctor': ('sun/security/x509/X509CertImpl', '<init>', '([B)V'),
    'path_ctor': ('sun/security/provider/certpath/X509CertPath', '<init>', '(Ljava/util/List;)V'),
    'signer_ctor': ('java/security/CodeSigner', '<init>', '(Ljava/security/cert/CertPath;Ljava/security/Timestamp;)V'),
    'as_list': ('java/util/Arrays', 'asList', '([Ljava/lang/Object;)Ljava/util/List;'),
}


def check(value, message):
    if not value:
        raise ValueError(message)


def installed_root():
    for parent in Path(__file__).resolve().parents:
        cargo = parent / 'Cargo.toml'
        if cargo.is_file() and (parent / 'native/providers/normal_protection_domains.asm.inc').is_file():
            with cargo.open('rb') as stream:
                if tomllib.load(stream).get('package', {}).get('name') == 'boom-minecraft':
                    return parent
    raise ValueError('Installed compiler/runtime source root not found')


def artifact(path):
    path = Path(path).resolve()
    with path.open('rb') as stream:
        sha = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=sha))


def checked(path, sha):
    value = artifact(path)
    check(value['digest']['sha256'] == sha, 'Explicit source input changed: ' + str(path))
    return value


def selected_facts(path, wanted_methods, wanted_classes):
    """Read only relevant original selections; do not construct Sources/graph."""
    selected, classes = {}, set()
    section = block = method = None
    with Path(path).open(encoding='utf-8') as stream:
        for line in stream:
            if line.startswith('  "selected_classes": ['):
                section = 'classes'
                continue
            if line.startswith('  "selected_methods": {'):
                section = 'methods'
                continue
            if section == 'classes' and line.startswith('      "class_id": '):
                ident = int(line.split(':', 1)[1].strip().rstrip(','))
                if ident in wanted_classes:
                    classes.add(ident)
            elif section == 'methods':
                if line.startswith('  },'):
                    break
                if block is not None:
                    block += line
                    if line.startswith('    }'):
                        selected[method] = json.loads('{' + block.rstrip().rstrip(',') + '}')[str(method)]
                        block = None
                else:
                    match = re.match(r'    "(\d+)": \{', line)
                    if match and int(match[1]) in wanted_methods:
                        method, block = int(match[1]), line
    return dict(methods=selected, classes=classes)


def array_facts(index):
    names = {'[B', '[Ljava/security/cert/Certificate;', '[Ljava/security/CodeSigner;'}
    selected, element_types = {}, {}
    with zipfile.ZipFile(index) as archive:
        for line in archive.open('types.jsonl'):
            row = json.loads(line)
            if row['name'] in ('sun/security/x509/X509CertImpl', 'java/security/CodeSigner') and row['defining_loader'] == 'bootstrap':
                element_types[row['name']] = row
            if row['name'] in names and row['defining_loader'] == 'bootstrap':
                check(row['name'] not in selected and row['kind'] == 3, 'Ambiguous original array type')
                selected[row['name']] = dict(type=row)
        check(set(selected) == names, 'Original signed-array type catalogue unavailable')
        ids = {v['type']['id']: v for v in selected.values()}
        for line in archive.open('runtime.jsonl'):
            row = json.loads(line)
            if row['type_id'] in ids:
                check('runtime' not in ids[row['type_id']], 'Duplicate original array row')
                ids[row['type_id']]['runtime'] = row
    check(all('runtime' in v for v in selected.values()), 'Missing original heap array tag')
    for name, value in selected.items():
        row = value['runtime']
        if name == '[B':
            check(row['kind'] == 1 and row['shift'] == 0 and row['tag_symbol'] is None and
                  type(row['primitive_tag']) is int, 'Original primitive byte tag required')
        else:
            check(row['kind'] == 2 and row['shift'] == 3 and row['primitive_tag'] is None and
                  row['tag_symbol'] == 'boom_t' + str(value['type']['id']), 'Original reference-array tag required')
    x509, signer = (element_types[n] for n in ('sun/security/x509/X509CertImpl', 'java/security/CodeSigner'))
    certificates = selected['[Ljava/security/cert/Certificate;']
    check(certificates['type']['parent_component'] in x509['ancestors'], 'Original X509Impl is not a Certificate element')
    check(selected['[Ljava/security/CodeSigner;']['type']['parent_component'] == signer['id'], 'CodeSigner array component differs')
    certificates['typed_element_store_proof'] = x509
    selected['[Ljava/security/CodeSigner;']['typed_element_store_proof'] = signer
    return selected


def signer_facts(plan):
    """Consume source-bound crypto receipt and exact DER; no crypto re-verifier."""
    material, inputs = {}, []
    for group in plan['domain_groups']:
        if group['binding_action'] != 'materialize_nonnull_domain' or not group['code_source']['signer_ids']:
            continue
        ref = group['signer_receipt']
        check(isinstance(ref, dict), 'Signed domain has no verified signer receipt')
        check(artifact(ref['path']) == ref, 'Original signer receipt changed')
        inputs.append(ref)
        receipt = json.loads(Path(ref['path']).read_text(encoding='utf-8'))
        archive = group['code_source']['archive']
        check(receipt['verified_crypto_entry_contents'] is True and receipt['all_inputs_unchanged_after_verification'] is True and
              Path(receipt['archive']['path']).resolve() == Path(archive['path']).resolve() and
              all(receipt['archive']['digest'][k] == archive['digest'][k] for k in ('size', 'sha256')),
              'Per-entry signer receipt is not the exact original archive')
        actual = artifact(archive['path'])
        check(all(actual['digest'][k] == archive['digest'][k] for k in ('size', 'sha256')), 'Original signed archive changed')
        inputs.append(actual)
        rows = []
        for ident in group['code_source']['signer_ids']:
            check(ident in receipt['signers'], 'Declared original signer unavailable')
            signer = receipt['signers'][ident]
            check(signer['certificate_path_type'] == 'X.509' and signer['timestamp'] is None and
                  1 <= len(signer['certificate_chain']) <= 64, 'Unsupported signer path or nonnull timestamp')
            certificates = []
            for der in signer['certificate_chain']:
                path = Path(der['path'])
                check(artifact(path) == der, 'Original verified certificate DER changed')
                inputs.append(der)
                certificates.append(dict(DER=der, DER_hex=path.read_bytes().hex()))
            rows.append(dict(signer_id=ident, timestamp=None, certificates=certificates))
        check(1 <= len(rows) <= 64, 'Bounded nonempty original signer set required')
        material[group['domain_index']] = rows
    return material, inputs


def metadata(plan, classes, methods, selection, source_verification, *, runtime_arrays=None, signer_metadata=None):
    """Bind explicit decoded source facts; no guest execution or compilation."""
    names = {c['name']: c for c in classes}
    by_symbol = {(r['symbol']['owner'], r['symbol']['name'], r['symbol']['descriptor']): r for r in methods}
    exports = set(source_verification['verified_assembly_objects']['parallel_source_proof']['exports'])
    roles = {}
    required = dict(REQUIRED_METHODS, **(SIGNED_METHODS if runtime_arrays is not None else {}))
    for role, symbol in required.items():
        check(symbol in by_symbol, 'Original Java declaration unavailable: ' + repr(symbol))
        row = by_symbol[symbol]
        owner = names[symbol[0]]
        chosen = selection['methods'].get(row['id'])
        check(owner['id'] in selection['classes'] and chosen is not None and
              chosen['class_id'] == owner['id'] and chosen['code_sha256'] == row['code_sha256'] and
              chosen['source_sha256'] == owner['origin']['sha256'], 'Original selected Java Code unavailable: ' + role)
        check('boom_m' + str(row['id']) in exports and 'boom_m' + str(row['id']) + '_body' in exports,
              'Original Java entry/body not provided: ' + role)
        roles[role] = dict(method=row['id'], class_id=owner['id'],
            entry='boom_m' + str(row['id']), body='boom_m' + str(row['id']) + '_body',
            class_symbol='boom_class' + str(owner['id']), layout='boom_layout' + str(owner['id']),
            Class_SHA256=owner['origin']['sha256'], Code_SHA256=row['code_sha256'],
            name=symbol[1], descriptor=symbol[2], access=row['access'])
    loader = names['jdk/internal/loader/ClassLoaders']
    check(loader['id'] in selection['classes'], 'Original loader Class metadata not selected')
    loader_cells = {}
    for key, field_name in [('platform', 'PLATFORM_LOADER'), ('vanilla-application', 'APP_LOADER')]:
        matches = [(i, f) for i, f in enumerate(loader['fields']) if f['name'] == field_name]
        check(len(matches) == 1 and matches[0][1]['access'] & 8, 'Actual original loader static cell unavailable')
        index, field = matches[0]
        loader_cells[key] = dict(symbol='boom_s' + str(loader['id']) + '_' + str(index),
            declaring_class=loader['id'], field=field_name, field_index=index,
            descriptor=field['descriptor'], Class_SHA256=loader['origin']['sha256'],
            supplied_by_original_System_phase3=True, loader_namespace_key=1 if key == 'platform' else 2)
    groups = sorted([g for g in plan['domain_groups'] if g['binding_action'] == 'materialize_nonnull_domain'],
                    key=lambda g: g['domain_index'])
    check(groups and [g['domain_index'] for g in groups] == list(range(len(groups))) and
          plan['nonnull_domain_count'] == len(groups), 'Dense explicit nonnull domain indices required')
    rows = plan['bind_rows']
    check(rows and [r['class_id'] for r in rows] == sorted({r['class_id'] for r in rows}), 'Strict sorted unique class bindings required')
    expected = {}
    for g in groups:
        check(g['loader'] in loader_cells and g['status'] == 'normal_loader_domain_recipe', 'Unsupported actual loader/domain recipe')
        location = g['code_source']['location']
        check(isinstance(location, str) and urlsplit(location).scheme and '\x00' not in location and
              len(location.encode('utf-16-le', 'surrogatepass')) // 2 <= 65535, 'Absolute original URI required')
        for ident in g['original_class_ids'] + g['generated_class_ids']:
            check(ident not in expected, 'Class assigned two protection domains')
            expected[ident] = g['domain_index']
    check({r['class_id']: r['domain_index'] for r in rows} == expected, 'Incomplete original/derived class binding coverage')
    signed = [g['domain_index'] for g in groups if g['code_source']['signer_ids']]
    implemented = runtime_arrays is not None and signer_metadata is not None
    check(not implemented or set(signer_metadata) == set(signed), 'Every signed domain needs verified original signer material')
    return dict(schema=1, rule='normal-protection-domain-ASM-factories-v2',
        java_callbacks=roles, loader_cells=loader_cells, groups=groups, bindings=rows,
        domain_count=len(groups), binding_count=len(rows), scratch_cells_per_domain=SCRATCH_CELLS,
        factory_argument_bytes=40,
        registered_root_cells=(SCRATCH_CELLS + 1) * len(groups),
        signed_domain_indices=signed, signed_factory_implemented=implemented,
        runtime_array_facts=runtime_arrays, signer_material=signer_metadata,
        required_unprovided_functions=['boom_normal_protection_domain_signed_factory'] if signed and not implemented else [],
        generated_bootstrap_inheritance=plan['generated_bootstrap_inheritance'],
        bootstrap_inheritance_runtime_supported=False,
        complete_original_Java_PD_construction_executed=False,
        factory_symbol_closure_complete=not signed or implemented,
        ready_for_full_link=(not signed or implemented) and not plan['generated_bootstrap_inheritance'])


def _unsigned_factory(model):
    r = model['java_callbacks']
    # args32: UTF16 pointer0 length8 reserved12 loaderCell*16 scratchRoots*24.
    text = '''.code
PUBLIC boom_normal_protection_domain_unsigned_factory
boom_normal_protection_domain_unsigned_factory PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push r12
 .pushreg r12
 push r13
 .pushreg r13
 push r14
 .pushreg r14
 push r15
 .pushreg r15
 sub rsp,96
 .allocstack 96
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 test rbx,rbx
 jz npdf_zero
 cmp DWORD PTR [rbx],0
 jne npdf_zero
 cmp QWORD PTR [rbx+16],0
 jne npdf_zero
 test rsi,rsi
 jz npdf_bad
 mov rdi,QWORD PTR [rsi+24]
 test rdi,rdi
 jz npdf_bad
 xor ecx,ecx
npdf_check_scratch:
 cmp QWORD PTR [rdi+rcx*8],0
 jne npdf_bad
 inc ecx
 cmp ecx,16
 jb npdf_check_scratch
 mov rax,QWORD PTR [rsi+16]
 test rax,rax
 jz npdf_bad
 mov rax,QWORD PTR [rax]
 test rax,rax
 jz npdf_bad
 mov QWORD PTR [rdi+24],rax
 mov rcx,rbx
 lea rdx,boom_java_platform_properties_pool
 mov r8,QWORD PTR [rsi]
 mov r9d,DWORD PTR [rsi+8]
 call boom_java_property_copy
 cmp DWORD PTR [rbx],0
 jne npdf_zero
 test rax,rax
 jz npdf_bad
 mov QWORD PTR [rdi],rax
'''
    def allocate(role, slot):
        row = r[role]
        return f''' lea rcx,{row['class_symbol']}
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz npdf_zero
 mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,{row['layout']}
 mov r8,rbx
 call boom_object_new
 cmp DWORD PTR [rbx],0
 jne npdf_zero
 test rax,rax
 jz npdf_bad
 mov QWORD PTR [rdi+{slot * 8}],rax
'''
    def call(role, arguments, destination=None):
        result = ''
        for i, slot in enumerate(arguments):
            result += (' xor eax,eax\n' if slot is None else f' mov rax,QWORD PTR [rdi+{slot * 8}]\n')
            result += f' mov QWORD PTR [rsp+{32 + i * 8}],rax\n'
        result += f''' mov rcx,rbx
 lea rdx,[rsp+32]
 call {r[role]['entry']}
 cmp DWORD PTR [rbx],0
 jne npdf_zero
'''
        if destination is not None:
            result += f''' test rax,rax
 jz npdf_bad
 mov QWORD PTR [rdi+{destination * 8}],rax
'''
        return result
    if model['signed_factory_implemented']:
        text += _signer_code(model, allocate, call)
    text += allocate('uri_ctor', 1)
    text += call('uri_ctor', [1, 0])
    text += call('uri_to_url', [1], 2)
    text += allocate('code_source_ctor', 4)
    text += call('code_source_ctor', [4, 2, 11])
    text += call('get_pd', [3, 4])
    text += ''' jmp npdf_done
npdf_bad:
 mov DWORD PTR [rbx],7
npdf_zero:
 xor eax,eax
npdf_done:
 add rsp,96
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_normal_protection_domain_unsigned_factory ENDP
'''
    return text


def _signer_code(model, allocate, call):
    """Normal array payload stores only; all Java fields are ctor-owned."""
    arrays = model['runtime_array_facts']
    byte_tag = arrays['[B']['runtime']['primitive_tag']
    cert_tag = arrays['[Ljava/security/cert/Certificate;']['runtime']['tag_symbol']
    signer_tag = arrays['[Ljava/security/CodeSigner;']['runtime']['tag_symbol']
    text = f''' mov r12,QWORD PTR [rsi+32]
 test r12,r12
 jz npdf_signers_done
 mov edx,DWORD PTR [r12]
 mov r8d,edx
 shl rdx,3
 mov rcx,QWORD PTR [boom_heap_ptr]
 lea r9,{signer_tag}
 call boom_heap_alloc
 test rax,rax
 jz npdf_oom
 mov QWORD PTR [rdi+88],rax
 xor r13d,r13d
npdf_signer_loop:
 mov rax,r13
 shl rax,4
 add rax,QWORD PTR [r12+8]
 mov ecx,DWORD PTR [rax]
 mov DWORD PTR [rsp+64],ecx
 mov r14,QWORD PTR [rax+8]
 mov r8d,ecx
 lea rdx,[rcx*8]
 mov rcx,QWORD PTR [boom_heap_ptr]
 lea r9,{cert_tag}
 call boom_heap_alloc
 test rax,rax
 jz npdf_oom
 mov QWORD PTR [rdi+48],rax
 xor r15d,r15d
npdf_certificate_loop:
 mov rax,r15
 shl rax,4
 add rax,r14
 mov edx,DWORD PTR [rax]
 mov rcx,QWORD PTR [boom_heap_ptr]
 xor r8d,r8d
 mov r9d,{byte_tag}
 call boom_heap_alloc
 test rax,rax
 jz npdf_oom
 mov QWORD PTR [rdi+40],rax
 mov rax,r15
 shl rax,4
 add rax,r14
 mov rdx,QWORD PTR [rax+8]
 mov ecx,DWORD PTR [rax]
 mov r8,QWORD PTR [rdi+40]
 xor r9d,r9d
npdf_copy_der:
 cmp r9d,ecx
 jae npdf_der_ready
 mov al,BYTE PTR [rdx+r9]
 mov BYTE PTR [r8+r9],al
 inc r9d
 jmp npdf_copy_der
npdf_der_ready:
'''
    text += allocate('x509_ctor', 7) + call('x509_ctor', [7, 5])
    text += ''' mov rax,QWORD PTR [rdi+48]
 mov rdx,QWORD PTR [rdi+56]
 mov QWORD PTR [rax+r15*8],rdx
 inc r15d
 cmp r15d,DWORD PTR [rsp+64]
 jb npdf_certificate_loop
'''
    text += call('as_list', [6], 8)
    text += allocate('path_ctor', 9) + call('path_ctor', [9, 8])
    text += allocate('signer_ctor', 10) + call('signer_ctor', [10, 9, None])
    text += ''' mov rax,QWORD PTR [rdi+88]
 mov rdx,QWORD PTR [rdi+80]
 mov QWORD PTR [rax+r13*8],rdx
 inc r13d
 cmp r13d,DWORD PTR [r12]
 jb npdf_signer_loop
npdf_signers_done:
'''
    return text


def render(model, engine_fragment):
    count = model['domain_count']
    roles = model['java_callbacks']
    data = {'boom_heap_ptr', 'boom_java_platform_properties_pool', 'boom_provider_access_pool'}
    procedures = {'boom_class_ensure32', 'boom_object_new', 'boom_java_property_copy'}
    if model['signed_factory_implemented']:
        procedures.add('boom_heap_alloc')
        data.update(r['runtime']['tag_symbol'] for r in model['runtime_array_facts'].values() if r['runtime']['tag_symbol'])
    data.update(v['symbol'] for v in model['loader_cells'].values())
    for role in roles.values():
        data.update((role['class_symbol'], role['layout']))
        procedures.add(role['entry'])
    if model['signed_domain_indices'] and not model['signed_factory_implemented']:
        procedures.add('boom_normal_protection_domain_signed_factory')
    text = 'option casemap:none\n' + ''.join('EXTERN ' + n + ':BYTE\n' for n in sorted(data))
    text += ''.join('EXTERN ' + n + ':PROC\n' for n in sorted(procedures))
    text += f'''.data?
ALIGN 8
PUBLIC boom_normal_protection_domain_roots
boom_normal_protection_domain_roots LABEL QWORD
npd_scratch_roots QWORD {SCRATCH_CELLS * count} DUP(?)
npd_return_roots QWORD {count} DUP(?)
ALIGN 8
PUBLIC boom_normal_protection_domains_status
boom_normal_protection_domains_status BYTE 48 DUP(?)
.const
ALIGN 8
PUBLIC boom_normal_protection_domain_root_count
boom_normal_protection_domain_root_count QWORD {model['registered_root_cells']}
'''
    if model['signed_factory_implemented']:
        for i, signers in model['signer_material'].items():
            for j, signer in enumerate(signers):
                for k, certificate in enumerate(signer['certificates']):
                    values = bytes.fromhex(certificate['DER_hex'])
                    text += f'npd_der_{i}_{j}_{k} LABEL BYTE\n'
                    text += ''.join(' BYTE ' + ','.join(str(v) for v in values[a:a+32]) + '\n' for a in range(0, len(values), 32))
                text += f'ALIGN 8\nnpd_certificates_{i}_{j} LABEL BYTE\n'
                text += ''.join(f' DWORD {c["DER"]["digest"]["size"]},0\n QWORD OFFSET npd_der_{i}_{j}_{k}\n' for k, c in enumerate(signer['certificates']))
            text += f'ALIGN 8\nnpd_signers_{i} LABEL BYTE\n'
            text += ''.join(f' DWORD {len(s["certificates"])},0\n QWORD OFFSET npd_certificates_{i}_{j}\n' for j, s in enumerate(signers))
            text += f'npd_signer_set_{i} DWORD {len(signers)},0\n QWORD OFFSET npd_signers_{i}\n'
    for g in model['groups']:
        i = g['domain_index']
        raw = g['code_source']['location'].encode('utf-16-le', 'surrogatepass')
        units = [int.from_bytes(raw[n:n+2], 'little') for n in range(0, len(raw), 2)]
        text += f'ALIGN 2\nnpd_uri_{i} LABEL WORD\n'
        text += ''.join(' WORD ' + ','.join(str(v) for v in units[j:j+32]) + '\n' for j in range(0, len(units), 32))
        text += 'ALIGN 8\n'
        text += f'''npd_arguments_{i} QWORD OFFSET npd_uri_{i}
 DWORD {len(units)},0
 QWORD OFFSET {model['loader_cells'][g['loader']]['symbol']},OFFSET npd_scratch_roots+{i * SCRATCH_CELLS * 8}
'''
        text += (' QWORD OFFSET npd_signer_set_' + str(i) + '\n' if model['signed_factory_implemented'] and i in model['signed_domain_indices'] else ' QWORD 0\n')
    text += 'ALIGN 8\nnpd_domains LABEL BYTE\n'
    for g in model['groups']:
        i = g['domain_index']
        callback = 'boom_normal_protection_domain_' + ('signed' if i in model['signed_domain_indices'] and not model['signed_factory_implemented'] else 'unsigned') + '_factory'
        text += f' QWORD OFFSET {callback},OFFSET npd_arguments_{i}\n DWORD {model["loader_cells"][g["loader"]]["loader_namespace_key"]},{i}\n QWORD 0\n'
    text += 'ALIGN 8\nnpd_bindings LABEL DWORD\n'
    text += ''.join(f' DWORD {r["class_id"]},{r["domain_index"]}\n' for r in model['bindings'])
    text += f'''ALIGN 8
PUBLIC boom_normal_protection_domains_plan
boom_normal_protection_domains_plan DWORD 04D4F4450h,1,80,32,{count},{model['binding_count']}
 QWORD OFFSET npd_domains,OFFSET npd_bindings,OFFSET npd_return_roots,OFFSET boom_provider_access_pool
 DWORD {count},0
 QWORD 0,0
'''
    factory = _unsigned_factory(model)
    if model['signed_factory_implemented']:
        factory = factory.replace('npdf_bad:\n', 'npdf_oom:\n mov DWORD PTR [rbx],3\n jmp npdf_zero\nnpdf_bad:\n')
    text += factory + '\n' + engine_fragment.rstrip() + '\nEND\n'
    return text


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('plan', 'source', 'source-verification', 'classes', 'methods'):
        parser.add_argument('--' + name, type=Path, required=True)
        parser.add_argument('--' + name + '-sha256', required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--runtime-index', type=Path, help='Explicit actual type/tag index enables signed factories')
    parser.add_argument('--runtime-index-sha256')
    args = parser.parse_args()
    root = installed_root()
    output = args.output.resolve()
    check(output.is_relative_to(root / '.boom') and not output.exists(), 'Only fresh ignored output in installed project')
    inputs = [checked(getattr(args, name), getattr(args, name + '_sha256'))
              for name in ('plan', 'source', 'source_verification', 'classes', 'methods')]
    plan = json.loads(args.plan.read_text(encoding='utf-8'))
    check(bool(args.runtime_index) == bool(args.runtime_index_sha256), 'Runtime index and SHA256 must be supplied together')
    required = dict(REQUIRED_METHODS, **(SIGNED_METHODS if args.runtime_index else {}))
    names = {r[0] for r in required.values()} | {'jdk/internal/loader/ClassLoaders'}
    classes = []
    with args.classes.open('rb') as stream:
        for line in stream:
            if any(('"name":"' + n + '"').encode() in line for n in names):
                row = json.loads(line)
                if row['name'] in names:
                    classes.append(row)
    check({r['name'] for r in classes} == names, 'Required original Class index incomplete')
    owned = {mid for c in classes for mid in c['method_ids']}
    methods = []
    with args.methods.open('rb') as stream:
        for line in stream:
            ident = int(line[6:line.index(b',')])
            if ident > max(owned):
                break
            if ident in owned:
                methods.append(json.loads(line))
    needed = {r['id'] for r in methods if (r['symbol']['owner'], r['symbol']['name'], r['symbol']['descriptor']) in required.values()}
    selection = selected_facts(args.source, needed, {c['id'] for c in classes})
    full = json.loads(args.source_verification.read_text(encoding='utf-8'))
    check(full['verified'] and full['closure_manifest_sha256'] == inputs[1]['digest']['sha256'], 'Original source/fullV binding differs')
    arrays, signers = None, None
    if args.runtime_index:
        inputs.append(checked(args.runtime_index, args.runtime_index_sha256))
        arrays = array_facts(args.runtime_index)
        signers, signer_inputs = signer_facts(plan)
        inputs += signer_inputs
    model = metadata(plan, classes, methods, selection, full, runtime_arrays=arrays, signer_metadata=signers)
    fragment = root / 'native/providers/normal_protection_domains.asm.inc'
    inputs += [artifact(Path(__file__)), artifact(fragment)]
    assembly = render(model, fragment.read_text(encoding='utf-8'))
    for ref in inputs:
        check(artifact(ref['path']) == ref, 'Source input changed during preparation')
    output.mkdir(parents=True, exist_ok=False)
    target = output / 'normal-protection-domains.asm'
    target.write_text(assembly, encoding='utf-8', newline='\n')
    model.update(inputs=inputs, assembly=artifact(target), SourceV_ML64_LINK_or_VM_executed=False)
    with (output / 'source-model.json').open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(model, stream, indent=2)
        stream.write('\n')
    print(json.dumps(dict(source_model=artifact(output / 'source-model.json'), assembly=artifact(target),
        signed_domains_pending=model['signed_domain_indices'], ready_for_full_link=model['ready_for_full_link'])))


if __name__ == '__main__':
    main()
