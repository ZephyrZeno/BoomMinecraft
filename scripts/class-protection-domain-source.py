"""Pure Class.getProtectionDomain0 source renderer and ABI3 domain lookup.

No path/UID-specific projection or .boom dependency is part of the API. The
caller supplies raw Class declarations, the actual admitted ABI3 Access source,
the normal native adapter and the separately pinned kernel text. Source/loader/
epoch and full graph admission remain the enclosing build's responsibility.
"""
import hashlib
import re


def project(class_row, original_Class, original_methods):
    if class_row['name'] != 'java/lang/Class' or class_row['origin']['loader'] != 'bootstrap' or class_row['origin']['source_id'] != 'jdk:java.base':
        raise ValueError('Original bootstrap java.lang.Class required')
    digest = hashlib.sha256(original_Class).hexdigest()
    if digest != class_row['origin']['sha256']:
        raise ValueError('Original Class bytes changed')
    name, methods = original_methods(original_Class)
    if name != class_row['name'] or len(methods) != len(class_row['method_ids']):
        raise ValueError('Original Class method inventory differs')
    selected = [(uid, m) for uid, m in zip(class_row['method_ids'], methods)
                if m['name'] == 'getProtectionDomain0' and m['descriptor'] == '()Ljava/security/ProtectionDomain;']
    if len(selected) != 1:
        raise ValueError('Exact original native declaration required')
    uid, method = selected[0]
    if method['access'] != 0x102 or method['code'] is not None:
        raise ValueError('Private instance native ABI changed')
    return dict(method=uid, class_id=class_row['id'], owner=name, class_sha256=digest,
        name=method['name'], descriptor=method['descriptor'], access=method['access'], code_sha256=None, operation=0)


def access_helpers(access_source):
    result, inverse = [], []
    for name in ('nac_pool_valid', 'nac_domain_type', 'nac_acquire_shared', 'nac_release_shared'):
        match = re.search(r'(?m)^' + name + r' PROC[^\n]*\n', access_source)
        if match is None:
            raise ValueError('Missing original Access helper ' + name)
        end = access_source.index(name + ' ENDP', match.end()) + len(name + ' ENDP')
        old = access_source[match.start():end]
        new = re.sub(r'\bnac_', 'cpd_', old)
        if re.sub(r'\bcpd_', 'nac_', new) != old:
            raise ValueError('Exact helper source inverse differs')
        result.append(new)
        inverse.append(dict(name=name, original=old, replacement=new, exact_inverse=True))
    if 'cmp DWORD PTR [rcx+4],3' not in inverse[0]['original'] or 'cmp QWORD PTR [rcx+168],0\n    je nac_pool_bad' not in inverse[0]['original']:
        raise ValueError('Actual ABI3 validator and immutable alias slot required')
    return '\n\n'.join(result), inverse


def render(native, access_source, kernel, native_adapter):
    if native['name'] != 'getProtectionDomain0' or native['descriptor'] != '()Ljava/security/ProtectionDomain;' or native['access'] != 0x102 or native['operation'] != 0:
        raise ValueError('Exact projected native required')
    pool, service = 'boom_class_protection_domain_pool', 'boom_class_protection_domain_service'
    procs = {'boom_class_ensure32', 'boom_trace_enter', 'boom_trace_leave', service}
    data = {pool, 'boom_trace_pool', 'boom_class' + str(native['class_id']), 'boom_trace_method' + str(native['method'])}
    adapter = 'OPTION CASEMAP:NONE\n' + ''.join('EXTERN ' + n + ':' + ('PROC' if n in procs else 'BYTE') + '\n' for n in sorted(procs | data))
    # Publish the two entries around the unchanged standard ABI3 native adapter.
    adapter += f"PUBLIC boom_m{native['method']}\nPUBLIC boom_m{native['method']}_native\n" + native_adapter(native['method'], native['class_id'], pool, service, 0) + '\nEND\n'
    helpers, inverse = access_helpers(access_source)
    body = 'OPTION CASEMAP:NONE\nEXTERN boom_java_class_pool:BYTE\nEXTERN boom_provider_access_pool:BYTE\n'
    body += '.const\nALIGN 8\nPUBLIC ' + pool + '\n' + pool + ' DWORD 044504C43h,1,64,0\n QWORD OFFSET boom_java_class_pool,OFFSET boom_provider_access_pool\n QWORD 0,0,0,0\n.code\n'
    body += helpers + '\n' + kernel + '\nEND\n'
    return {'class-protection-domain-native': adapter, 'class-protection-domain-service': body}, dict(native=native,
        pool_bytes=64,pool_ABI=1,helper_source_inverses=inverse,normal_Frame_flags32_unchanged=True,
        primitive_void_and_all_arrays_native_null=True,ordinary_domain_from_ABI3_owner_alias=True,
        Class_mirror_PD_field_read_or_written=False,public_Class_allPerm_fallback_implemented=False,
        additional_oop_roots=[],represented_Class_initialized=False,automatic_GC_or_new_domain_publication=False)
