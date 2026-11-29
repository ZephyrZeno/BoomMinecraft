"""Pure original AccessController native adapter; reuse the frozen Class-PD service."""
import hashlib


def project(class_row, raw, original_methods):
    if (class_row['name'],class_row['origin']['loader'],class_row['origin']['source_id']) != ('java/security/AccessController','bootstrap','jdk:java.base'):
        raise ValueError('Original bootstrap AccessController required')
    sha=hashlib.sha256(raw).hexdigest()
    if sha!=class_row['origin']['sha256']:
        raise ValueError('Original AccessController bytes changed')
    name,methods=original_methods(raw)
    if name!=class_row['name']or len(methods)!=len(class_row['method_ids']):
        raise ValueError('Original method inventory differs')
    found=[(uid,m)for uid,m in zip(class_row['method_ids'],methods)
           if m['name']=='getProtectionDomain'and m['descriptor']=='(Ljava/lang/Class;)Ljava/security/ProtectionDomain;']
    if len(found)!=1 or found[0][1]['access']!=0x10a or found[0][1]['code']is not None:
        raise ValueError('Exact private static native declaration required')
    uid,m=found[0]
    return dict(method=uid,class_id=class_row['id'],owner=name,class_sha256=sha,name=m['name'],
                descriptor=m['descriptor'],access=m['access'],code_sha256=None,operation=0)


def render(native,native_adapter):
    if (native['owner'],native['name'],native['descriptor'],native['access'],native['code_sha256'],native['operation']) != (
        'java/security/AccessController','getProtectionDomain','(Ljava/lang/Class;)Ljava/security/ProtectionDomain;',0x10a,None,0):
        raise ValueError('Projected static Class parameter native required')
    pool,service='boom_class_protection_domain_pool','boom_class_protection_domain_service'
    procs={'boom_class_ensure32','boom_trace_enter','boom_trace_leave',service}
    data={pool,'boom_trace_pool','boom_class'+str(native['class_id']),'boom_trace_method'+str(native['method'])}
    text='OPTION CASEMAP:NONE\n'+''.join('EXTERN '+n+':'+('PROC'if n in procs else'BYTE')+'\n'for n in sorted(procs|data))
    text+=f"PUBLIC boom_m{native['method']}\nPUBLIC boom_m{native['method']}_native\n"
    text+=native_adapter(native['method'],native['class_id'],pool,service,0)+'\nEND\n'
    return text
