"""Source-qualified native query core. Does not bind a Java native entry yet.

The compiler recovers original policy constants/declarations and emits EQU
metadata; address lookup, deduplication, stable ordering and ownership run in
ASM. A successful core result is not a Java InetAddress[] or game launch.
"""
from pathlib import Path
import importlib.util

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location('resolver_query_' + name, ROOT / 'scripts' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


A = load('original-source-delta')
need = A.require
KERNEL = ROOT / 'native/providers/inet_resolver_query.asm.inc'
POLICY = 'java/net/spi/InetAddressResolver$LookupPolicy'
FLAGS = ('IPV4', 'IPV6', 'IPV4_FIRST', 'IPV6_FIRST')
REFERENCES = {
    'Inet4AddressImpl.c': '0501d7501827f229362971efaa394486dbc4a9ca942adcdfb5e5125277a8d3f3',
    'Inet6AddressImpl.c': 'f1d44b786f7406900da56845365b5069b6a515d50bfba4dd21916488ccf4fd5b',
    'net_util.c': '44a9b56b83f0de78e40f2ac69608b0d991c518c227df7163ca97544c3230926e',
}
DECLARATIONS = (
    ('java/net/Inet4AddressImpl', '(Ljava/lang/String;)[Ljava/net/InetAddress;'),
    ('java/net/Inet6AddressImpl', '(Ljava/lang/String;I)[Ljava/net/InetAddress;'),
)


def original(sources, name, inputs):
    host = sources.lookup('bootstrap', name)
    need(host is not None, 'Original bootstrap class required')
    origin = host['origin']
    need(origin['loader'] == 'bootstrap' and origin['source_id'] == 'jdk:java.base'
         and origin['java_class_major'] == 65 and not origin.get('generated')
         and not origin.get('transformed'), 'Untransformed Java21 bootstrap source required')
    raw = sources.raw(host)
    need(raw.name == name and len(raw.methods) == len(host['method_ids']), 'Complete original method order required')
    _, backing = A.original_class(sources.summary, host)
    inputs.extend(backing)
    return host, raw


def qualify(sources, refs):
    need(set(refs) == set(REFERENCES), 'Exact native reference set required')
    inputs = []
    for name, digest in REFERENCES.items():
        A.checked(refs[name])
        need(refs[name]['digest']['sha256'] == digest, 'Pinned original native semantics required: ' + name)
        inputs.append(refs[name])
    host, raw = original(sources, POLICY, inputs)
    flags = {}
    for name in FLAGS:
        rows = [field for field in raw.fields if field['name'] == name]
        need(len(rows) == 1, 'Unique policy field required')
        field = rows[0]
        index = field['constant_value']
        need(field['descriptor'] == 'I' and field['access'] == 0x19
             and type(index) is int and 0 < index < len(raw.cp), 'Original public static final int ConstantValue required')
        tag, value = raw.cp[index]
        need(tag == 3 and len(value) == 4, 'Integer ConstantValue required')
        flags[name] = int.from_bytes(value, 'big', signed=True)
    need(len(set(flags.values())) == 4 and all(0 < value <= 0x40000000 and value & (value - 1) == 0
                                             for value in flags.values()), 'Four distinct positive single-bit policy flags required')
    policy = dict(class_id=host['id'], source_sha256=host['origin']['sha256'], flags=flags)
    declarations = []
    for owner, desc in DECLARATIONS:
        host, raw = original(sources, owner, inputs)
        rows = [(uid, method) for uid, method in zip(host['method_ids'], raw.methods)
                if (method['name'], method['descriptor']) == ('lookupAllHostAddr', desc)]
        need(len(rows) == 1, 'Unique original resolver declaration required')
        uid, method = rows[0]
        need(method['access'] == 0x102 and raw.code(method) is None, 'Original private native without Code required')
        declarations.append(dict(owner=owner, class_id=host['id'], method=uid, descriptor=desc,
                                 access=method['access'], source_sha256=host['origin']['sha256']))
    return dict(verified=True, rule='original_windows_resolver_query_core_v1', policy=policy,
        declarations=declarations, Java_native_entries_bound=False, managed_objects_constructed=False,
        semantics=dict(hints='AI_CANONNAME with AF_INET/AF_INET6/AF_UNSPEC',
            unique='family + validated native address length + address bytes; first IPv6 scope retained',
            order='stable provider order or stable IPv6-first / IPv4-first; IPv6-first wins both bits',
            malformed_provider='non-IPv4/IPv6, nonstandard sockaddr length, family mismatch, null address or cycle: status3',
            capacity='one zeroed native buffer, 40 bytes per original OS row; count <= INT_MAX',
            lifetime='retain existing NETM owner through freeaddrinfo; no new startup/cleanup reference',
            concurrent='independent request/result, thread-safe OS heap and retained NETM lease; not shared-result safe',
            failure='nonzero status, original OS code and GetLastError, no fabricated successful answer',
            release='idempotent owner-thread release; HeapFree failure retains allocation for retry'),
        inputs=[*inputs, A.artifact(__file__), A.artifact(KERNEL)],
        Source_only=True, Native_executed=False, full_game_ready=False)


def assembly(proof):
    need(proof.get('verified') and proof.get('rule') == 'original_windows_resolver_query_core_v1'
         and proof.get('Java_native_entries_bound') is False, 'Qualified query core, not a Java native replacement, required')
    flags = proof['policy']['flags']
    need(set(flags) == set(FLAGS) and len(set(flags.values())) == 4
         and all(type(v) is int and 0 < v <= 0x40000000 and v & (v - 1) == 0 for v in flags.values()),
         'Exact independent policy bits required')
    return ('option casemap:none\n' + ''.join('DNSQ_' + name + ' EQU ' + str(flags[name]) + '\n' for name in FLAGS)
            + KERNEL.read_text('utf8') + '\nEND\n')
