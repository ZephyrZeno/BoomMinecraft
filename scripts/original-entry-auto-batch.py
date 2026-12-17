"""Choose a compiler batch from an original Main report and its linked diagnostic bank."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


def _load(name):
    spec = spec_from_file_location('entry_auto_' + name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ENTRY = _load('original-entry-next-batch')
LAMBDA = _load('original-entry-lambda-batch')
require = ENTRY.require


def _dynamic(row, assembly):
    # Use the row only to select a verifier. The verifier checks the full
    # owner, label, original instruction, bootstrap and implementation.
    marker = f'boom_diagnostic_row{row} DWORD '
    start = assembly.find(marker)
    require(start >= 0 and assembly.find(marker, start + 1) == -1, 'Missing or duplicated diagnostic row')
    match = ENTRY.DIAG.ROW.match(assembly, start)
    require(match is not None, 'Malformed diagnostic row')
    words = [int(word) for word in match[2].split(',')]
    require(len(words) == 6 and words[0] == row, 'Diagnostic row identity differs')
    return words[1] == 3 and words[-1] == 186


def prepare(sources, selection, runs, owner, assembly, read_class, *, argc=1, max_methods=512):
    """Dispatch a factory before the ordinary method resolver sees its call-site symbol."""
    require(runs, 'Expected a Main report')
    first = next(iter(runs.values()))
    if (first['observation']['process_exit'] != 86
            or not _dynamic(ENTRY.DIAG.ROUTE.rows(first['report'])['main'], assembly)):
        return ENTRY.prepare(sources, selection, runs, owner, assembly, read_class,
                             argc=argc, max_methods=max_methods)

    nested = _load('original-nested-suppliers')
    if nested.receiver_bound(sources, selection, first['observation']['original_Context']):
        return nested.prepare(sources, selection, runs, owner, assembly, argc=argc, max_methods=max_methods)

    baseline = None
    receipts = {}
    for tag, receipt, observation, report in ENTRY._entries(runs, 86, argc):
        fields = ENTRY.DIAG.ROUTE.rows(report)
        require(not fields['distinct'] and fields['main'] == observation['main_source_row']
                == observation['first_diagnostic_row'], 'Different process and Main factory reports')
        failures = ENTRY._failures(observation, 0xb001)
        identity = observation['actual_build'], observation['actual_PE'], fields, failures
        if baseline is None:
            baseline = identity
            stop = LAMBDA.resolve(report, observation, receipt, owner, assembly, sources, selection)
        else:
            require(identity == baseline, 'Factory evidence differs across runs')
        receipts[tag] = receipt

    stop = dict(stop, corroboration=receipts, failures=failures)
    request = LAMBDA.prepare(sources, selection, stop, max_methods=max_methods)
    require(request['compiler_requests'] == LAMBDA.D.REPLAY._verified_rows(stop, request),
            'Static implementation requests differ from their original methods')
    return dict(kind='static-lambda', stop=stop, routing=stop['routing'], request=request, native=None)
