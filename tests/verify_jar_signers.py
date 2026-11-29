"""Integration checks for supplied signed/one-byte-tampered build-input fixtures.

Use existing isolated fixtures; no network, key generation, or game runtime execution.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / 'scripts/verify-jar-signers.py'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('java', 'javac', 'signed-jar', 'tampered-jar', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location('jar_signer_tool', TOOL)
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    out = tool.fresh_output(args.output)
    out.mkdir(parents=True, exist_ok=False)
    results = {}
    for name, jar in [('signed', args.signed_jar), ('tampered', args.tampered_jar)]:
        command = [sys.executable, '-B', str(TOOL), '--jar', str(jar.resolve()),
                   '--java', str(args.java.resolve()), '--javac', str(args.javac.resolve()),
                   '--output', str(out / name)]
        process = subprocess.run(command, cwd=ROOT, timeout=400, check=False)
        receipt_path = out / name / 'receipt.json'
        receipt = json.loads(receipt_path.read_text(encoding='utf-8'))
        if receipt['all_inputs_unchanged_after_verification'] is not True:
            raise AssertionError('Input identity changed')
        if name == 'signed':
            if process.returncode != 0 or receipt['verified_crypto_entry_contents'] is not True:
                raise AssertionError('Signed fixture failed verification')
            if not receipt['signers'] or receipt['counts']['signed_class_entries'] == 0:
                raise AssertionError('Fixture did not actually exercise signing')
            if receipt['trust_validation_performed'] is not False:
                raise AssertionError('Unexpected trust validation claim')
        else:
            failure = receipt.get('verification_failure', {})
            if process.returncode != 65 or receipt['verified_crypto_entry_contents'] is not False or \
                    failure.get('failure_kind') != 'SecurityException' or \
                    'digest error' not in failure.get('message', ''):
                raise AssertionError('Tamper fixture was not rejected with digest SecurityException')
        results[name] = {'exit_code': process.returncode, 'receipt': tool.artifact(receipt_path)}
    # Reject output escape and accidental reuse before launching Java or writing anything.
    for invalid in [ROOT / 'java/tools/invalid-output', out]:
        try:
            tool.fresh_output(invalid)
        except ValueError:
            pass
        else:
            raise AssertionError('Invalid or existing output accepted')
    tool.write(out / 'verification.json', {'verified': True, 'cases': results,
               'fresh_scoped_output_checks': True, 'tool': tool.artifact(TOOL),
               'test_driver': tool.artifact(__file__), 'game_runtime_executed': False})
    print(json.dumps({'verified': True, 'verification': tool.artifact(out / 'verification.json')}))


if __name__ == '__main__':
    main()
