"""A release cannot proceed when a required CI job is absent or not successful."""

from scripts.check_release_gates import ALWAYS_RUN, REQUIRED, validate_gates
from tests.support import ToolTestCase


def successful():
    results = {name: {'result': 'success'} for name in REQUIRED}
    results['dispatch-integrity']['outputs'] = {'mode': 'full'}
    return results


def documentation_results():
    results = {name: {'result': 'skipped'} for name in REQUIRED}
    results['dispatch-integrity'] = {'result': 'success', 'outputs': {'mode': 'docs'}}
    for name in ALWAYS_RUN:
        results[name] = {'result': 'success'}
    return results


def image_results(mode):
    result = 'skipped' if mode == 'docs' else 'success'
    return {
        'change-scope': {'result': 'success', 'outputs': {'mode': mode}},
        'image-security-amd64': {'result': result},
        'image-security-arm64': {'result': result},
    }


class ReleaseGatesTest(ToolTestCase):
    def test_all_successful_gates_are_accepted(self):
        validate_gates(successful())

    def test_every_unsuccessful_gate_blocks_release(self):
        for result in ['failure', 'cancelled', 'skipped', '', None]:
            with self.subTest(result=result):
                for gate in sorted(REQUIRED):
                    with self.subTest(gate=gate):
                        results = successful()
                        results[gate]['result'] = result
                        with self.assertRaisesRegex(ValueError, 'did not succeed'):
                            validate_gates(results)

    def test_omitted_gate_is_not_treated_as_success(self):
        results = successful()
        results.pop('browser-fonts')
        with self.assertRaisesRegex(ValueError, 'every required gate'):
            validate_gates(results)

    def test_documentation_only_permits_deliberate_skips(self):
        validate_gates(documentation_results())

    def test_documentation_cannot_hide_unexpected_job_results(self):
        for result in ['failure', 'cancelled', 'success', '', None]:
            with self.subTest(result=result):
                for gate in sorted(REQUIRED - {'dispatch-integrity'} - ALWAYS_RUN):
                    with self.subTest(gate=gate):
                        results = documentation_results()
                        results[gate]['result'] = result
                        with self.assertRaises(ValueError):
                            validate_gates(results)

    def test_lint_is_required_for_every_change_scope(self):
        assert ALWAYS_RUN == {'lint'}
        assert ALWAYS_RUN <= REQUIRED

    def test_documentation_still_requires_always_run_gates(self):
        for result in ['skipped', 'failure', 'cancelled', '', None]:
            with self.subTest(result=result):
                for gate in sorted(ALWAYS_RUN):
                    with self.subTest(gate=gate):
                        results = documentation_results()
                        results[gate]['result'] = result
                        with self.assertRaisesRegex(ValueError, 'did not succeed'):
                            validate_gates(results)

    def test_unknown_scope_cannot_pass(self):
        for mode in ['', 'unknown', None]:
            with self.subTest(mode=mode):
                results = successful()
                results['dispatch-integrity']['outputs']['mode'] = mode
                with self.assertRaises(ValueError):
                    validate_gates(results)

    def test_documentation_requires_successful_classification(self):
        for result in ['skipped', 'failure', 'cancelled']:
            with self.subTest(result=result):
                results = documentation_results()
                results['dispatch-integrity']['result'] = result
                with self.assertRaises(ValueError):
                    validate_gates(results)

    def test_image_gate_uses_the_same_explicit_scope_contract(self):
        for mode in ['docs', 'full']:
            with self.subTest(mode=mode):
                validate_gates(image_results(mode), kind='images')

    def test_image_gate_rejects_every_failure(self):
        for mode in ['docs', 'full']:
            with self.subTest(mode=mode):
                for gate in ['change-scope', 'image-security-amd64', 'image-security-arm64']:
                    with self.subTest(gate=gate):
                        for result in ['failure', 'cancelled']:
                            with self.subTest(result=result):
                                results = image_results(mode)
                                results[gate]['result'] = result
                                with self.assertRaises(ValueError):
                                    validate_gates(results, kind='images')

    def test_image_gate_rejects_unexpected_skips_and_omitted_scans(self):
        results = image_results('full')
        results['image-security-arm64']['result'] = 'skipped'
        with self.assertRaises(ValueError):
            validate_gates(results, kind='images')
        del results['image-security-arm64']
        with self.assertRaises(ValueError):
            validate_gates(results, kind='images')
