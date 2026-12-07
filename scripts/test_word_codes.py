import os
from pathlib import Path
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'smsc-mcp'))
import server


class WordCodesTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)
        env = patch.multiple(server, STATE_DIR=tmp.name, CODE_FORMAT='words', CODE_TTL=300)
        env.start()
        self.addCleanup(env.stop)
        self.messages = []
        provider = patch.object(server.smsc, 'send', side_effect=lambda phone, text: self.messages.append(text))
        provider.start()
        self.addCleanup(provider.stop)

    def issue(self, cid='own-call'):
        result = server.call_sms_send_code(cid, '+79991112244')
        self.assertTrue(result['accepted'])
        text = self.messages[-1]
        code = text.removeprefix('Код: ')
        self.assertRegex(code, r'^[а-яё]+ [а-яё]+$')
        self.assertNotIn(code, str(result))
        self.assertNotIn(code, (self.path / 'codes.json').read_text())
        self.assertEqual(os.stat(self.path / 'codes.json').st_mode & 0o777, 0o600)
        return code

    def test_words_are_call_bound_normalized_and_single_use(self):
        code = self.issue()
        self.assertFalse(server.call_sms_verify_code('another-call', code)['verified'])
        formatted = '   '.join(code.upper().split()) + '!'
        self.assertTrue(server.call_sms_verify_code('own-call', formatted)['verified'])
        self.assertFalse(server.call_sms_verify_code('own-call', code)['verified'])

    def test_only_one_parallel_verification_can_succeed(self):
        code = self.issue()
        with ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(lambda _: server.call_sms_verify_code('own-call', code)['verified'], range(8)))
        self.assertEqual(outcomes.count(True), 1)

    def test_resend_invalidates_the_previous_words(self):
        old = self.issue()
        new = self.issue()
        self.assertNotEqual(old, new)
        self.assertFalse(server.call_sms_verify_code('own-call', old)['verified'])
        self.assertTrue(server.call_sms_verify_code('own-call', new)['verified'])

    def test_expired_code_is_not_accepted(self):
        with patch.object(server.time, 'time', return_value=100):
            code = self.issue()
        with patch.object(server.time, 'time', return_value=100 + server.CODE_TTL):
            self.assertEqual(server.call_sms_verify_code('own-call', code)['error'], 'expired')

    def test_existing_digit_code_is_still_valid_when_switching_to_words(self):
        with patch.object(server, 'CODE_FORMAT', 'digits'):
            self.assertTrue(server.call_sms_send_code('numeric-call', '+79991112244')['accepted'])
        digits = self.messages[-1].removeprefix('Код: ')
        self.assertRegex(digits, r'^[0-9]+$')
        self.assertTrue(server.call_sms_verify_code('numeric-call', digits)['verified'])

    def test_provider_error_does_not_echo_secret_or_store_a_code(self):
        def fail(_phone, message):
            raise server.smsc.SmscError(message)
        with patch.object(server.smsc, 'send', side_effect=fail):
            out = server.call_sms_send_code('failed-call', '+79991112244')
        self.assertEqual(out, {'ok': False, 'error': 'smsc_delivery_not_confirmed'})
        self.assertFalse((self.path / 'codes.json').exists())

    def test_attempt_limit_uses_same_lock_for_word_codes(self):
        self.issue()
        for _ in range(server.MAX_ATTEMPTS - 1):
            self.assertEqual(server.call_sms_verify_code('own-call', 'неверный ответ')['error'], 'mismatch')
        self.assertEqual(server.call_sms_verify_code('own-call', 'неверный ответ')['error'], 'locked')
