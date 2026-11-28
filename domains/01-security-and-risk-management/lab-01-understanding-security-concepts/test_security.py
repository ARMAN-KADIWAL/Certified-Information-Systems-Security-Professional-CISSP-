"""Isolated functional checks for the four lab demonstrations."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy

from aes_encryption import AESEncryption
from integrity_check import IntegrityChecker
from digital_signatures import DigitalSignature
from comprehensive_security import ComprehensiveSecurity
from cryptography.fernet import InvalidToken

ROOT = Path(__file__).resolve().parent


class SecurityTests(unittest.TestCase):
    def test_encryption_and_wrong_key(self):
        aes = AESEncryption()
        aes.generate_key()
        token = aes.encrypt_message("training data")
        self.assertEqual(aes.decrypt_message(token), "training data")
        other = AESEncryption()
        other.generate_key()
        with self.assertRaises(InvalidToken):
            other.decrypt_message(token)

    def test_hash_tampering(self):
        checker = IntegrityChecker()
        checker.store_hash("demo", checker.calculate_sha256("original"))
        self.assertTrue(checker.verify_integrity("demo", checker.calculate_sha256("original"))[0])
        self.assertFalse(checker.verify_integrity("demo", checker.calculate_sha256("changed"))[0])
        self.assertFalse(checker.verify_integrity("demo", None)[0])

    def test_signature_tampering(self):
        signer = DigitalSignature()
        signer.generate_key_pair()
        signature = signer.sign_message("original")
        self.assertTrue(signer.verify_signature("original", signature)[0])
        self.assertFalse(signer.verify_signature("changed", signature)[0])

    def test_combined_validation_and_recovery(self):
        security = ComprehensiveSecurity()
        security.setup_security()
        document = security.secure_document("test", "Alice")
        self.assertEqual(security.verify_and_decrypt_document(document)["content"], "test")
        for field in ("author", "created", "hash", "signature"):
            modified = deepcopy(document)
            modified["metadata"][field] = "changed"
            self.assertIsNone(security.verify_and_decrypt_document(modified))
        with tempfile.TemporaryDirectory() as temp:
            primary = Path(temp) / "primary.json"
            backup = Path(temp) / "backup.json"
            security.save_secure_document(document, backup)
            self.assertEqual(security.retrieve_document(primary, backup)["content"], "test")
            backup.unlink()
            self.assertIsNone(security.retrieve_document(primary, backup))

    def test_four_demos(self):
        for name in ("aes_encryption.py", "integrity_check.py", "digital_signatures.py", "comprehensive_security.py"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temp:
                output = subprocess.run([sys.executable, str(ROOT / name)], cwd=temp,
                                        check=True, capture_output=True, text=True).stdout
                if name == "aes_encryption.py":
                    path = Path(temp)
                    self.assertEqual((path / "confidential_data.txt").read_bytes(),
                                     (path / "confidential_data.txt.decrypted").read_bytes())
                    if os.name == "posix":
                        self.assertEqual((path / "secret.key").stat().st_mode & 0o777, 0o600)
                elif name == "integrity_check.py":
                    self.assertIn("Integrity compromised!", output)
                elif name == "digital_signatures.py":
                    self.assertIn("Signature is valid", output)
                    self.assertIn("Signature verification failed", output)
                else:
                    for expected in ("Original document verified", "Tampering detected",
                                     "Document recovered from backup", "Availability (local backup recovery): PASS"):
                        self.assertIn(expected, output)


if __name__ == "__main__":
    unittest.main()
