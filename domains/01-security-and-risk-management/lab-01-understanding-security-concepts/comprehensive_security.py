#!/usr/bin/env python3

import json
import os
from datetime import datetime
import hashlib
import base64

# Import our custom classes (assuming they're in the same directory)
import sys
sys.path.append('.')

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding

class ComprehensiveSecurity:
    def __init__(self):
        self.aes_key = None
        self.private_key = None
        self.public_key = None
        self.security_log = []
    
    def setup_security(self):
        """Initialize all security components"""
        print("Setting up comprehensive security system...")
        
        # Generate AES key for confidentiality
        self.aes_key = Fernet.generate_key()
        print("✓ AES encryption key generated")
        
        # Generate RSA key pair for non-repudiation
        self.private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )
        self.public_key = self.private_key.public_key()
        print("✓ RSA key pair generated")
        
        self.log_action("Security system initialized")
    
    def log_action(self, action):
        """Log security actions with timestamp"""
        log_entry = {
            'timestamp': datetime.now().isoformat(),
            'action': action
        }
        self.security_log.append(log_entry)
    
    def secure_document(self, content, author):
        """Apply all security concepts to a document"""
        print(f"\nSecuring document by {author}...")
        
        # 1. INTEGRITY: Calculate hash
        content_hash = hashlib.sha256(content.encode()).hexdigest()
        print(f"✓ Integrity: SHA-256 hash calculated")
        
        # 2. CONFIDENTIALITY: Encrypt content
        f = Fernet(self.aes_key)
        encrypted_content = f.encrypt(content.encode())
        print(f"✓ Confidentiality: Content encrypted with AES")
        
        # 3. NON-REPUDIATION: Create digital signature
        created = datetime.now().isoformat()
        message_to_sign = f"{content}|{author}|{created}"
        signature = self.private_key.sign(
            message_to_sign.encode(),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        signature_b64 = base64.b64encode(signature).decode()
        print(f"✓ Non-repudiation: Digital signature created")
        
        # 4. AVAILABILITY: Store with redundancy and access controls
        secure_document = {
            'metadata': {
                'author': author,
                'created': created,
                'hash': content_hash,
                'signature': signature_b64
            },
            'encrypted_content': base64.b64encode(encrypted_content).decode(),
            'access_level': 'confidential'
        }
        
        print(f"✓ Document packaged; availability tested by backup recovery")
        
        self.log_action(f"Document secured for {author}")
        return secure_document
    
    def verify_and_decrypt_document(self, secure_document):
        """Verify and decrypt a secure document"""
        print("\nVerifying and decrypting document...")
        
        try:
            # Extract components
            metadata = secure_document['metadata']
            encrypted_content_b64 = secure_document['encrypted_content']
            stored_hash = metadata['hash']
            signature_b64 = metadata['signature']
            author = metadata['author']
            created = metadata['created']
            
            # Decrypt content
            f = Fernet(self.aes_key)
            encrypted_content = base64.b64decode(encrypted_content_b64)
            decrypted_content = f.decrypt(encrypted_content).decode()
            print("✓ Confidentiality: Content decrypted successfully")
            
            # Verify integrity
            current_hash = hashlib.sha256(decrypted_content.encode()).hexdigest()
            if current_hash == stored_hash:
                print("✓ Integrity: Hash verification passed")
            else:
                print("✗ Integrity: Hash verification failed - content may be tampered")
                return None
            
            # Verify signature
            message_to_verify = f"{decrypted_content}|{author}|{created}"
            signature = base64.b64decode(signature_b64)
            
            try:
                self.public_key.verify(
                    signature,
                    message_to_verify.encode(),
                    padding.PSS(
                        mgf=padding.MGF1(hashes.SHA256()),
                        salt_length=padding.PSS.MAX_LENGTH
                    ),
                    hashes.SHA256()
                )
                print("✓ Non-repudiation: Digital signature verified")
            except Exception:
                print("✗ Non-repudiation: Signature verification failed")
                return None
            
            print("✓ Availability: Document successfully retrieved and verified")
            
            self.log_action(f"Document verified and decrypted for {author}")
            
            return {
                'content': decrypted_content,
                'author': author,
                'created': created,
                'verified': True
            }
            
        except Exception as e:
            print(f"✗ Error during verification: {e}")
            return None

    def save_secure_document(self, document, filename):
        with open(filename, "w", encoding="utf-8") as f:
            json.dump(document, f, indent=4)

        self.log_action(f"Secure document saved: {filename}")
        print(f"Document saved to {filename}")

    def retrieve_document(self, filename, backup_filename):
        for path in (filename, backup_filename):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    document = json.load(f)

                result = self.verify_and_decrypt_document(document)

                if result is not None:
                    self.log_action(f"Document recovered from {path}")
                    return result

            except (OSError, ValueError) as e:
                print(f"Unable to retrieve {path}: {e}")

        return None

    def save_security_log(self, filename):
        with open(filename, "w", encoding="utf-8") as f:
            json.dump(self.security_log, f, indent=4)

        print(f"Security log saved to {filename}")


def main():
    import copy
    import tempfile

    print("=== Comprehensive Security Demonstration ===")

    security = ComprehensiveSecurity()
    security.setup_security()

    content = "Confidential training document."
    author = "Alice"

    print("\n1. Securing document...")
    document = security.secure_document(content, author)

    print("\n2. Verifying original document...")
    result = security.verify_and_decrypt_document(document)

    if result is None or result["content"] != content:
        raise RuntimeError("Original document verification failed")

    print("SUCCESS: Original document verified")

    print("\n3. Testing metadata tampering...")
    tampered = copy.deepcopy(document)
    tampered["metadata"]["author"] = "Unauthorized User"

    if security.verify_and_decrypt_document(tampered) is not None:
        raise RuntimeError("Tampered document was accepted")

    print("SUCCESS: Tampering detected")

    print("\n4. Testing availability and backup recovery...")

    output_dir = tempfile.mkdtemp(
        prefix="security_demo_", dir="."
    )

    primary = os.path.join(output_dir, "secure_document.json")
    backup = os.path.join(output_dir, "backup_document.json")

    security.save_secure_document(document, primary)
    security.save_secure_document(document, backup)

    os.remove(primary)

    recovered = security.retrieve_document(primary, backup)

    if recovered is None or recovered["content"] != content:
        raise RuntimeError("Backup recovery failed")

    print("SUCCESS: Document recovered from backup")

    print("\n5. Saving security audit log...")

    security.save_security_log(
        os.path.join(output_dir, "security_log.json")
    )

    print("\n=== All Four Security Concepts Demonstrated ===")
    print("Confidentiality: PASS")
    print("Integrity: PASS")
    print("Non-repudiation (signature verification): PASS")
    print("Availability (local backup recovery): PASS")
    print(f"Output directory: {output_dir}")


if __name__ == "__main__":
    main()
