#!/usr/bin/env python3

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key
import base64
import os
from datetime import datetime

class DigitalSignature:
    def __init__(self):
        self.private_key = None
        self.public_key = None
    
    def generate_key_pair(self):
        """Generate RSA key pair for digital signatures"""
        print("Generating RSA key pair...")
        self.private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )
        self.public_key = self.private_key.public_key()
        print("Key pair generated successfully!")
        return self.private_key, self.public_key
    
    def save_keys(self, private_key_file="private_key.pem", public_key_file="public_key.pem"):
        """Save keys to PEM files"""
        if self.private_key is None or self.public_key is None:
            raise ValueError("No keys to save. Generate keys first.")
        
        # Save private key
        private_pem = self.private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        
        with os.fdopen(os.open(private_key_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(private_pem)
        
        # Save public key
        public_pem = self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        with open(public_key_file, "wb") as f:
            f.write(public_pem)
        
        print(f"Private key saved to {private_key_file}")
        print(f"Public key saved to {public_key_file}")
    
    def load_keys(self, private_key_file="private_key.pem", public_key_file="public_key.pem"):
        """Load keys from PEM files"""
        try:
            # Load private key
            with open(private_key_file, "rb") as f:
                self.private_key = load_pem_private_key(f.read(), password=None)
            
            # Load public key
            with open(public_key_file, "rb") as f:
                self.public_key = load_pem_public_key(f.read())
            
            print("Keys loaded successfully!")
        except FileNotFoundError as e:
            print(f"Error loading keys: {e}")
    
    def sign_message(self, message):
        """Create digital signature for a message"""
        if self.private_key is None:
            raise ValueError("No private key available. Generate or load keys first.")
        
        if isinstance(message, str):
            message = message.encode('utf-8')
        
        signature = self.private_key.sign(
            message,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        
        return base64.b64encode(signature).decode('utf-8')
    
    def verify_signature(self, message, signature, public_key=None):
        """Verify digital signature"""
        if public_key is None:
            public_key = self.public_key
        
        if public_key is None:
            raise ValueError("No public key available for verification.")
        
        if isinstance(message, str):
            message = message.encode('utf-8')
        
        try:
            signature_bytes = base64.b64decode(signature.encode('utf-8'))
            public_key.verify(
                signature_bytes,
                message,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            return True, "Signature is valid"
        except Exception as e:
            return False, f"Signature verification failed: {str(e)}"
    
    def sign_file(self, filename):
        """Create digital signature for a file"""
        try:
            with open(filename, "rb") as f:
                file_content = f.read()
            
            signature = self.sign_message(file_content)
            
            # Save signature to file
            signature_file = filename + ".sig"
            with open(signature_file, "w") as f:
                f.write(signature)
            
            print(f"File {filename} signed successfully. Signature saved to {signature_file}")
            return signature
        except FileNotFoundError:
            print(f"Error: File {filename} not found")
            return None
    
    def verify_file_signature(self, filename, signature_file=None):
        """Verify file signature"""
        if signature_file is None:
            signature_file = filename + ".sig"
        
        try:
            # Read file content
            with open(filename, "rb") as f:
                file_content = f.read()
            
            # Read signature
            with open(signature_file, "r") as f:
                signature = f.read().strip()
            
            is_valid, message = self.verify_signature(file_content, signature)
            return is_valid, message
        except FileNotFoundError as e:
            return False, f"File not found: {e}"

def create_signed_document(signer_name, document_content, ds):
    """Create a signed document with metadata"""
    timestamp = datetime.now().isoformat()
    
    document_data = {
        'content': document_content,
        'signer': signer_name,
        'timestamp': timestamp,
        'signature': None
    }
    
    # Create message to sign (content + metadata)
    message_to_sign = f"{document_content}|{signer_name}|{timestamp}"
    signature = ds.sign_message(message_to_sign)
    document_data['signature'] = signature
    
    return document_data, message_to_sign

def main():
    print("=== Digital Signatures and Non-Repudiation Demo ===")
    
    # Create digital signature instance
    ds = DigitalSignature()
    
    # Generate key pair
    print("\n1. Generating RSA key pair...")
    ds.generate_key_pair()
    ds.save_keys()
    
    # Test message signing
    print("\n2. Signing a message...")
    original_message = "I, Alice, agree to transfer $1000 to Bob on 2024-01-15."
    print(f"Message to sign: {original_message}")
    
    signature = ds.sign_message(original_message)
    print(f"Digital signature: {signature[:50]}...")  # Show first 50 chars
    
    # Verify signature
    print("\n3. Verifying signature...")
    is_valid, result = ds.verify_signature(original_message, signature)
    print(f"Signature verification: {result}")
    
    # Test with tampered message
    print("\n4. Testing with tampered message...")
    tampered_message = "I, Alice, agree to transfer $10000 to Bob on 2024-01-15."  # Changed amount
    is_valid, result = ds.verify_signature(tampered_message, signature)
    print(f"Tampered message: {tampered_message}")
    print(f"Signature verification: {result}")
    
    # Create and sign documents
    print("\n5. Creating signed documents...")
    
    documents = [
        ("Alice", "Contract: I agree to sell my car for $15,000 to Bob."),
        ("Bob", "Receipt: I received $15,000 from Alice for the car purchase."),
        ("Charlie", "Witness: I witnessed the transaction between Alice and Bob.")
    ]
    
    signed_documents = []
    
    for signer, content in documents:
        print(f"\nSigning document by {signer}...")
        doc_data, message_signed = create_signed_document(signer, content, ds)
        signed_documents.append((doc_data, message_signed))
        
        # Save document
        filename = f"document_{signer.lower()}.txt"
        with open(filename, "w") as f:
            f.write(f"Signer: {doc_data['signer']}\n")
            f.write(f"Timestamp: {doc_data['timestamp']}\n")
            f.write(f"Content: {doc_data['content']}\n")
            f.write(f"Signature: {doc_data['signature']}\n")
        
        print(f"Document saved as {filename}")
    
    # Verify all documents
    print("\n6. Verifying all signed documents...")
    for i, (doc_data, message_signed) in enumerate(signed_documents):
        print(f"\nVerifying document by {doc_data['signer']}:")
        is_valid, result = ds.verify_signature(message_signed, doc_data['signature'])
        print(f"  Verification result: {result}")
        
        if is_valid:
            print(f"  Signature valid for the demo key; claimed author: {doc_data['signer']}")
            print(f"  Signed at: {doc_data['timestamp']}")
    
    # Test file signing
    print("\n7. Testing file signing...")
    test_file = "important_contract.txt"
    with open(test_file, "w") as f:
        f.write("IMPORTANT CONTRACT\n")
        f.write("=================\n")
        f.write("This contract is between Alice and Bob.\n")
        f.write("Terms: Car sale for $15,000\n")
        f.write("Date: 2024-01-15\n")
        f.write("Signatures required from both parties.\n")
    
    # Sign the file
    ds.sign_file(test_file)
    
    # Verify file signature
    is_valid, result = ds.verify_file_signature(test_file)
    print(f"File signature verification: {result}")
    
    # Demonstrate key management
    print("\n8. Demonstrating key management...")
    
    # Create a new instance and load keys
    ds2 = DigitalSignature()
    ds2.load_keys()
    
    # Verify signature with loaded keys
    test_message = "Test message for key verification"
    test_signature = ds.sign_message(test_message)
    is_valid, result = ds2.verify_signature(test_message, test_signature)
    print(f"Verification with loaded keys: {result}")
    
    print("\n=== Non-Repudiation Implementation Complete ===")
    print("\nKey Points:")
    print("- Digital signatures support non-repudiation with trusted identity and key control")
    print("- Private key is used for signing (must be kept secret)")
    print("- Public key is used for verification (can be shared)")
    print("- Any tampering with the message invalidates the signature")
    print("- A self-reported timestamp is not trusted timestamp evidence")

if __name__ == "__main__":
    main()
