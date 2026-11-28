#!/usr/bin/env python3

from cryptography.fernet import Fernet
import base64
import os

class AESEncryption:
    def __init__(self):
        self.key = None
    
    def generate_key(self):
        """Generate a new encryption key"""
        self.key = Fernet.generate_key()
        return self.key
    
    def save_key(self, filename="secret.key"):
        """Save the encryption key to a file"""
        with os.fdopen(os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as key_file:
            os.fchmod(key_file.fileno(), 0o600)
            key_file.write(self.key)
        print(f"Key saved to {filename}")
    
    def load_key(self, filename="secret.key"):
        """Load the encryption key from a file"""
        with open(filename, "rb") as key_file:
            self.key = key_file.read()
        return self.key
    
    def encrypt_message(self, message):
        """Encrypt a message"""
        if self.key is None:
            raise ValueError("No key available. Generate or load a key first.")
        
        f = Fernet(self.key)
        encrypted_message = f.encrypt(message.encode())
        return encrypted_message
    
    def decrypt_message(self, encrypted_message):
        """Decrypt a message"""
        if self.key is None:
            raise ValueError("No key available. Generate or load a key first.")
        
        f = Fernet(self.key)
        decrypted_message = f.decrypt(encrypted_message)
        return decrypted_message.decode()
    
    def encrypt_file(self, filename):
        """Encrypt a file"""
        if self.key is None:
            raise ValueError("No key available. Generate or load a key first.")
        
        f = Fernet(self.key)
        
        with open(filename, "rb") as file:
            file_data = file.read()
        
        encrypted_data = f.encrypt(file_data)
        
        with open(filename + ".encrypted", "wb") as file:
            file.write(encrypted_data)
        
        print(f"File {filename} encrypted successfully as {filename}.encrypted")
    
    def decrypt_file(self, filename):
        """Decrypt a file"""
        if self.key is None:
            raise ValueError("No key available. Generate or load a key first.")
        
        f = Fernet(self.key)
        
        with open(filename, "rb") as file:
            encrypted_data = file.read()
        
        decrypted_data = f.decrypt(encrypted_data)
        
        if not filename.endswith(".encrypted"):
            raise ValueError("Expected an .encrypted file")
        output_filename = filename[:-len(".encrypted")] + ".decrypted"
        with open(output_filename, "wb") as file:
            file.write(decrypted_data)
        
        print(f"File {filename} decrypted successfully as {output_filename}")

def main():
    # Create an instance of AESEncryption
    aes = AESEncryption()
    
    print("=== AES Encryption Demo ===")
    
    # Generate and save a key
    print("\n1. Generating encryption key...")
    key = aes.generate_key()
    print("Generated encryption key (not displayed)")
    aes.save_key()
    
    # Encrypt a message
    print("\n2. Encrypting a message...")
    original_message = "This is a confidential message that needs protection!"
    print(f"Original message: {original_message}")
    
    encrypted_msg = aes.encrypt_message(original_message)
    print(f"Encrypted message: {encrypted_msg}")
    
    # Decrypt the message
    print("\n3. Decrypting the message...")
    decrypted_msg = aes.decrypt_message(encrypted_msg)
    print(f"Decrypted message: {decrypted_msg}")
    
    # Verify the messages match
    if original_message == decrypted_msg:
        print("SUCCESS: Original and decrypted messages match!")
    else:
        print("ERROR: Messages do not match!")
    
    # Create a test file and encrypt it
    print("\n4. Creating and encrypting a test file...")
    test_filename = "confidential_data.txt"
    with open(test_filename, "w") as f:
        f.write("This file contains sensitive information.\n")
        f.write("Employee ID: 12345\n")
        f.write("Salary: $75,000\n")
        f.write("Synthetic reference: DEMO-001\n")
    
    print(f"Created test file: {test_filename}")
    aes.encrypt_file(test_filename)
    
    # Decrypt the file
    print("\n5. Decrypting the test file...")
    aes.decrypt_file(test_filename + ".encrypted")
    
    print("\n=== Confidentiality Implementation Complete ===")

if __name__ == "__main__":
    main()
