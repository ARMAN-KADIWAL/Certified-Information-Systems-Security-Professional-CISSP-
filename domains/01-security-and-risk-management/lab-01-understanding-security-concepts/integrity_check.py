#!/usr/bin/env python3

import hashlib
import os
import json
from datetime import datetime

class IntegrityChecker:
    def __init__(self):
        self.hash_database = {}
    
    def calculate_sha256(self, data):
        """Calculate SHA-256 hash of data"""
        if isinstance(data, str):
            data = data.encode('utf-8')
        
        sha256_hash = hashlib.sha256()
        sha256_hash.update(data)
        return sha256_hash.hexdigest()
    
    def calculate_file_hash(self, filename):
        """Calculate SHA-256 hash of a file"""
        sha256_hash = hashlib.sha256()
        
        try:
            with open(filename, "rb") as f:
                # Read file in chunks to handle large files
                for chunk in iter(lambda: f.read(4096), b""):
                    sha256_hash.update(chunk)
            return sha256_hash.hexdigest()
        except FileNotFoundError:
            print(f"Error: File {filename} not found")
            return None
    
    def store_hash(self, identifier, hash_value):
        """Store hash in database with timestamp"""
        self.hash_database[identifier] = {
            'hash': hash_value,
            'timestamp': datetime.now().isoformat()
        }
    
    def verify_integrity(self, identifier, current_hash):
        """Verify if current hash matches stored hash"""
        if identifier not in self.hash_database:
            return False, "No stored hash found for this identifier"
        
        stored_hash = self.hash_database[identifier]['hash']
        stored_time = self.hash_database[identifier]['timestamp']
        
        if current_hash is not None and current_hash == stored_hash:
            return True, f"Integrity verified! Hash matches (stored: {stored_time})"
        else:
            return False, f"Integrity compromised! Hash mismatch (stored: {stored_time})"
    
    def save_database(self, filename="integrity_db.json"):
        """Save hash database to file"""
        with open(filename, "w") as f:
            json.dump(self.hash_database, f, indent=2)
        print(f"Hash database saved to {filename}")
    
    def load_database(self, filename="integrity_db.json"):
        """Load hash database from file"""
        try:
            with open(filename, "r") as f:
                self.hash_database = json.load(f)
            print(f"Hash database loaded from {filename}")
        except FileNotFoundError:
            print(f"No existing database found. Starting fresh.")
    
    def display_database(self):
        """Display all stored hashes"""
        print("\n=== Integrity Database ===")
        if not self.hash_database:
            print("Database is empty")
            return
        
        for identifier, data in self.hash_database.items():
            print(f"ID: {identifier}")
            print(f"  Hash: {data['hash']}")
            print(f"  Stored: {data['timestamp']}")
            print()

def main():
    # Create an instance of IntegrityChecker
    checker = IntegrityChecker()
    
    print("=== Data Integrity Implementation Demo ===")
    
    # Test 1: Message integrity
    print("\n1. Testing message integrity...")
    original_message = "This is an important message that must not be altered."
    print(f"Original message: {original_message}")
    
    # Calculate and store hash
    message_hash = checker.calculate_sha256(original_message)
    print(f"SHA-256 hash: {message_hash}")
    checker.store_hash("important_message", message_hash)
    
    # Verify integrity (should pass)
    current_hash = checker.calculate_sha256(original_message)
    is_valid, message = checker.verify_integrity("important_message", current_hash)
    print(f"Integrity check: {message}")
    
    # Test with altered message
    print("\n2. Testing with altered message...")
    altered_message = "This is an important message that must not be changed."  # "altered" -> "changed"
    altered_hash = checker.calculate_sha256(altered_message)
    print(f"Altered message: {altered_message}")
    print(f"Altered hash: {altered_hash}")
    
    is_valid, message = checker.verify_integrity("important_message", altered_hash)
    print(f"Integrity check: {message}")
    
    # Test 2: File integrity
    print("\n3. Testing file integrity...")
    
    # Create test files
    test_files = [
        ("document1.txt", "This is the content of document 1.\nIt contains sensitive information."),
        ("document2.txt", "Document 2 content:\nFinancial data and reports."),
        ("config.txt", "server_ip=192.168.1.100\nport=8080\nssl_enabled=true")
    ]
    
    for filename, content in test_files:
        with open(filename, "w") as f:
            f.write(content)
        
        # Calculate and store file hash
        file_hash = checker.calculate_file_hash(filename)
        print(f"Created {filename} with hash: {file_hash}")
        checker.store_hash(filename, file_hash)
    
    # Verify all files
    print("\n4. Verifying file integrity...")
    for filename, _ in test_files:
        current_hash = checker.calculate_file_hash(filename)
        is_valid, message = checker.verify_integrity(filename, current_hash)
        print(f"{filename}: {message}")
    
    # Simulate file tampering
    print("\n5. Simulating file tampering...")
    with open("document1.txt", "a") as f:
        f.write("\nThis line was added by an attacker!")
    
    # Check integrity after tampering
    tampered_hash = checker.calculate_file_hash("document1.txt")
    is_valid, message = checker.verify_integrity("document1.txt", tampered_hash)
    print(f"document1.txt after tampering: {message}")
    
    # Display database
    checker.display_database()
    
    # Save database
    checker.save_database()
    
    print("\n=== Integrity Implementation Complete ===")

if __name__ == "__main__":
    main()
