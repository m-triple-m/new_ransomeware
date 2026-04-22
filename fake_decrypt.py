import os
import argparse

def remove_locked_extension(target_folder: str):
    """
    Simulate decrypting files by simply removing the '.locked' extension.
    Note: Since the fake ransomware overwrites the content, this does NOT
    restore the original data. It just resets the file names for testing.
    """
    restored_count = 0
    for root, dirs, files in os.walk(target_folder):
        for file in files:
            file_path = os.path.join(root, file)
            if file_path.endswith(".locked"):
                new_path = file_path[:-7]  # remove .locked
                os.rename(file_path, new_path)
                print(f"[RESTORED NAME] {new_path}")
                restored_count += 1
                
    print("=" * 60)
    print(f"  Decryption finished. Resumed {restored_count} files.")
    print("  Note: Original contents were overwritten by the fake ransomware.")
    print("=" * 60)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Simulate ransomware decryption (removes .locked extensions).")
    parser.add_argument("folder", type=str, help="The target folder to decrypt")
    args = parser.parse_args()

    target_path = os.path.abspath(args.folder)
    if not os.path.isdir(target_path):
        print(f"Error: Target directory '{target_path}' does not exist.")
        exit(1)

    remove_locked_extension(target_path)
