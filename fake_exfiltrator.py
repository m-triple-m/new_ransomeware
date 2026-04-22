import os
import time
import argparse
import shutil

def start_exfiltration(target_folder: str, delay: float) -> None:
    print("=" * 60)
    print("  FAKE EXFILTRATOR — Staging Sensitive Files")
    print("=" * 60)
    
    staging_dir = os.path.join(target_folder, "exfil_staging")
    if not os.path.exists(staging_dir):
        os.makedirs(staging_dir)

    print(f"\nTarget folder : {os.path.abspath(target_folder)}")
    print(f"Staging direct: {os.path.abspath(staging_dir)}")
    print(f"Delay         : {delay}s per file\n")

    staged_count = 0

    for root, _dirs, files in os.walk(target_folder):
        if "exfil_staging" in root:
            continue
            
        for filename in files:
            file_path = os.path.join(root, filename)
            
            # Simulate staging files (e.g., copying them to a hidden temp directory)
            staged_path = os.path.join(staging_dir, f"stolen_{filename}")
            
            try:
                print(f"  [STAGING]    {file_path} -> {staged_path}")
                shutil.copy2(file_path, staged_path)
                staged_count += 1
                
                # We modify the staged file to trip the watchdog "modified" event reliably
                with open(staged_path, "a") as f:
                    f.write("\n--- STAGED FOR EXFILTRATION ---")
                    
                time.sleep(delay)
            except Exception as e:
                print(f"  [ERROR]      {file_path}: {e}")

    print("=" * 60)
    print(f"  Exfiltration Staging finished. Files stolen: {staged_count}")
    print("=" * 60)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Simulate a data exfiltration attack (rapid staging).")
    parser.add_argument("folder", type=str, help="The target folder to attack")
    parser.add_argument("--delay", type=float, default=0.2, help="Delay in seconds. Use < 1.0 to trigger rapid-fire heuristics.")
    args = parser.parse_args()

    target_path = os.path.abspath(args.folder)
    if not os.path.isdir(target_path):
        print(f"Error: Target directory '{target_path}' does not exist.")
        exit(1)

    print("WARNING: This will rapidly copy files in the target directory to an exfil_staging folder.")
    confirm = input("Are you sure you want to proceed? (y/N): ")
    if confirm.lower() == 'y':
        start_exfiltration(target_path, args.delay)
    else:
        print("Attack aborted.")
