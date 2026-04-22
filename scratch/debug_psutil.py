import psutil
import os

target = os.path.abspath('target_folder').lower()
if not target.endswith(os.sep):
    target += os.sep

print(f"Monitoring: {target}")

# Create a test file and hold it open
f = open('target_folder/debug_test.txt', 'w')
print("Created debug_test.txt and holding it open...")

found = False
for proc in psutil.process_iter(['pid', 'name']):
    try:
        files = proc.open_files()
        for of in files:
            path = os.path.abspath(of.path).lower()
            if path.startswith(target):
                print(f"FOUND: PID {proc.info['pid']} ({proc.info['name']}) holding {path}")
                found = True
    except (psutil.AccessDenied, psutil.NoSuchProcess):
        continue

if not found:
    print("Could not find any processes holding files in the target folder.")

f.close()
os.remove('target_folder/debug_test.txt')
