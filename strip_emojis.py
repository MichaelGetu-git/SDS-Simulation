import os
import re

DIR1 = r"d:\School\AI-POWERED-LUNG-DISEASE-DETECTION-AND-CLINICAL-DECISION-SUPPORT-SYSTEM\Docs\project\simulation"
DIR2 = os.path.join(DIR1, "pages")

# List of all files to process
files = []
for d in [DIR1, DIR2]:
    for f in os.listdir(d):
        if f.endswith('.py'):
            files.append(os.path.join(d, f))

# Emojis regex: we'll just match the ones we know are there or use a broad regex
# The known ones from app.py etc:
#                
remove_list = ['', '', '', '', '', '', '', '', '', '', '', '', '', '', '', '', '', '', '', '', '', '', '']

for filepath in files:
    with open(filepath, 'r', encoding='utf-8') as f:
        content = f.read()
    
    modified = False
    
    # Special handling for page_icon="SEC"
    if 'page_icon=' in content:
        content = re.sub(r'page_icon="SEC"]+"', 'page_icon="SEC"', content)
        modified = True

    # Find and replace each emoji
    for emo in remove_list:
        if emo in content:
            content = content.replace(emo, '')
            modified = True
            
    # Also fix any weird spacing left by emoji stripping, e.g. " Architecture" -> " Architecture"
    content = content.replace(" Architecture", " Architecture")
    
    if modified:
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(content)
        print(f"Stripped emojis from {os.path.basename(filepath)}")

print("Done stripping emojis.")
