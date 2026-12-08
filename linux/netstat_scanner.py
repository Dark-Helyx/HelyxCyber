'''
This section's primary purpose is to identify and notify you of possible backdoors found in the netstat.txt file created in start.py.
It will also aim to trace each backdoor to its absolute path, allowing easy termination of the file.


Currently a work in progress, working on debugging.
'''

import os
import re
count = -1

backdoors = ["vsftpd", "nc", "nc-traditional", "netcat", "ncat", "nmap", "apache2", "php", "mysql", "sql", "john", "john-data", "john-the-ripper", "hashcat", "mimikatz", "python3", "ssh", "sshd", "nginx", "squid"]
# ---Note that additional backdoors will be added.---
with open("netstat.txt", "r", encoding="utf-8") as file:
    text = file.read()

# Create a regex pattern for whole words, ignoring case
pattern = r"\b(" + "|".join(re.escape(word) for word in backdoors) + r")\b"
matches = re.findall(pattern, text, flags=re.IGNORECASE)
for i in matches:
    for j in matches:
        count += 1
        if i == j:
            matches.pop(count)
print(f"Found {len(matches)} possible backdoors:", matches)

