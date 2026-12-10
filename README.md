**HelyxCyber — CyberPatriot Automation Scripts**

A collection of scripts designed to automate routine system hardening and administration tasks during CyberPatriot competitions. These resources have been tested in live competition environments, with AI assistance utilized in developing many of the scripts.

Disclaimer & Best Practices: Always review and understand what a script does before executing it on a competition image. Automated changes can inadvertently impact scoring, critical services, or legitimate user access if misconfigured.

**Linux Usage**

Review the Scenario: Read the virtual machine's local README and answer all forensic questions before running any automation.

Clone the Repository: Install Git (if not already present) and clone the repository:

sudo apt update && sudo apt install git -y 

git clone https://github.com/Dark-Helyx/HelyxCyber-Linux/
cd HelyxCyber-Linux/linux/


(Note: Verify the exact cloned directory name before changing directories.)

Execute Scripts: Run the desired Python script with root privileges:

sudo python3 <script_name>.py


**Windows (PowerShell) Usage**

Configure User Lists: In the same directory as the PowerShell script, create two plain-text files with one username per line:

users.txt — All authorized users (including administrators).

admins.txt — Only authorized administrators.

Run the Script: Open PowerShell as Administrator, navigate to the script's directory, and execute the .ps1 file:

.\<script_name>.ps1

(Note: If script execution is restricted, you may need to run Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass first.)

**Support & Bug Reports**

If you encounter bugs, unexpected behavior, or have suggestions for improvement, please get in touch:

Email: qwertygameop@gmail.com
