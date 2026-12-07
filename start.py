import os
os.system("apt update")
os.system("apt install gedit -y")
os.system("apt install net-tools -y")
os.system("netstat -peanut > netstat.txt")
os.system("apt install unattended-upgrades -y")
os.system("apt install ufw -y")
os.system("ufw enable")
