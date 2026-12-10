#################################################

############# CYBERPATRIOTS WINDOWS #############

#################################################

# unoscript.ps1
# Author: Uno6I
# Purpose: to git gud
# just run it through powershell as admin gang
# oh and remember to make files called users.txt and admins.txt

#sets user to current user

$thisistheuser = $env:USERNAME



#enables firewall

Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True



#disables all users except current

Get-LocalUser | Where-Object { $_.Name -ne $env:USERNAME -and $_.Enabled -eq $true } | Disable-LocalUser



#reenables all users specified to be approved

Get-Content "C:\Users\$thisistheuser\Desktop\users.txt" | Enable-LocalUser



#removes all users except current from admin

net localgroup Administrators | Where-Object { $_ -and $_ -notmatch 'Administrators|Comment|Members|---|\b(command completed successfully)\b' -and $_ -notmatch "$env:USERNAME" } | ForEach-Object {

net localgroup Administrators $_.Trim() /delete

}



#adds all users from file to admin

Get-Content -Path "C:\Users\$thisistheuser\Desktop\admins.txt" | ForEach-Object {

Add-LocalGroupMember -Group "Administrators" -Member $_

}



#set all users to expire except current

Get-LocalUser | Where-Object { $_.Name -ne $env:USERNAME } | Set-LocalUser -PasswordNeverExpires $false



#expire all users

Get-LocalUser | Where-Object { $_.Name -ne $env:USERNAME -and $_.Enabled -eq $true } | Set-LocalUser -AccountExpires (Get-Date)



#password policies



# Set minimum length to 12, max age to 30 days, min age to 7 days, and history to 5

net accounts /minpwlen:12 /maxpwage:30 /minpwage:7 /uniquepw:5



# Set account lockout threshold (5 attempts), duration (30 mins), and window (30 mins)

net accounts /lockoutthreshold:5 /lockoutduration:30 /lockoutwindow:30



#complexity and reverse encryption

# export

secedit /export /cfg C:\temp_secpol.inf



# set password complexity and reverse encryption and communication signing and require ctrl+alt+del

$secpol = Get-Content C:\temp_secpol.inf

$secpol = $secpol -replace 'PasswordComplexity = \d', 'PasswordComplexity = 1'

$secpol = $secpol -replace 'ClearTextPassword = \d', 'ClearTextPassword = 0'

$secpol | Set-Content C:\temp_secpol.inf

Set-SmbClientConfiguration -RequireSecuritySignature $true

New-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "DisableCAD" -Value 0 -PropertyType DWORD -Force





# apply policies

secedit /configure /db C:\Windows\security\local.sdb /cfg C:\temp_secpol.inf /areas SECURITYPOLICY

Remove-Item C:\temp_secpol.inf -Force

gpupdate /force



# open secpol and group policies (gpedit)

gpedit.msc

secpol.msc

optionalfeatures



# Your existing script code here...



Read-Host -Prompt "hehe that was kinda cool, now do other policies and stuff yourself"
