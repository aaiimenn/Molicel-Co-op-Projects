# Importing the Active Directory module
Import-Module ActiveDirectory

# Function to get user input
function Get-UserInput {
    param (
        [string]$Prompt
    )
    return Read-Host $Prompt
}



# Function to check if name already exists in Active Directory
function Check-Useralreadyexists {
    param (
        [string]$username
    )
    $userExists = (Get-ADUser -Filter { SamAccountName -eq $username } -ErrorAction SilentlyContinue) -ne $null
    if ($userExists) {
        Write-Host "Username '$username' already exists."
    }
    return $userExists }



# Function to create a unique username
function Create-Newusername {
    param (
        [string]$firstname,
        [string]$lastname
    )
    $index = 1
    $username = $firstname + $lastname.Substring(0, $index)

    while (Check-Useralreadyexists -username $username) {
        $index++
        $username = $firstname + $lastname.Substring(0, $index)
    }
    return $username }



function Import-DepartmentsAndRoles {
    param (
        [string]$inputFile = "Dtest.txt"
    )

    $data = Get-Content -Path $inputFile
    $departments = @()
    $departmentRoles = @{}
    $currentDepartment = ""

    foreach ($line in $data) {
        if ($line -match "@Department: \@{Department=(.*?); Roles=.*}\.Department") {
            $currentDepartment = $matches[1].Trim()

            if (-not $departmentRoles.ContainsKey($currentDepartment)) {
                $departmentRoles[$currentDepartment] = @()
            }
       
            if (-not $departments.Contains($currentDepartment)) {
                $departments += $currentDepartment
            }
        }
        elseif ($line -match "^Role: (.+)") {
            $role = $matches[1].Trim()
            if ($currentDepartment) {
                $departmentRoles[$currentDepartment] += $role }}}

    return @{
        Departments = $departments
        DepartmentRoles = $departmentRoles }}



# Selection function with search functionality using original index numbers
function Select-FromList {
    param (
        [string[]]$Options,
        [string]$Prompt
    )

    function Show-Options {
        param (
            [string[]]$List
        )
        # Display the options with their original indices from the $Options array
        foreach ($option in $List) {
            $originalIndex = [Array]::IndexOf($Options, $option)  # Get the original index
            Write-Host "$originalIndex. $option"  # Display original index with option
        }
    }

    Write-Host $Prompt
    Show-Options -List $Options

    do {
        $selection = Read-Host "Select an option (by number) or type 'search' to filter"

        if ($selection -eq 'search') {
            $searchTerm = Read-Host "Enter search term"
            # Filter options case-insensitively
            $filteredOptions = $Options | Where-Object { $_ -like "*$searchTerm*" -or $_ -ilike "*$searchTerm*" }

            if ($filteredOptions.Count -eq 0) {
                Write-Host "No options found with '$searchTerm'."
                continue  # Prompt the user to search again or choose from the original list
            }

            Show-Options -List $filteredOptions  # Show filtered options
            $selection = Read-Host "Select an option (by number)"
        }

        # Validate selection is a number and within the range
        if ($selection -match '^\d+$') {
            $index = [int]$selection
        } else {
            Write-Host "Invalid selection. Please enter a valid number."
            continue
        }

    } while ($index -lt 0 -or $index -ge $Options.Length)

    return $Options[$index]  # Return the selected option
}



# Function for adding group memberships
function Get-Groups {
    $groups = @()
    do {
        $group = Get-UserInput -Prompt "Enter group name or press Enter to continue"
        if ($group) {
            $groups += $group
        }
    } while ($group)
   
    return $groups
}



# Function to ask about access
function Get-AccesstoGroups {
    param (
        [array]$groups
    )

    # Check if any groups were selected before asking about access
    if ($groups.Count -eq 0) {
        Write-Host "Warning: No groups selected." -ForegroundColor Yellow
    }

    $accessRequested = $false  # Flag to track if any access was requested

    if ((Get-UserInput -Prompt "VPN access required? (y/n)") -eq "y") {
        $groups += "ipsec_users"
        $accessRequested = $true  # Set flag to true if VPN access is requested
    }
    if ((Get-UserInput -Prompt "SSH access required? (y/n)") -eq "y") {
        $groups += "SSHUsers"
        $accessRequested = $true  # Set flag to true if SSH access is requested
    }
    if ((Get-UserInput -Prompt "RDP access required? (y/n)") -eq "y") {
        $groups += "RDP_Users"
        $accessRequested = $true  # Set flag to true if RDP access is requested
    }

    return @($groups, $accessRequested)  # Return both groups and accessRequested flag
}



Function GenerateStrongPassword ([int]$PasswordLength) {
    Add-Type -AssemblyName System.Web
    $PassComplexCheck = $false
    do {
        $newPassword = [System.Web.Security.Membership]::GeneratePassword($PasswordLength, 1)
        If (ValidatePasswordPolicy -password $newPassword) {
            $PassComplexCheck = $true
        }
    } While (-not $PassComplexCheck)
    return $newPassword
}



Function ValidatePasswordPolicy {
    param ([string]$password)

    # Check if the password meets company policy: uppercase, lowercase, digit, and special character
    return ($password -cmatch "[A-Z]" -and $password -cmatch "[a-z]" -and $password -match "\d" -and $password -match "\W")
}



function Create-UserHomeDirectory {
    param (
        [string]$username,
        [string]$department
    )

    # Using a local path for testing
    $folderPath = "C:\Test\$username"
   
    $cleanDepartment = $department -replace '\s+', '_'
    $shareName = "$username`_$cleanDepartment"

    if (-not (Test-Path $folderPath)) {
        New-Item -Path $folderPath -ItemType Directory
    }

    New-SmbShare -Name $shareName -Path $folderPath -FullAccess "molienergy.com\$username", "molienergy.com\Domain Admins"

    # NTFS permissions
    $acl = Get-Acl $folderPath
    $userAccessRule = New-Object System.Security.AccessControl.FileSystemAccessRule("molienergy.com\$username", "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow")
    $adminAccessRule = New-Object System.Security.AccessControl.FileSystemAccessRule("molienergy.com\Domain Admins", "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow")
    $acl.SetAccessRule($userAccessRule)
    $acl.AddAccessRule($adminAccessRule)
    Set-Acl $folderPath $acl

    Write-Host "Shared folder created for user '$username' at path '$folderPath'."
}




Function Confirm-UserDetails {
    param (
        [string]$Firstname,
        [string]$Lastname,
        [string]$Username,
        [string]$Manager,
        [string]$Role,
        [string]$Department,
        [string]$Email,
        [string]$Description,
        [array]$Groups
    )

    Write-Host "-------------------------"
    Write-Host "USER DETAILS:"
    Write-Host "First Name: $Firstname"
    Write-Host "Last Name: $Lastname"
    Write-Host "Manager: $Manager"
    Write-Host "Username: $Username"
    Write-Host "User Role: $Role"
    Write-Host "User Department: $Department"
    Write-Host "User Email: $Email"
    Write-Host "User Description: $Description"
    Write-Host "User Password: $password"
    Write-Host "Groups: $($Groups -join ', ')"
    
    $Confirmation = Read-Host "Do you want to proceed with these details? (y/n)"
    
    if ($Confirmation -ne 'y') {
        Write-Host "User creation aborted. Please restart the script to enter details again." -ForegroundColor Red
        exit
    }
}



function Add-UserToAD {
    param (
        [string]$firstname, 
        [string]$lastname, 
        [string]$username, 
        [string]$manager, 
        [string]$role, 
        [string]$department, 
        [string]$email,
        [string]$description,
        [array]$groups,
        [string]$password
    )
    Write-Host "-------------------------"
  
    $SecurePassword = $password | ConvertTo-SecureString -AsPlainText -Force

    # Organizational Unit (OU) 
    $OU = "OU=AimenTest,OU=Information Systems,OU=EMC,DC=molienergy,DC=com"

    # Create the new AD user
    New-ADUser `
        -Name "$firstname $lastname" `
        -GivenName $firstname `
        -Surname $lastname `
        -SamAccountName $username `
        -UserPrincipalName $email `
        -EmailAddress $email `
        -AccountPassword $SecurePassword `
        -Path $OU `
        -Title $role `
        -Department $department `
        -Manager $manager `
        -Description $description `
        -Enabled $true `
        -PasswordNeverExpires $true `
        -ChangePasswordAtLogon $false

    # Add the user to specified groups
    foreach ($group in $groups) {
        $group = $group.Trim()
        try {
            Add-ADGroupMember -Identity $group -Members $username
            Write-Host "Added user '$username' to group '$group'."
        } catch {
            Write-Host "Error adding user '$username' to group '$group': $_"
        }
    }

    Write-Host "User '$username' has been successfully created in Active Directory."

    # Create user home directory
    Create-UserHomeDirectory -username $username -department $department

    # Return UserPrincipalName for use in Azure AD license assignment
    return $email
}





do {
    # Get first name
    $firstname = Get-UserInput -Prompt "Enter first name"
    if (-not $firstname) { Write-Host "Failed to get first name." -ForegroundColor Red; exit }
    Write-Host "First name entered successfully: $firstname" -ForegroundColor Green

    # Get last name
    $lastname = Get-UserInput -Prompt "Enter last name"
    if (-not $lastname) { Write-Host "Failed to get last name." -ForegroundColor Red; exit }
    Write-Host "Last name entered successfully: $lastname" -ForegroundColor Green

    # Create username
    $username = Create-Newusername -firstname $firstname -lastname $lastname
    if (-not $username) { Write-Host "Failed to create a username." -ForegroundColor Red; exit }
    Write-Host "New username: $username" -ForegroundColor Green

    # Get user description
    $description = Get-UserInput -Prompt "Enter user description"
    if (-not $description) { Write-Host "Failed to get description." -ForegroundColor Red; exit }
    Write-Host "Description entered successfully: $description" -ForegroundColor Green

    # Get manager's name
    $manager = Get-UserInput -Prompt "Enter manager's username"
    if (-not $manager) { Write-Host "Failed to get manager's name." -ForegroundColor Red; exit }
    Write-Host "Manager name entered successfully: $manager" -ForegroundColor Green

    # Import departments and roles
    $lists = Import-DepartmentsAndRoles -inputFile "Dtest.txt"
    $departments = $lists.Departments
    $departmentRoles = $lists.DepartmentRoles
    Write-Host "Departments and roles imported successfully." -ForegroundColor Green

    # Set email
    $email = "$username@molienergy.com"
   
    # Select Department
    $department = Select-FromList -Options $departments -Prompt "Select Department"
    if (-not $department) { Write-Host "Failed to get department." -ForegroundColor Red; exit }
    Write-Host "Department selected successfully: $department" -ForegroundColor Green

    # Select Role
    if ($departmentRoles.ContainsKey($department)) {
        $rolesForDepartment = $departmentRoles[$department]
        $role = Select-FromList -Options $rolesForDepartment -Prompt "Select Role"
        if (-not $role) { Write-Host "Failed to get role." -ForegroundColor Red; exit }
        Write-Host "Role selected successfully: $role" -ForegroundColor Green
    } else {
        Write-Host "No roles found for the selected department." -ForegroundColor Red
        exit
    }


# Get Groups and Access
$groupsAndAccess = Get-AccesstoGroups -groups (Get-Groups)
$groups = $groupsAndAccess[0]
$accessRequested = $groupsAndAccess[1]

# Check if any groups selected
if ($groups.Count -eq 0) {
    Write-Host "Warning: No groups selected." -ForegroundColor Yellow
}

# Check if access was requested
if ($accessRequested) {
    Write-Host "Access to groups confirmed: $($groups -join ', ')" -ForegroundColor Green

} else {
    Write-Host "No access requested to be assigned." -ForegroundColor Yellow
}
# Ask user to create or generate a password
$choice = Read-Host "Type 'create' to enter a custom password or 'generate' to generate a password"

if ($choice -ieq "create") {
    do {
        $password = Read-Host -Prompt "Enter a password for the user"
        if (-not $password) {
            Write-Host "No password entered. Exiting." -ForegroundColor Red
            exit
        }
        if (ValidatePasswordPolicy -password $password) {
            Write-Host "Custom password set successfully." -ForegroundColor Green
            $isValid = $true
        } else {
            Write-Host "Password does not meet company policy (requires uppercase, lowercase, digit, and special character). Please try again." -ForegroundColor Red
            $isValid = $false
        }
    } while (-not $isValid)
} elseif ($choice -ieq "generate") {
    $passwordLength = 8  
    $password = GenerateStrongPassword -PasswordLength $passwordLength
    Write-Host "Password generated: $password" -ForegroundColor Green
} else {
    Write-Host "Invalid choice. Please type 'create' or 'generate'." -ForegroundColor Red
    exit
}

 # Confirm User Details
    Confirm-UserDetails -firstname $firstname -lastname $lastname -username $username -manager $manager `
                        -role $role -department $department -email $email -description $description `
                        -groups $groups -password $password
    Write-Host "User details confirmed successfully." -ForegroundColor Green

    $userPrincipalName = Add-UserToAD -firstname $firstname -lastname $lastname -username $username `
    -manager $manager -role $role -department $department -email $email `
    -description $description -groups $groups -password $password

    Write-Host "User added to Active Directory successfully." -ForegroundColor Green


    # Now, after adding the user to Active Directory and confirming details, call the Assign-MicrosoftLicenses function
$userPrincipalName = Add-UserToAD -firstname $firstname -lastname $lastname -username $username `
    -manager $manager -role $role -department $department -email $email `
    -description $description -groups $groups -password $password


    # Ask if the user wants to create another
    $repeat = Read-Host "Would you like to create another user? (y/n)"
} while ($repeat -eq 'y')