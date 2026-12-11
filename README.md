# Lab 39 — Troubleshoot AD delegation

The help desk was given permission to reset passwords for one department, and it doesn't work, or works for everyone but one person. You'll fix it by reading Active Directory permissions the way the directory evaluates them.

You deploy a small Active Directory environment in your own Azure subscription: a domain controller, **DC01**, and a member server, **APP01**. A script breaks something in one of 3 ways. Each break comes with a ticket. You investigate with the same tools admins use at work, fix the cause, and run a verifier that reports `PASS` or `FAIL`.

## What you'll learn

Delegation in Active Directory is a set of permission entries (ACEs) on OUs and objects, like file permissions:

- **Scope.** An entry on an OU can apply to the OU itself, to all descendant objects, or only to descendant objects of one type, such as users.
- **Deny beats Allow.** An explicit Deny entry overrides an Allow at the same level.
- **Protected accounts.** Members of privileged groups, such as Domain Admins or Account Operators, are protected. Every 60 minutes a process called **SDProp** resets their permissions from the **AdminSDHolder** template, turns off inheritance, and sets `adminCount=1`. Delegated permissions don't reach them. Removing someone from the group doesn't undo the stamp: `adminCount` and the disabled inheritance stay behind until you clear them.

Microsoft's reference: [Protected accounts and groups in Active Directory](https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory).

## The environment

```text
corp.example.test
└── Corp
    └── Users
        ├── Sales          ← s.lee, m.chen (Sales manager)
        ├── Engineering    ← e.ruiz
        └── IT             ← hd.sam, a member of Help Desk
```

When everything works, **Help Desk** can reset passwords for users in **Sales**, and nobody else.

This lab doesn't use APP01. It's deployed only so all the labs in this series share one setup.

## 1. Deploy the lab

You need:

- An Azure subscription where you can create a resource group, two Windows VMs, networking, and VM Run Commands
- [Terraform](https://developer.hashicorp.com/terraform/install) 1.7 or later and the [Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli)
- A Remote Desktop client
- Your current public IPv4 address (search "what is my IP")

Run these commands locally from the repository root:

```sh
az login
terraform init
terraform apply
```

Enter your Azure subscription ID and your public IPv4 address with `/32` on the end, for example `203.0.113.42/32`. Review the plan and approve it.

Terraform creates both VMs, promotes DC01 to a new forest, joins APP01 to the domain, and creates the users, groups, and delegation. Each VM restarts once on its own. **The whole apply takes about 30–45 minutes.** Azure charges apply while the lab exists.

When it finishes, get your connection details:

```sh
terraform output -raw dc_rdp_address
terraform output -raw app01_rdp_address
terraform output -raw domain_admin_password
```

Run the password command in a private terminal. Terraform state holds the generated passwords, so keep state, plans, and passwords private until teardown is complete.

## 2. Connect

Use Remote Desktop to connect to both servers as `CORP\Administrator` with the domain admin password:

- **DC01** is where you run the lab script and make most changes.
- **APP01** is the server where users hit the problem.

To test as the help desk technician, reset hd.sam's password on DC01, then run `runas /user:CORP\hd.sam powershell.exe` and try `Set-ADAccountPassword s.lee -Reset`.

## 3. Work a ticket

On DC01, open **Windows PowerShell as Administrator** and start a scenario:

```powershell
C:\Lab\Invoke-Lab.ps1 -Action Break -Scenario 1
```

The script breaks the environment and prints the ticket. Then:

1. Reproduce the symptom.
2. Collect evidence (see the tools below).
3. Find the cause and fix it.
4. Check your fix:

   ```powershell
   C:\Lab\Invoke-Lab.ps1 -Action Verify
   ```

Verify signs in as hd.sam with a fresh password and tries real password resets: Sales users must succeed, and an Engineering user and the domain Administrator must be denied. A fix that works only by breaking something else fails.

Work through scenarios 1 to 3. Each `Break` starts from a clean, healthy state.

| Scenario | Ticket |
|---|---|
| 1 | Help desk can't reset Sales passwords |
| 2 | Delegation is in place, but help desk is still denied |
| 3 | Help desk can reset every Sales user except the manager |

Stuck? The answers and explanations are in [SOLUTIONS.md](SOLUTIONS.md). Try each ticket on your own first.

### Tools to use

On **DC01**, in **Active Directory Users and Computers**, turn on **View › Advanced Features** first. Then:

- An OU's or user's **Properties › Security › Advanced** lists every permission entry, where it's inherited from, and what it applies to.
- The **Effective Access** tab there shows what a user or group can actually do. Check Help Desk against a Sales user.
- A user's **Attribute Editor** tab shows `adminCount`.

In PowerShell:

```powershell
dsacls 'OU=Sales,OU=Users,OU=Corp,DC=corp,DC=example,DC=test'
Get-ADUser m.chen -Properties adminCount, MemberOf
Get-ADObject -LDAPFilter '(adminCount=1)'
```

### Start over

If you get lost or break something else, restore the healthy state:

```powershell
C:\Lab\Invoke-Lab.ps1 -Action Reset
```

## 4. Tear down

From your local repository, record the resource group name, then destroy everything. Enter the same values you used to deploy.

```sh
terraform output -raw resource_group_name
terraform destroy
az group exists --name YOUR_LAB_RESOURCE_GROUP --subscription YOUR_SUBSCRIPTION_ID
```

The last command should print `false`. After teardown, delete local state backups, saved plans, and any copies of the passwords.

## Troubleshooting the lab itself

- **Apply fails at a Run Command step** (`initialize-forest`, `join-domain`, or `initialize-lab`). Read that step's output in the Azure portal: open the VM, then **Operations → Run command**. From the command line: `az vm run-command show --resource-group YOUR_LAB_RESOURCE_GROUP --vm-name lab39-dc --name initialize-lab --expand instanceView`. Steps on APP01 use `--vm-name lab39-app01`. Run `terraform apply` again to retry; finished steps are skipped.
- **RDP times out.** Make sure both VMs are running and that your public IP still matches the `/32` you entered. If it changed, run `terraform apply` with the new address.
- **You can't log on to APP01 with a domain account.** Log on as `.\labbootstrap` with `terraform output -raw bootstrap_password`, then check that APP01 can reach DC01.
- **Verify says it can't reach APP01.** Wait for APP01 to finish any restart and try again.
- **Terraform reports a VM size restriction.** Pick a size or region your subscription allows: `-var 'vm_size=YOUR_SIZE'`, `-var 'member_vm_size=YOUR_SIZE'`, or `-var 'location=YOUR_REGION'`. Use the same values at teardown.

## Safety notes

- Inbound RDP is allowed only from the single IP address you enter. Everything else from the internet is denied. No scenario changes the network rules or Remote Desktop.
- Each VM reaches the internet outbound through its own public IP (for Windows Update and activation). Nothing from the internet can start a connection to the VMs except RDP from your IP.
- All names, accounts, passwords, and the `corp.example.test` domain are fictional. Test account passwords the lab prints are for this lab only.

To check the Terraform configuration locally, run `terraform fmt -check -recursive`, `terraform validate`, and `terraform test` after `terraform init`.

## License

[MIT](LICENSE)
