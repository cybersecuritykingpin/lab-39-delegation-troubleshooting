# Lab 39 solutions

**Spoilers.** Try each ticket first. The point is the investigation, not the answer.

---

## Scenario 1 — Delegated on the wrong OU

**Cause:** The Reset Password permission for Help Desk was granted on **Engineering**, not **Sales**.

**Evidence:** Effective Access for Help Desk on s.lee shows no Reset password. `dsacls` on the Sales OU has no Help Desk entry; Engineering has one.

**Fix:** Remove the entry from Engineering, then delegate on Sales: right-click Sales › **Delegate Control** › add Help Desk › **Reset user passwords and force password change at next logon**.

**Trap:** Delegating on the Users OU or the domain also works for Sales, but it lets Help Desk reset Engineering and IT staff too. Verify fails it.

---

## Scenario 2 — Explicit Deny

**Cause:** A **Deny** Reset Password entry for Help Desk was added to the Sales OU. An explicit Deny overrides the Allow at the same level.

**Evidence:** On Sales › Security › Advanced, there are both Allow and Deny entries for Help Desk. Effective Access shows Reset password denied.

**Fix:** Remove the Deny entry.

**Rule:** Deny entries make permissions hard to reason about. Grant less instead of denying more.

---

## Scenario 3 — Protected account

**Cause:** m.chen is still a member of **Account Operators**, a protected group from the migration. SDProp runs every 60 minutes, stamps `adminCount=1` on m.chen, turns off inheritance, and resets the account's permissions from AdminSDHolder. That's why the delegation from Sales doesn't reach m.chen, and why permissions added by hand disappear.

**Evidence:** `Get-ADUser m.chen -Properties adminCount, MemberOf` shows `adminCount = 1` and Account Operators. On m.chen's Security › Advanced, inheritance is disabled.

**Fix:**

1. Remove m.chen from Account Operators.
2. Clear the leftover stamp: `Set-ADUser m.chen -Clear adminCount`.
3. Turn inheritance back on: m.chen › Security › Advanced › **Enable inheritance**.

Step 1 alone isn't enough. SDProp doesn't undo its changes when an account leaves a protected group.

**Rule:** Privileged accounts are deliberately out of reach of delegation. Keep admin rights on separate admin accounts, not on day-to-day user accounts.
