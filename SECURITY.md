# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub's private
vulnerability reporting: open the repository's **Security** tab and choose
**Report a vulnerability**, or go to
<https://github.com/carlos-sarmiento/azima/security/advisories/new>.

Do not open a public issue for a vulnerability. Include the affected version
or commit, a description of the problem, and steps to reproduce it if you have
them. You can expect an acknowledgement within a few days; fixes are released
from the default branch.

## Scope

The USB host is the single enforcement point: every port claim needs a
Nebartva grant, and a workbench token can only follow and import devices its
own agent has claimed. Reports about using a port without a grant, importing
another agent's device, keeping a device after its grant ends, or bypassing
the Nebartva callbacks' authentication are in scope. An agent is
root-equivalent inside its own Kata workbench by design.

## Supported versions

Only the latest commit on `main` and the most recent release receive security
fixes.
