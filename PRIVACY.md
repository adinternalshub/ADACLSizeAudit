# Privacy policy: ADACLSizeAudit

This policy covers ADACLSizeAudit, the free, open-source tool published by ADInternals Hub (Jinish Kunjilikkattil) at
https://github.com/adinternalshub/ADACLSizeAudit.
It runs entirely on your own computer. Everything it reads stays on your computer and your network.

## What it reads

When you start an audit, ADACLSizeAudit reads over LDAP, from the domain controllers you point it at:

- the security descriptor (`nTSecurityDescriptor`) of each object in scope, with its distinguished name and object
  class;
- the trustees (SIDs and their account or group names) named in those descriptors;
- the schema default security descriptors and `AdminSDHolder`, for comparison.

## What it stores, and where

It writes files when an audit finishes, to the output folder:

| File | What it contains | Default location |
|---|---|---|
| HTML dashboard | Object distinguished names, object classes, descriptor sizes, SIDs and trustee names, domain and DC names | `Desktop\ADACLSizeAudit` (Documents, then the temp folder, if there is no Desktop), or the folder you choose |
| CSV export | The same data as the dashboard, as tables | Same folder |
| JSON baseline | The sizes and names needed to compare with a later run | Same folder |
| Run log | Progress, settings used and errors | Same folder |

The HTML dashboard loads no external resources (no web fonts, scripts or images from the internet), so opening it does
not contact anyone either.

## Retention and deletion

There is no retention period because the tool keeps nothing itself. Files stay until you delete them. A baseline is
kept on purpose so you can track growth; delete it when you no longer need the comparison. Delete the output folder to
remove everything the tool wrote.

## What it does not do

- No telemetry, analytics, crash reporting, update checks or advertising. The tool never connects to the internet, to
  ADInternals Hub or to any third party.
- No data is sent to the author. I never see what you scan or what the tool finds.
- No settings, history or credentials are written to the registry, to AppData or anywhere else on the computer.
- It never changes anything in Active Directory or on the domain controllers. It only reads.

## Credentials

If you give it an alternate account, the password is held in memory only for the session and is never written to disk,
to a report or to a log. With no alternate account, it uses the Windows sign-in of the person running it (Kerberos or
NTLM).

## Your control over the data

- You decide when the tool runs, against which domain controllers, and whether any file is saved.
- Everything it saves is a normal file in a folder you can see. Delete the file or the folder and the data is gone; the
  tool keeps no other copy.
- The reports hold information about your directory. Treat them as internal and confidential: store them where only the
  right people can read them, and delete them when the work is done.

## Changes to this policy

Changes are made in this file, so its full history is public in the repository. The version below applies to every
release up to the date shown.

## Contact

Questions about privacy: support@adinternalshub.com, or open an issue in this repository.

Last updated: 1 January 2027
