---
kind: upgrade-guide
description: "Password accounts gain persisted administration roles and a versioned SQLite schema."
---

# Password account roles

English | [中文](guide.zh.md)

## Change

The password provider adds administrator-only account creation at `/admin/users`. Unversioned SQLite databases migrate to schema version 1, adding `role` with default `user` while preserving existing usernames and password hashes. Configured accounts without a role are ordinary users. Administrator logins without a `next` destination now open the management page. Login, logout, and administration paths must be distinct.

## Migration

1. Back up the account database and `$DSH_HOME/profiles/web/cordis.patch.yml` before launching the new build. The default database is `$DSH_HOME/auth.sqlite`; use SQLite's backup operation when the database is open.
2. Set `role: admin` on the intended administrator in the password plugin's `config.users`. Use `sync: update` for one activation to update an existing account; this also reapplies configured passwords. Other accounts may omit `role` or use `user`.
3. Restart the Web profile and sign in as the administrator. Confirm the management page opens, create an ordinary user, and confirm that user can use the workspace but receives HTTP 403 at the management URL. These roles do not isolate the shared workspace or its tools.
4. Do not run an older password provider against the upgraded database. Restore the pre-upgrade backup before a downgrade; accounts created after that backup are not present in it.
