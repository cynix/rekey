# rekey

`rekey` encrypts each generated password as a binary age file and waits for
every configured storage backend to save the record before changing the local
password. A GELI batch shares one encrypted password across all selected
providers. Rekey tries every provider, reports each failure and confirms the
rotation only if every change succeeds.

Configure `storage.firestore`, `storage.b2`, or both. With both enabled, the
host must authenticate to both services and get the same host ID from each.
If either service fails to save the pending record, the password stays
unchanged. Rekey writes the confirmation after changing the password. If
that write fails, the password has already changed. `view` can read from
either service independently and reports backend failures on stderr.

## Cloud Firestore setup

1. Create the `(default)` Firestore Standard database in Native mode, and
   enable Firebase Authentication. Publish
   [firestore.rules](firestore.rules) in the Firebase console. The rules let
   each enrolled host create, confirm, and fetch its own records by ID.
   Enrolled viewers can read and query rotations across all hosts.
2. In the same project, enable the IAM Service Account Credentials API and
   create the `rekey-enrollment` service account. Create two custom IAM roles
   in the project and grant them to the operator's Google account. Grant one
   role on the project for the three project permissions. Grant the signing
   role on the `rekey-enrollment` service account.

   | Grant scope | Permission | Commands |
   | --- | --- | --- |
   | Project | `serviceusage.services.use` | `enroll`, `revoke`, `list` |
   | Project | `firebaseauth.users.delete` | `enroll`, `revoke` |
   | Project | `firebaseauth.users.get` | `list` |
   | `rekey-enrollment` service account | `iam.serviceAccounts.signJwt` | `enroll` |

   `rekey enroll` uses Google Application Default Credentials. In an
   interactive terminal, it runs `gcloud auth application-default login` if
   local credentials are missing or their refresh token is rejected. Sign in
   as the operator's Google account. If `GOOGLE_APPLICATION_CREDENTIALS` is
   set, `enroll` uses the specified credentials.
3. In Firestore **Indexes**, choose **Structured** and create these two
   composite indexes for collection ID `rotations` with query scope
   **Collection**. Add the fields in the order shown.

   | Index | Fields |
   | --- | --- |
   | Latest rotations | `kind` ascending, `id` descending |
   | Latest confirmed rotation | `kind` ascending, `confirmed` ascending, `id` descending |

   Wait for both indexes to finish building before testing `rekey view`.

## Backblaze B2 setup

Create a private bucket, enable Object Lock and set default bucket retention
before the first upload. Choose how long past rotations need to remain
protected. Keep all file versions. Rekey uses the bucket in the application key
restrictions, so each key must be scoped to that one bucket.

On the operator workstation, run `b2 account authorize` with a key that can
create application keys, such as the master application key. Then create the
admin key below for `rekey enroll` and `rekey revoke`.

## Enroll and rotate

Choose a stable, lowercase name for each host and use it in `enroll`, the B2
key prefix and `view`. You can use an alias if you want to keep the actual
hostname out of stored records. Names are up to 128 characters, start with a
lowercase letter or digit, and can contain lowercase letters, digits, periods,
underscores and hyphens.

Save the settings for the backends you use in `~/.config/rekey/enroll.yaml`.
Keep the file readable only by its owner. For B2, run the following command
with the authorized CLI to create a key for `enroll` and `revoke`.

```sh
b2 key create rekey-key-admin listKeys,writeKeys,deleteKeys
```

Backblaze grants these capabilities at the account level. Set `bucket_id` to
the bucket that stores the rotation records. The admin key belongs on the
operator workstation.

```yaml
storage:
  firestore:
    project: rekey-db
    api_key: <Firebase Web API key>
  b2:
    bucket_id: <rekey bucket ID>
    key_id: <admin key ID>
    application_key: <admin application key>
```

```sh
rekey enroll nas01
rekey enroll nas01 --backend b2
```

By default, `enroll` uses every configured backend. Use `--backend firestore`
or `--backend b2` to select one, or repeat `--backend` to select both.

`enroll` replaces credentials for the same host or viewer in each selected
backend. Firestore deletes the old Firebase Authentication account before
issuing the new refresh token. Already-issued Firebase ID tokens can remain
valid for up to an hour. B2 creates a new key, then deletes the previous keys
for that identity in the configured bucket. Deploy the new credentials before
the next rotation or viewing session. Run one enrollment at a time for a given
host or viewer.

`enroll` prints a YAML `storage` block to merge into the host or viewer config.
The Firestore block includes the project, Firebase Web API key, and refresh
token. If only one backend succeeds, its new credentials remain valid and
`enroll` prints its block before returning an error. After fixing the error,
rerun `enroll` to replace the credentials again.
The B2 host key has a `rekey-host-` name prefix and grants only `writeFiles`
in the configured bucket under `hosts/nas01/`. All hosts in the same Firestore
project use the same Firebase Web API key.

Deploy `/usr/local/etc/rekey.yaml`, owned by root with mode `0600`. Include
only the storage blocks you use. Treat the per-host credentials as secrets.

```yaml
encryption:
  age:
    recipients:
      - <age1tagpq1…>
storage:
  firestore:
    project: rekey-db
    api_key: <Firebase Web API key>
    refresh_token: <host refresh token>
  b2:
    key_id: <host key ID>
    application_key: <host application key>
geli:
  index: 0
  providers: [ada0, ada1]
```

Run `rekey root` or `rekey geli` on the host to rotate a password.
`rekey post` saves and prints a generated password.

## Revoking host credentials

Run `rekey revoke nas01` to revoke credentials for that host in the backends
configured in `~/.config/rekey/enroll.yaml` (or `--config`). For Firestore, it
deletes the host's Firebase Authentication account, invalidates its refresh
tokens, and preserves stored rotations. Already-issued Firebase ID tokens can
remain valid for up to an hour. For B2, it deletes all write-only keys scoped
to the configured bucket and the host's exact `hosts/nas01/` prefix.

To restore access, run `rekey enroll nas01` and deploy the new credentials.

## Listing hosts and viewers

Run `rekey list` to list provisioned hosts and viewers with their backends.
It uses `~/.config/rekey/enroll.yaml` or `--config`. B2 requires `listKeys`
on the admin key and lists scoped host keys and `rekey-view-<name>` keys in
the configured bucket.

Firestore entries follow rekey's UID naming rules. Revoked identities disappear
from the listing once their credentials have been removed from every backend.
If a backend fails, `list` prints the entries it could retrieve and exits with
an error.

## Viewing

Enroll a separate viewer for each workstation using `enroll.yaml`. Viewer
names follow the host naming rules with a maximum of 121 characters. Viewer
enrollment uses Google credentials for Firestore and the B2 admin key for B2.

```sh
rekey enroll --viewer laptop
```

Viewer enrollment uses all configured backends by default. Use `--backend`
to select one. B2 viewer names can be up to 89 characters and use lowercase
letters, digits, and hyphens. The B2 key is named `rekey-view-<name>` and
grants `listFiles` and `readFiles` in the configured bucket under `hosts/`.

Merge the printed `storage` block into `~/.config/rekey/view.yaml`. Set the
age identity path and keep the file readable only by its owner.

```yaml
encryption:
  age:
    identity: /path/to/identity.txt
storage:
  firestore:
    project: rekey-db
    api_key: <Firebase Web API key>
    refresh_token: <viewer refresh token>
  b2:
    key_id: <viewer key ID>
    application_key: <viewer application key>
```

```sh
rekey view nas01 root
rekey view --count 1 nas01 root
rekey view nas01 geli
rekey view nas01 post
```

Run `rekey revoke --viewer laptop` to revoke that viewer's credentials in all
configured backends. It deletes the viewer's Firebase Authentication account
and the B2 keys created for that viewer in the configured bucket. Already-issued
Firebase ID tokens can remain valid for up to an hour.

Use `--config` to select another config file or `--identity` to override the
configured identity file. Config and identity paths can start with `~/` to
refer to your home directory. If the identity requires an age plugin, put the
matching executable on `PATH`. Changes to `encryption.age.recipients` on a
host apply to future rotations. Keep the earlier identities while you still
need to view records encrypted to them.

In a terminal, `view` opens an inline interactive list. Entries appear as each
backend returns them. Use the arrow keys to select an entry, Enter to decrypt
and copy its password via OSC 52, Space to reveal or hide it, and `q` or Esc
to quit.
Copying requires a terminal that supports OSC 52. Moving past the last rotation
onto `more…` fetches older rotations. A revealed password replaces the row's
metadata until you hide it, move the selection, or quit. If the timestamp and
password cannot fit together, the row shows the password by itself.

When piped or redirected, `view` prints plain text. By default it checks the
latest two rotations, newest first, and stops after printing a confirmed
password. Both modes look up an older confirmed rotation when the recent ones
are all pending. A pending password may have taken effect if the local command
or confirmation was interrupted.

Each entry lists the backends that supplied its ciphertext. It shows as
confirmed if any of those backends reports it as confirmed. If stores supply
different copies for a rotation, the interactive list marks them as conflicting
and lets you try each one.

Use `--count N` to print the latest N rotations regardless of confirmation. Each
ID counts once toward the limit. When several records need the same age plugin
identity, `view` sends them in one plugin session. Plugins can reuse
authentication across the batch, such as Touch ID with `age-plugin-se`.

B2 stores the binary age file under
`hosts/<host>/<kind>/<sort key>/<rotation ID>/<ciphertext SHA-256>.age`.
The sort key puts newer rotations first. A matching `.ack` file confirms the
rotation for that ciphertext. In B2, hiding a file removes it from ordinary
listings while keeping its uploaded versions. `view` lists versions and
downloads by file ID so it can still read a retained version of a hidden file.

GELI history covers the whole host. If you rotate different sets of providers
or key slots, use **Load more** or `--count` to retrieve older passphrases.
When a record fails to decrypt, the other candidates are still available.
