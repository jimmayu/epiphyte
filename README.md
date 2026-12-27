# epiphyte

A collection of basic security functions written as basic cli commands which are easy to understand and functional on almost any computer.

## How to use

Open a recipe in the browser and paste the commands into a stock terminal on Windows, Linux, or macOS.
No clone and no installs.

Read [PHILOSOPHY.md](./PHILOSOPHY.md) for audience, constraints, threat model, and scope.

Editors: [MAINTAINERS.md](./MAINTAINERS.md). Review checklist, not a user guide.

## Recipes

| Recipe | What it does | Cross-platform match | Key caveat |
|--------|--------------|----------------------|------------|
| [Generate a random password (charset)](./recipes/passwords/random-charset.md) | One 20-character password from the OS CSPRNG | No. Fresh entropy each time | `/dev/random` may block until the kernel has entropy |
| [Deterministic site password (epiphyte-pw/1)](./recipes/passwords/epiphyte-pw-1.md) | Master passphrase plus site keyword to a 20-character login password | Yes. Same master, keyword, and `/1` parameters | Unix needs OpenSSL 3 `openssl kdf` |
| [File encrypt / decrypt (epiphyte-file/1)](./recipes/files/epiphyte-file-1.md) | Passphrase-protect one file with AES-256-CBC and PBKDF2 | Same `Salted__` layout when both sides implement `/1` | Not AEAD |
| [SHA-256 hash of a file](./recipes/hash/sha256-file.md) | 64 lowercase hex characters of the file bytes | Yes. Same file bytes, same hash | Not encryption and not a signature |

[LICENSE](./LICENSE) is CC0-1.0 (public domain).
